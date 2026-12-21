"""Run from any directory against a pinned checkout and Maven runtime tree."""
import argparse
import gzip
import evidence
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
TARGET = HERE / "target"
LEVELS = ("application", "library", "dependency", "callback")


def long_path(path):
    if os.name == "nt" and not str(path).startswith("\\\\?\\"):
        return Path("\\\\?\\" + str(path.absolute()))
    return path


def digest(path):
    with long_path(path).open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def candidates(rows, label):
    selected = {}
    excluded = []
    requirements = dict(resolution_status="VERIFIED", maven_resolution_completeness="COMPLETE",
                        method_existence_status="JAR_VERIFIED", osv_affected_status="AFFECTED")
    for row in rows:
        reasons = [k for k, v in requirements.items() if row.get(k) != v]
        if not any(m.get("module") == label and m.get("scope") in ("COMPILE", "RUNTIME")
                   for m in row.get("modules", [])):
            reasons.append("module/scope")
        owner, sig = row.get("owner_artifact"), row.get("soot_signature")
        if (not owner or re.search(r"\s", owner) or not sig
                or not re.fullmatch(r"<[^:\s]+: \S+ \S+\([^()\s]*\)>", sig)
                or (row.get("class_fqn") and row["class_fqn"] != class_name(sig))):
            reasons.append("owner/signature")
        if reasons:
            excluded.append(dict(signature=sig, reasons=reasons))
        else:
            selected.setdefault((owner, sig), []).append(row.get("vulnerability_confirmation_status"))
    return selected, excluded


def runtime(tree, module, repositories, compiled):
    paths, gaps = {}, []
    lines = tree.read_text(encoding="utf8").splitlines()
    for i, line in enumerate(lines):
        fields = line.lstrip("| +-\\").split()[0].split(":")
        if i:
            scope = fields.pop()
            if scope in ("provided", "test"):
                continue
            if scope not in ("runtime", "compile"):
                gaps.append(line)
                continue
        if len(fields) not in (4, 5) or not all(re.fullmatch(r"[\w.+-]+", x)
                                                and x not in (".", "..") for x in fields):
            raise ValueError(line)
        group, artifact, packaging, *classifier, version = fields
        gav = ":".join([group, artifact, *classifier, version])
        if not i:
            own = gav
        elif gav in paths:
            gaps.append("duplicate coordinate: " + gav)
            continue
        if packaging == "pom":
            if i:
                gaps.append(line)
            continue
        if packaging not in ("jar", "bundle", "maven-plugin"):
            gaps.append(line)
            continue
        options = []
        if not classifier:
            if not i:
                options.append(module / "target/classes")
            if compiled and version == own.split(":")[-1] and group == own.split(":")[0]:
                options.append(compiled / artifact)
        name = "-".join([artifact, version, *classifier]) + ".jar"
        if i:
            options.extend(repo / group.replace(".", "/") / artifact / version / name
                           for repo in repositories)
        else:
            options.append(module / "target" / name)
        for p in options:
            if (p.is_dir() and any(p.rglob("*.class"))) or (p.is_file() and zipfile.is_zipfile(p)):
                paths[gav] = p.resolve()
                break
        else:
            gaps.append(gav)
    return own, paths, gaps


def fingerprint(path):
    path = long_path(path)
    if path.is_file():
        return digest(path)
    h = hashlib.sha256()
    for file in sorted(path.rglob("*.class"), key=lambda p: p.relative_to(path).as_posix()):
        h.update(file.relative_to(path).as_posix().encode() + b"\0")
        h.update(bytes.fromhex(digest(file)))
    return h.hexdigest()


def check_inputs(paths, hashes, manifest, revision, source_hash, tree_hash, live, versioned=None):
    """A trusted build record binds cached outputs to the source and Maven tree."""
    issues = []
    bound = (manifest.get("revision") == revision and manifest.get("source_sha256") == source_hash
             and manifest.get("tree_sha256") == tree_hash)
    if not bound and (manifest or not live):
        issues.append("unverified build revision or runtime tree")
    for gav, path in paths.items():
        expected = manifest.get("artifacts", {}).get(gav) if bound else None
        if expected and expected != hashes[gav]:
            issues.append(f"{gav}: build hash mismatch")
        if path.is_dir():
            if not expected:
                issues.append(f"{gav}: unverified compiled output")
            continue
        group, artifact, *classifier, version = gav.split(":")
        metadata = f"META-INF/maven/{group}/{artifact}/pom.properties"
        with zipfile.ZipFile(path) as jar:
            names = jar.namelist()
            if any(n.startswith("META-INF/versions/") and n.endswith(".class") for n in names):
                if versioned is None:
                    issues.append(f"{gav}: unsupported versioned classes")
                else:
                    versioned.append(gav)
            if names.count(metadata) > 1:
                issues.append(f"{gav}: duplicate Maven identity")
            if metadata in names:
                props = dict(re.findall(r"(?m)^(groupId|artifactId|version)\s*=\s*(\S+)",
                                        jar.read(metadata).decode("latin1")))
                if props != dict(groupId=group, artifactId=artifact, version=version):
                    issues.append(f"{gav}: conflicting Maven metadata")
            elif not expected:
                issues.append(f"{gav}: unverified JAR identity")
            if not expected and (classifier or version.endswith("-SNAPSHOT")):
                issues.append(f"{gav}: unpinned classifier or snapshot")
    return issues


def maven_classpath(paths, own, cp, checkout):
    """Match each Maven classpath entry to one resolved tree GAV, preserving order."""
    expected = {p.resolve(): g for g, p in paths.items() if g != own}
    if len(expected) != len(paths) - int(own in paths):
        raise ValueError("tree coordinates share an artifact path")
    ordered = []
    for entry in cp.read_text(encoding="utf8").strip().split(os.pathsep):
        if not entry:
            continue
        path = Path(entry).resolve()
        gav = expected.get(path)
        if gav is None:
            # A reactor can report target/finalName.jar, even after Maven install.
            tree = path.parent/"runtime.txt"
            if (not path.is_relative_to(checkout.resolve()) or path.parent.name != "target"
                    or not tree.is_file() or path.suffix != ".jar"):
                raise ValueError(f"unrecognized Maven classpath entry: {path}")
            root = tree.read_text(encoding="utf8").splitlines()[0].split()[0].split(":")
            if len(root) != 4:
                raise ValueError("invalid reactor tree root")
            group, artifact, _, version = root
            matches = [g for installed, g in expected.items()
                       if g.split(":")[:2] == [group, artifact] and g.split(":")[-1] == version
                       and digest(installed) == digest(path)]
            if len(matches) != 1:
                raise ValueError(f"unverified reactor artifact: {path}")
            gav = matches[0]
        ordered.append(gav)
    if len(ordered) != len(expected) or set(ordered) != set(expected.values()):
        raise ValueError("Maven runtime classpath and tree disagree")
    return ordered


def build_issues(record, work, module, own, paths, hashes, jdk):
    """Never substitute ~/.m2 artifacts for files in the recorded Maven workspace."""
    issues = []
    if (record.get("status") != "BUILT" or record.get("exit_code") != 0
            or record.get("module") != own or record.get("artifacts") != hashes):
        issues.append("incomplete build or changed runtime artifacts")
    for key, file in [("pom_sha256", module/"pom.xml"), ("log_sha256", work/"build.log"),
                      ("jdk", jdk.parent/"release"), ("classpath_sha256", module/"target/runtime.cp")]:
        if not file.is_file() or record.get(key) != digest(file):
            issues.append(f"missing or changed build input: {key}")
    if not issues:
        try:
            order = maven_classpath(paths, own, module/"target/runtime.cp", work/"src")
            if record.get("runtime_order") != order:
                issues.append("runtime classpath order changed")
        except (ValueError, OSError) as exc:
            issues.append(str(exc))
    return issues


def runtime_jars(work, jdk, paths, versioned):
    if not versioned:
        return {}
    outputs = {g: work/f"runtime-{i}.jar" for i, g in enumerate(versioned)}
    table(work, "jars.tsv", [(paths[g], p) for g, p in outputs.items()])
    subprocess.run([jdk/"java", "-cp", work, "RuntimeJar", work/"jars.tsv"],
                   check=True, timeout=600)
    return outputs


def class_name(sig):
    return sig[1:sig.index(":")]


def select(methods, limit, seed):
    if limit is None or limit >= len(methods):
        return sorted(methods)
    def rank(sig):
        return hashlib.sha256(f"{seed}\0{sig}".encode()).digest()
    return sorted(methods, key=rank)[:limit]


def discover(archive, prefix, module, methods, own):
    launch = {}
    for filename in sorted(archive.namelist()):
        rel = filename.removeprefix(prefix)
        if not re.fullmatch(r"bin/[^/]+", rel):
            continue
        for number, line in enumerate(archive.read(filename).decode(errors="replace").splitlines(), 1):
            if re.match(r'^\s*(?:exec\s+)?["\x27]?(?:java|\$JAVA|\$\{JAVA\})["\x27]?\s', line):
                match = re.search(r"(?:^|\s)((?:[\w$]+\.)+[\w$]+)(?=\s|$)", line)
                if match:
                    launch.setdefault(match[1], []).append(f"{rel}#L{number}")
    roots = {level: {} for level in LEVELS}
    sources = {}
    for line in sorted(methods.splitlines()):
        level, gav, sig, name, first = line.split("\t")
        cls = sig[1:sig.index(":")]
        if level == "application":
            evidence = launch.get(cls, [])
            if gav != own:
                level = "dependency"
        elif level == "callback":
            evidence = [f"{gav} {cls} overrides HttpServlet.{name} (bytecode line {first})"]
        else:
            if gav != own or int(first) < 1:
                continue
            rel = (Path(module) / "src/main/java" / (cls.replace(".", "/") + ".java")).as_posix()
            if prefix + rel not in archive.NameToInfo:
                continue
            if rel not in sources:
                sources[rel] = archive.read(prefix + rel).decode(errors="replace").splitlines()
            lines = sources[rel]
            before = "\n".join(lines[:int(first)])
            start = before.rfind("/**")
            end = before.find("*/", start)
            declaration, brace, body = before[end + 2:].partition("{")
            if start < 0 or end < 0 or not brace or ";" in declaration or not re.search(
                    r"\bpublic\s+static\b[^;{}]*\b" + re.escape(name) + r"\s*\(", declaration
                    ) or "}" in body.rpartition("\n")[0]:
                continue
            evidence = [rel + "#L" + str(before.count("\n", 0, start) + 1)]
        if evidence:
            roots[level][sig] = dict(owner=gav, origin="module" if gav == own else "dependency",
                                     evidence=evidence)
    matched = {class_name(s) for k in ("application", "dependency") for s in roots[k]}
    return roots, sorted(set(launch) - matched)


def table(work, name, rows):
    (work / name).write_text("".join("\t".join(map(str, row)) + "\n" for row in rows),
                             encoding="utf8")


def evaluate(work, java, roots, sinks, issues, owners, *, identical=(), hierarchy=None,
             diagnostics=None, audit=None):
    hierarchy = hierarchy or {}
    if diagnostics is None:
        diagnostics = {}
    results = {(r, g, s): dict(root=r, root_owner=rg, owner=g, signature=s, confirmation=v,
                               status="UNVERIFIED", reason="missing result")
               for rg, r, _ in roots for (g, s), v in sinks.items()}
    if not results:
        return []
    if issues:
        for item in results.values():
            item["reason"] = "classpath or provenance incomplete; see issues"
        return list(results.values())
    valid_sinks = []
    for g, s in sinks:
        if owners.get(class_name(s)) == [g] and class_name(s) not in hierarchy:
            valid_sinks.append((g, s))
        else:
            for _, r, _ in roots:
                results[r, g, s]["reason"] = "missing, ambiguous or mismatched sink ownership or hierarchy"
    valid_roots = []
    for rg, r, kind in roots:
        if owners.get(class_name(r)) == [rg] and class_name(r) not in hierarchy:
            valid_roots.append((rg, r, kind))
        else:
            for g, s in sinks:
                results[r, g, s]["reason"] = "missing, ambiguous or mismatched root ownership or hierarchy"
    if not valid_roots or not valid_sinks:
        return list(results.values())
    table(work, "roots.tsv", valid_roots)
    table(work, "sinks.tsv", valid_sinks)
    table(work, "probes.tsv", [])
    output = work / "analysis.tsv"
    output.write_text("")
    (work/"findings.tsv").write_text("")
    failure = None
    try:
        subprocess.run(java, check=True, timeout=600)
    except (subprocess.SubprocessError, OSError) as exc:
        failure = type(exc).__name__
        for item in results.values():
            if item["reason"] == "missing result":
                item["reason"] = failure
        # Discard all partial output. A diagnostic retry can never classify a pair.
        output.write_text("")
        (work/"findings.tsv").write_text("")
        retry = java[:-1] if java and java[-1] == "preflight" else java
        try:
            subprocess.run([*retry, "diagnostic"], check=True, timeout=600)
        except (subprocess.SubprocessError, OSError):
            return list(results.values())
    shared, missing, failures = {}, {}, {}
    summaries = evidence.diagnostics(work, audit)
    for _, root, _ in valid_roots:
        diagnostics[root] = dict(causes=summaries.get(root, {}))
        if failure:
            diagnostics[root]["failure"] = failure
    for line in output.read_text(encoding="utf8").splitlines():
        tag, *v = line.split("\t")
        if tag == "CHA":
            missing[v[0]] = int(v[3])
            diagnostics[v[0]].update(unresolved_methods=int(v[3]), cha_nodes=int(v[1]),
                                     asm_nodes=int(v[4]))
        if tag == "FAILURE":
            failures[v[0]] = v[1]
            diagnostics[v[0]]["failure"] = v[1]
        if tag == "BLOCKED":
            diagnostics[v[0]].update(asm_nodes=int(v[1]), unresolved_methods=int(v[2]),
                                     cha_skipped=failure or v[3])
            for g, s in valid_sinks:
                results[v[0], g, s].update(reason=failure or v[3],
                                           unresolved_declarations=int(v[2]))
        if tag == "COMMON":
            shared[v[0], v[1]] = v[2].split(" -> ") if v[2] else []
        if failure or tag != "RESULT":
            continue
        root, owner, sig, status, cha, asm, resolved = v
        item = results[root, owner, sig]
        path = shared.get((root, sig), [])
        attribution = [owners.get(class_name(node), []) for node in path]
        item.update(common=path, path_owners=attribution,
                    cha=cha.split(" -> ") if cha else [], asm=asm.split(" -> ") if asm else [],
                    resolved=resolved == "true", unresolved_declarations=missing.get(root))
        causes = summaries.get(root, {})
        if root in failures or root not in missing:
            item["reason"] = "graph failure: " + failures.get(root, "no completed graph")
        elif resolved != "true":
            item["reason"] = "unresolved sink method"
        elif any(key.startswith("AMBIGUOUS_") for key in causes):
            item["reason"] = "reachable class, hierarchy or dispatch ambiguity"
        elif missing[root] or causes:
            item["reason"] = "unresolved graph evidence"
        elif any(not hits or (len(hits) != 1 and class_name(node) not in identical)
                 or class_name(node) in hierarchy for node, hits in zip(path, attribution)):
            item["reason"] = "unverified path ownership"
        elif (status == "CANDIDATE_REACHABLE" and len(path) > 1
              and all(p and p[0] == root and p[-1] == sig for p in (path, item["cha"], item["asm"]))):
            item.update(status=status, reason="shared static candidate path")
        elif (status == "NO_PATH_FOUND" and (root, sig) in shared
              and not path and not cha and not asm):
            item.update(status=status, reason="both searches missed for this root")
        else:
            item["reason"] = "inconclusive engine evidence"
    return list(results.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("module")
    parser.add_argument("--checkout", type=Path)
    parser.add_argument("--compiled", type=Path)
    parser.add_argument("--repo", type=Path, action="append", default=[])
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--tree", type=Path)
    source.add_argument("--resolve", action="store_true", help="run Maven runtime dependency:tree")
    parser.add_argument("--export", type=Path, default=HERE.parent/"method_attribution/candidate_export.json")
    parser.add_argument("--tasks", type=Path, default=HERE.parents[1]/"data/vex_bench.jsonl")
    parser.add_argument("--tools", type=Path, default=HERE.parent/"sootup_poc/target/cp.txt")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--seed", default="0")
    parser.add_argument("--preflight", action="store_true",
                        help="skip CHA for roots already blocked by unresolved ASM evidence")
    parser.add_argument("--build-record", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("limit must be positive")
    with zipfile.ZipFile(args.archive) as archive:
        sha = archive.comment.decode()
        if not re.fullmatch("[0-9a-f]{40}", sha):
            parser.error("expected a commit-pinned GitHub ZIP")
        prefix = archive.namelist()[0].split("/")[0] + "/"
        manifest = json.loads(args.build_record.read_text(encoding="utf8")) if args.build_record else {}
        build = None
        if manifest.get("schema") == "maven-build-v1":
            if (args.resolve or args.checkout or args.tree or args.compiled or args.repo
                    or manifest.get("module_path") != args.module
                    or not re.fullmatch(r"m[\w-]+", manifest.get("workspace", ""))):
                parser.error("use the pinned module and recorded workspace without overrides")
            if manifest.get("status") != "BUILT":
                parser.error("UNVERIFIED: no successful clean build in record")
            build = TARGET/manifest["workspace"]
        checkout = build/"src" if build else args.checkout or TARGET / prefix
        module = checkout / args.module
        pom = archive.read(prefix + (Path(args.module)/"pom.xml").as_posix())
        if pom != (module/"pom.xml").read_bytes():
            parser.error("module POM differs from archive")
        tree = args.tree or module / "target/runtime.txt"
        if args.resolve:
            subprocess.run(["mvn.cmd" if os.name == "nt" else "mvn", "-B", "-ntp",
                            "-pl", args.module, "-am",
                            "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:tree",
                            "-DoutputFile=target/runtime.txt"],
                           cwd=checkout, check=True, timeout=600)
        elif not args.tree and not tree.exists():
            parser.error("missing runtime.txt; supply --tree explicitly or use --resolve")
        repos = [build/"repo"] if build else args.repo + [Path.home()/".m2/repository"]
        own, paths, gaps = runtime(tree, module, repos, args.compiled)
        model = ET.fromstring(pom)
        artifact = model.findtext("{*}artifactId")
        group, _, version = own.split(":")
        def coordinate(field):
            return model.findtext("{*}"+field) or model.findtext("{*}parent/{*}"+field)

        if own.split(":")[1] != artifact or any(
                expected and "${" not in expected and actual != expected
                for actual, expected in [(group, coordinate("groupId")), (version, coordinate("version"))]):
            parser.error("tree belongs to another module")
        label = (model.findtext("{*}name") or artifact).strip() + " " + own.split(":")[-1]
        tasks = {t["task_id"]: t["repo_url"] for t in map(json.loads, args.tasks.read_text(encoding="utf8").splitlines())
                 if t["commit_sha"] == sha and prefix == t["repo_url"].split("/")[-1]+"-"+sha+"/"}
        hashes = {g: fingerprint(p) for g, p in paths.items()}
        report = dict(schema=3, revision=sha, module=own, module_path=args.module, label=label,
                      source_sha256=digest(args.archive), live_resolution=args.resolve,
                      limit=args.limit, seed=args.seed, tree_sha256=digest(tree),
                      export_sha256=digest(args.export), tasks_sha256=digest(args.tasks),
                      build_record_sha256=digest(args.build_record) if args.build_record else None,
                      classpath=hashes, missing=gaps, tasks={})
        versioned = []
        issues = check_inputs(paths, hashes, manifest, sha, report["source_sha256"],
                              report["tree_sha256"], args.resolve, versioned)
        if own in paths and not manifest.get("artifacts", {}).get(own):
            issues.append("module output not bound to source revision")
        if gaps:
            issues.append("missing or unsupported runtime entries")
        if not paths:
            issues.append("empty runtime classpath")
        jdk = Path(os.environ["JAVA_HOME"])/"bin"
        if build:
            issues.extend(build_issues(manifest, build, module, own, paths, hashes, jdk))
            if not issues:
                order = ([own] if own in paths else []) + manifest["runtime_order"]
                paths = {g: paths[g] for g in order}
                report["runtime_order"] = order
        tools = args.tools.read_text().strip()
        report["tools"] = dict(runner=digest(Path(__file__)), analyzer=digest(HERE/"Pilot.java"),
                               evidence=digest(Path(evidence.__file__)),
                               jdk=digest(jdk.parent/"release"), runtime_jar=digest(HERE/"RuntimeJar.java"),
                               jars=[digest(Path(p)) for p in tools.split(os.pathsep)])
        TARGET.mkdir(exist_ok=True)
        sidecar = args.output.with_suffix(".findings.tsv.gz")
        with tempfile.TemporaryDirectory(dir=TARGET) as tmp, gzip.open(
                sidecar, "wt", encoding="utf8", compresslevel=3) as audit:
            audit.write("root\tengine\tcause\tmethod\tcaller\tdetail\n")
            work = Path(tmp)
            subprocess.run([jdk/"javac", "-proc:none", "-cp", tools, "-d", work,
                            HERE/"Pilot.java", HERE/"RuntimeJar.java"], check=True)
            java = [jdk/"java", "-Xmx3g", "-cp", str(work)+os.pathsep+tools, "Pilot", work]
            overlays = runtime_jars(work, jdk, paths, versioned)
            report["runtime_views"] = {g: digest(p) for g, p in overlays.items()}
            effective = {g: overlays.get(g, p) for g, p in paths.items()}
            table(work, "locations.tsv", effective.items())
            subprocess.run(java + ["discover"], check=True, timeout=600)
            report["preflight"] = args.preflight
            if args.preflight:
                java.append("preflight")
            owners, duplicates, identical, hierarchy, dispatch = evidence.definitions(
                (work/"owners.tsv").read_text(encoding="utf8"))
            conflicts = sorted(duplicates.keys() - identical)
            normalized = evidence.canonicalize(work, effective, duplicates, identical)
            table(work, "locations.tsv", normalized.items())
            table(work, "risks.tsv", [(kind, n, witness) for kind, mapping in
                  (("class", hierarchy), ("dispatch", dispatch)) for n, witness in mapping.items()])
            report.update(duplicate_hashes=duplicates, identical_classes=sorted(identical),
                          conflicting_classes=conflicts, inputs_verified=not issues,
                          duplicate_classes={n: owners[n] for n in duplicates})
            found, unmatched = discover(archive, prefix, args.module,
                                         (work/"methods.tsv").read_text(encoding="utf8"), own)
            chosen = {k: select(methods, args.limit, args.seed) for k, methods in found.items()}
            report.update(unmatched_launchers=unmatched, discovered=found, issues=issues,
                          selected=chosen, classpath_verified=not issues and not conflicts)
            rows = json.loads(args.export.read_text(encoding="utf8"))["candidates"]
            for task in sorted(tasks):
                subset = [m for m in rows if m["task_id"] == task]
                if not subset:
                    continue
                sinks, excluded = candidates(subset, label)
                data = dict(exported=len(subset), excluded=excluded,
                            eligible=[dict(owner=g, signature=s, confirmation=v,
                                           observed_owners=owners.get(class_name(s), []))
                                      for (g, s), v in sinks.items()])
                report["tasks"][task] = data
                for level, methods in found.items():
                    names = chosen[level]
                    kind = "main" if level in ("application", "dependency") else level
                    selected = [(methods[s]["owner"], s, kind) for s in names]
                    diagnostics = {}
                    results = evaluate(work, java, selected, sinks, issues, owners,
                                       identical=identical, hierarchy=hierarchy,
                                       diagnostics=diagnostics, audit=audit)
                    data[level] = dict(roots=names, skipped=len(methods)-len(names),
                                       results=results, diagnostics=diagnostics)
            if not report["tasks"]:
                parser.error("no exported task matches archive")
    report["findings"] = dict(file=sidecar.name, sha256=digest(sidecar))
    args.output.write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")


if __name__ == "__main__":
    main()
