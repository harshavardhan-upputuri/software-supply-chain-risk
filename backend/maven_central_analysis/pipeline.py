"""Run from backend with python -m maven_central_analysis.pipeline GROUP ARTIFACT VERSION."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from zipfile import ZipFile

import django

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".validation-cache"
ENGINE = HERE.parent / "apps/vulnerability_analysis/services/engine"


def load_graph(folder, own, repo, p, runner, *, phase1_only=False):
    group, artifact, version = own.split(":")
    base = folder / f"{artifact}-{version}"
    jar = Path(str(base) + ".jar")
    sources = Path(str(base) + "-sources.jar")
    pom = Path(str(base) + ".pom")
    tree, cp = folder / "dependency-tree.txt", folder / "runtime.cp"
    hashes = p.read_json(folder / "sha256.json")

    def verify(path):
        key = path.name if path.parent == folder else str(path)
        if hashes.get(key) != runner.digest(path):
            raise ValueError(f"Unverified cached input {path}")

    for path in ((tree,) if phase1_only else (jar, sources, pom, tree, cp)):
        verify(path)
    resolver = p.MavenDependencyResolver(local_repo_dirs=[repo], allow_maven_cli=False, offline=True)
    text = tree.read_text(encoding="utf8")
    root, = resolver._parse_dependency_tree_text(text)
    if len(root["nodes"]) != sum(bool(line.strip()) for line in text.splitlines()) - 1:
        raise ValueError("Unparsed lines in Maven dependency tree")
    if (root["group_id"], root["artifact_id"], root["version"]) != (group, artifact, version):
        raise ValueError("Cached dependency tree belongs to a different release")
    nodes, expected = {}, {}
    for n in root["nodes"]:
        g, a, v, classifier = (n[k] for k in ("group_id", "artifact_id", "version", "classifier"))
        gav = ":".join(filter(None, (g, a, classifier, v)))
        if gav in nodes:
            raise ValueError(f"Duplicate dependency {gav}")
        nodes[gav] = n
        if n["scope"] in ("compile", "runtime") and n["dep_type"] != "pom":
            filename = f"{a}-{v}" + (f"-{classifier}" if classifier else "") + ".jar"
            expected[repo / g.replace(".", "/") / a / v / filename] = gav
    if phase1_only:
        return nodes, None, {}, {}, None
    paths = {own: jar}
    for entry in cp.read_text(encoding="utf8").strip().split(os.pathsep):
        if entry:
            path = Path(entry)
            gav = expected.pop(path)
            verify(path)
            paths[gav] = path
    if expected:
        raise ValueError(f"Missing runtime dependencies {list(expected.values())}")
    resolution = p.MavenProjectResolution(
        resolution_method="MAVEN_CLI_DEPENDENCY_TREE", resolution_mode="OFFLINE",
        resolution_completeness="COMPLETE", dependency_tree_sha256=runner.digest(tree),
        application_dependencies=resolver._build_records_from_cli_tree([root], {}, {}))
    return nodes, resolution, paths, {"pom.xml": pom.read_text(encoding="utf8")}, sources


_BINARY_RESOURCE_EXTENSIONS = frozenset({
    ".gif", ".png", ".jpg", ".jpeg", ".bmp", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".dll", ".so", ".dylib", ".exe", ".jnilib", ".a", ".lib", ".o",
    ".zip", ".jar", ".war", ".ear", ".gz", ".bz2", ".xz", ".zst", ".tar",
    ".pdf", ".bin", ".dat", ".ser", ".kotlin_module", ".jmod",
    ".p12", ".jks", ".keystore", ".cer", ".der", ".crt",
})


def source_inputs(sources, jar):
    java, resources, gaps = {}, {}, []
    with ZipFile(sources) as archive:
        for name in archive.namelist():
            if name.endswith(".java") and not name.startswith("META-INF/"):
                try:
                    java["src/main/java/" + name] = archive.read(name).decode("utf8")
                except UnicodeError:
                    gaps.append(name)
    with ZipFile(jar) as archive:
        for name in archive.namelist():
            if name.endswith(("/", ".class")):
                continue
            lower = name.lower()
            suffix = Path(lower).suffix
            if suffix in _BINARY_RESOURCE_EXTENSIONS:
                continue
            raw = archive.read(name)
            try:
                text = raw.decode("utf8")
            except UnicodeError:
                if suffix == ".properties":
                    # Java .properties files default to ISO-8859-1.
                    text = raw.decode("latin-1")
                else:
                    gaps.append(name)
                    continue
            resources["src/main/resources/" + name] = text
    if not java:
        gaps.append("No production sources")
    return java, resources, gaps


ENTRY_POLICIES = ("cli", "framework", "library")
LAYER3_PREP_SECONDS = 300
LAYER3_SECONDS = 600


def _last_graph_profile(work):
    profile_path = work / "graph-profile.tsv"
    if not profile_path.is_file():
        return None
    try:
        lines = [line.strip() for line in profile_path.read_text(encoding="utf8").splitlines() if line.strip()]
        return lines[-1].split("\t")[0] if lines else None
    except OSError:
        return None


def sootup(work, paths, own, runner, policy="cli"):
    from .analysis_classpath import prepare
    from .runtime_cache import materialize
    if policy not in ENTRY_POLICIES:
        raise ValueError(f"Unknown entry-point policy: {policy}")
    start = time.monotonic()
    deadline = start + LAYER3_PREP_SECONDS
    current_stage = "setup"
    profile = {}

    def mark(stage):
        profile[stage] = round(time.monotonic() - start, 4)
        (work/"layer3-profile.json").write_text(json.dumps(profile, indent=2), encoding="utf8")
    log_path = work/"sootup.log"

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    try:
        if not paths or next(iter(paths)) != own:
            raise ValueError("Expected application JAR first in the ordered classpath")
        tools = (CACHE/"vulnerability/tools.txt").read_text().strip()
        jdk = Path(os.environ["JAVA_HOME"])/"bin"
        with log_path.open("w", encoding="utf8") as log:
            def execute(cmd):
                subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=remaining())

            # Bound helper compilation, overlays, and deduplication separately from CHA.
            flags = ["-Xms32m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1"]
            current_stage = "helpers_compile"
            execute([jdk/"javac", "-J-Xmx512m", *["-J"+f for f in flags], "-proc:none",
                     "-cp", tools, "-d", work, ENGINE/"Pilot.java", ENGINE/"RuntimeJar.java",
                     HERE/"CentralGraph.java"])
            mark("helpers_ready")
            current_stage = "overlays"
            jars = {g: work/f"runtime-{i}.jar" for i, g in enumerate(paths)}
            runner.table(work, "jars.tsv", [(paths[g], path) for g, path in jars.items()])
            profile["runtime_cache"] = materialize(
                work, paths, jars, CACHE/"maven-central/runtime-overlays", jdk, flags, execute, remaining)
            runner.table(work, "locations.tsv", jars.items())
            mark("overlays_ready")
            current_stage = "deduplication"
            profile["deduplication"] = prepare(work, paths, remaining)
            mark("classpath_ready")
            current_stage = "central_graph"
            deadline = time.monotonic() + LAYER3_SECONDS
            execute([jdk/"java", "-Xms32m", "-Xmx2g", "-cp", str(work)+os.pathsep+tools,
                     "CentralGraph", work, own, paths[own], policy])
        mark("graph_process_finished")
        current_stage = "evidence_validation"
        result = read_reachability(work, paths, own, remaining)
        remaining()
        mark("evidence_validated")
        return dict(policy=policy, **result)
    except (TimeoutError, subprocess.TimeoutExpired):
        mark("timeout")
        last_phase = _last_graph_profile(work)
        reason = (
            f"Layer 3 exceeded {current_stage} deadline "
            f"(prep={LAYER3_PREP_SECONDS}s, cha={LAYER3_SECONDS}s)"
        )
        if last_phase:
            reason += f"; last graph-profile phase: {last_phase}"
    except subprocess.CalledProcessError as exc:
        with log_path.open(encoding="utf8", errors="replace") as stream:
            detail = next((line.strip() for line in stream if "Exception" in line or "Error" in line
                           or "error:" in line), "see sootup.log")
        reason = f"{Path(exc.cmd[0]).name} exited {exc.returncode}: {detail}"
    except (OSError, KeyError, ValueError) as exc:
        reason = f"{type(exc).__name__}: {exc}"
    return dict(status="UNVERIFIED", policy=policy, reasons=[reason], roots=[], diagnostics={},
                dependencies={g: dict(status="UNVERIFIED", method_count=None, witness=[])
                              for g in paths if g != own})


def read_reachability(work, paths, own, remaining):
    root_count, methods, edges, rows = map(int, (work/"counts.tsv").read_text().split())
    if not (0 < root_count <= 512 and root_count <= methods <= rows <= 1_000_000 and edges >= 0):
        raise ValueError("Invalid graph size or evidence limit exceeded")
    reached = {g: set() for g in paths}
    roots, gaps, examples = set(), Counter(), {}
    parents, root_of, count = {}, {}, 0
    # Multi-source BFS emits all roots first, then parents before children.
    with (work/"reachable.tsv").open(encoding="utf8") as stream:
        for count, line in enumerate(stream, 1):
            if count % 1024 == 0:
                remaining()
            root, owner, method, parent = line.rstrip("\r\n").split("\t")
            if not parent:
                if root in roots or method != root or owner != own:
                    raise ValueError("Invalid or non-application root evidence")
                roots.add(root)
            elif parent not in parents or method in parents or root_of[parent] != root:
                raise ValueError("Missing predecessor or duplicate method within a root")
            parents[method] = parent
            root_of[method] = root
            if owner not in reached:
                gaps[owner] += 1
                continue
            reached[owner].add(method)
            if owner != own and owner not in examples:
                witness = []
                while method:
                    witness.append(method)
                    method = parents[method]
                examples[owner] = witness[::-1]
    if count != rows or len(roots) != root_count or len(parents) != methods:
        raise ValueError("Incomplete SootUp evidence")
    non_blocking_kinds = ("PLATFORM", "INHERITED_PLATFORM", "IDENTICAL")
    unresolved_by_kind = {k: gaps[k] for k in sorted(gaps) if k not in non_blocking_kinds}
    unresolved_total = sum(unresolved_by_kind.values())
    reasons = [f"{kind}: {count} unresolved root-method records"
               for kind, count in unresolved_by_kind.items()]
    coverage = dict(
        total_methods=methods,
        resolved_methods=methods - unresolved_total,
        unresolved_methods=unresolved_total,
        unresolved_ratio=round(unresolved_total / methods, 6) if methods else None,
        unresolved_by_kind=unresolved_by_kind,
    )
    absent = "UNVERIFIED" if reasons else "NO_PATH_OBSERVED"
    result = {g: dict(status="CHA_PATH" if hits else absent, method_count=len(hits),
                      witness=examples.get(g, [])) for g, hits in reached.items() if g != own}
    return dict(status="UNVERIFIED" if reasons else "COMPLETE", reasons=reasons,
                roots=sorted(roots), unique_methods=methods, unique_edges=edges,
                diagnostics=dict(gaps), coverage=coverage, dependencies=result)


def run(group, artifact, version, *, phase1_only=False, policy="cli", phase5=False,
        on_layer3_saved=None):
    for value in (group, artifact, version):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", value) or ".." in value:
            raise ValueError("Invalid Maven coordinate")
    from django.conf import settings
    if not settings.configured:
        os.environ["DJANGO_SETTINGS_MODULE"] = "maven_central_analysis.research_settings"
    django.setup()
    from . import graphs
    from apps.vulnerability_analysis.services import pipeline as p
    from apps.vulnerability_analysis.services.engine import runner

    own = f"{group}:{artifact}:{version}"
    folder = CACHE/"maven-central/applications"/group/artifact/version
    # Keep Phase 1 usable on metadata-only caches. Full analysis requires verified binaries.
    if not phase1_only or not (folder/"sha256.json").exists():
        from .acquire import acquire
        acquire(group, artifact, version)
    repo = Path.home()/".m2/repository"
    if (folder/"acquisition.json").is_file():
        repo = Path(p.read_json(folder/"acquisition.json")["repository"])
    work = Path(tempfile.mkdtemp(dir=folder, prefix="phase1-" if phase1_only else "analysis-"))
    report = dict(application=own, seconds={}, errors={})
    print(work, flush=True)

    @contextmanager
    def stage(name):
        start = time.perf_counter()
        try:
            yield
        except Exception as exc:
            report["errors"][name] = str(exc)
            raise
        finally:
            report["seconds"][name] = round(time.perf_counter()-start, 3)
            (work/"report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf8")
            print(name, report["seconds"][name], flush=True)

    with stage("graph"):
        nodes, resolution, paths, manifests, sources = load_graph(
            folder, own, repo, p, runner, phase1_only=phase1_only)
        graphs.prepare_database()
        original = graphs.build(own)
        maven = graphs.build(own, graphs.ResolvedTree(own, nodes))
        if maven["status"] != "COMPLETE" or maven["depths"] != {g: n["depth"] for g, n in nodes.items()}:
            raise ValueError("Persisted Maven graph differs from resolved tree")
        comparison = graphs.compare(original, maven, nodes)
        report.update(graph=nodes, original_graph=original, maven_graph=maven, comparison=comparison)
        if comparison["status"] != "COMPARED":
            report["errors"]["original_graph"] = comparison["reasons"]
        if not phase1_only:
            report["runtime_order"] = list(paths)[1:]
    with stage("osv"):
        for label, graph in (("osv", maven), ("original_osv", original)):
            if graph["status"] != "COMPLETE":
                continue
            report[label] = graphs.scan(graph)
            for gav, check in report[label].items():
                if check["status"] == "UNVERIFIED":
                    report["errors"][label+":"+gav] = check["reason"]
        report["affected_pairs"] = maven["affected_pairs"]
    if phase1_only:
        return report
    with stage("layer1"):
        scopes = report["layer1"] = {}
        for gav, n in nodes.items():
            scopes[gav] = p.Layer1ScopeFilter.evaluate_scope(
                n["group_id"]+":"+n["artifact_id"], manifests, "MAVEN", n["version"],
                maven_resolution=resolution)
    with stage("layer2"):
        from apps.reachability_analysis.services.maven_package_resolver import extract_pom_shade_relocations
        java, resources, gaps = source_inputs(sources, paths[own])
        report.update(source_files=len(java), source_gaps=gaps)
        resolver = p.MavenPackageResolver(local_repo_dirs=[repo], allow_maven_download=False)
        parsed = {}
        ancestor_scan_cache = {}
        resource_evidence_cache = {}
        pom_relocations = extract_pom_shade_relocations(manifests)
        imports = report["layer2"] = {}
        for gav, n in nodes.items():
            imports[gav] = p.ImportScan.scan_imports(
                n["group_id"]+":"+n["artifact_id"], java, "MAVEN", l1_result=scopes[gav],
                resolved_version=n["version"], manifests=manifests, resource_files=resources,
                scan_complete=not gaps, scan_gaps=gaps, local_repo_dirs=[repo],
                parsed_java_cache=parsed, package_resolver=resolver,
                pom_relocations=pom_relocations, ancestor_scan_cache=ancestor_scan_cache,
                resource_evidence_cache=resource_evidence_cache)
    with stage("layer3"):
        # Never filter the bytecode graph by imports or advisory results.
        report["layer3"] = sootup(work, paths, own, runner, policy)
        if report["layer3"]["status"] == "UNVERIFIED":
            report["errors"]["layer3"] = report["layer3"]["reasons"]
    if on_layer3_saved is not None:
        on_layer3_saved(work)
    if phase5:
        from .mapper_adapter import analyze
        with stage("phase5"):
            report["phase5"] = analyze(report, work, folder, online=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("group", "artifact", "version"):
        parser.add_argument(arg)
    parser.add_argument("--phase1-only", action="store_true", help="Only compare graphs and scan OSV")
    parser.add_argument("--policy", choices=ENTRY_POLICIES, default="cli")
    parser.add_argument("--phase5", action="store_true", help="Map candidate methods after Layer 3")
    result = run(**vars(parser.parse_args()))
    if result["errors"]:
        raise SystemExit(str(result["errors"]))

