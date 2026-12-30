"""Phase 5. Join advisory candidates to saved Layer 3 evidence without launching Java analysis."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from apps.vulnerability_analysis.services import mapper
from .pipeline import CACHE, read_reachability
from .ownership import OwnershipIndex


def evidence(cache, advisory, online, fallback_ids=(), snapshot=None):
    candidates = []
    for key in (advisory, *fallback_ids):
        if key and key not in candidates:
            if not re.fullmatch(r"CVE-\d{4}-\d+|GHSA-[\w-]+", key):
                continue
            candidates.append(key)
    if not candidates:
        raise ValueError("Unsupported advisory ID")
    for key in candidates:
        cached = cache / (key + ".json")
        if cached.exists():
            return json.loads(cached.read_text(encoding="utf8"))
    if snapshot is not None:
        last = None
        for key in candidates:
            commits, prs, affected_pkgs, docs, errors = snapshot.get_osv_info(key)
            if not docs:
                last = dict(docs=docs, row=dict(ast_methods=[], errors=[]), errors=errors)
                continue
            if not online:
                return dict(docs=docs, row=dict(ast_methods=[], errors=[]), errors=errors)
            row = (mapper.fetch_diff(key, osv_info=(commits, prs, affected_pkgs, docs, []),
                                     gh_cache=cache)
                   if commits or prs
                   else dict(ast_methods=[], errors=[]))
            last = dict(docs=docs, row=row, errors=errors)
            if not errors and not row["errors"]:
                (cache / (key + ".json")).write_text(json.dumps(last), encoding="utf8")
            return last
        return last
    if not online:
        return json.loads((cache / (candidates[0] + ".json")).read_text(encoding="utf8"))
    last = None
    with mapper.requests.Session() as session:
        for key in candidates:
            commits, prs, affected_pkgs, docs, errors = mapper.collect_osv_info(key, session)
            if not docs:
                last = dict(docs=docs, row=dict(ast_methods=[], errors=[]), errors=errors)
                continue
            row = (mapper.fetch_diff(key, osv_info=(commits, prs, affected_pkgs, docs, []),
                                     gh_cache=cache)
                   if commits or prs
                   else dict(ast_methods=[], errors=[]))
            last = dict(docs=docs, row=row, errors=errors)
            if not errors and not row["errors"]:
                (cache / (key + ".json")).write_text(json.dumps(last), encoding="utf8")
            return last
    return last


def _fallback_ids(report, gav, advisory):
    osv_entry = (report.get("osv") or {}).get(gav) or {}
    ids = []
    for item in osv_entry.get("advisories") or []:
        canonical = item.get("id")
        if canonical and canonical != advisory and (
            advisory == canonical or advisory in (item.get("cves") or ())
        ):
            if canonical not in ids:
                ids.append(canonical)
    return tuple(ids)


def _classify_absent_descriptor(jar, class_fqn):
    """Distinguish confirmed class absence from method absence and failed JAR inspection."""
    class_entry = class_fqn.replace(".", "/") + ".class"
    try:
        with ZipFile(jar) as archive:
            names = archive.namelist()
    except (OSError, BadZipFile):
        return "CLASS_INSPECTION_FAILED"
    if class_entry not in names:
        return "CLASS_ABSENT_IN_JAR"
    return "METHOD_ABSENT_IN_VERSION"


def _artifact_verifier(verifiers, gav, jar, verified_hashes=None):
    """Share a JarBytecodeVerifier only across identical (gav, resolved path, sha256) identities."""
    resolved = Path(jar).resolve()
    sha = verified_hashes.get(str(resolved)) if verified_hashes else None
    if sha is None:
        with resolved.open("rb") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
    key = (gav, str(resolved), sha)
    if key not in verifiers:
        verifiers[key] = mapper.JarBytecodeVerifier(gav, resolved)
    return verifiers[key]


def check_descriptor(owners, gav, jar, key, signature, overlays, verifiers=None, verified_hashes=None):
    def same_signature(runtime):
        if runtime not in overlays:
            if verifiers is not None:
                overlays[runtime] = _artifact_verifier(verifiers, gav, runtime, verified_hashes=verified_hashes)
            else:
                overlays[runtime] = mapper.JarBytecodeVerifier(gav, runtime)
        return overlays[runtime].verify_method(gav, *key) == [signature]

    return owners.check(key[0], gav, jar, runtime_signature=same_signature)


def match_pair(gav, advisory, jar, application, role, data, cache, owners, online=False,
               verifiers=None, verified_hashes=None, session=None, snapshots=None):
    parts = gav.split(":")
    package, version = (f"{parts[0]}:{parts[1]}", parts[3]) if len(parts) == 4 else gav.rsplit(":", 1)
    docs = [d for d in data["docs"] if not d.get("withdrawn")
            and advisory in [d["id"], *d.get("aliases", [])]]
    state = mapper.check_osv_affected_version(docs, package, version)
    row = data["row"]
    out = dict(version=state, candidates=[], missing=[], ambiguous=[],
               errors=data["errors"] + row["errors"])
    if state != "AFFECTED":
        out["missing"].append("Affected version not verified")
        return out
    refs = {r["url"].strip() for doc in docs for r in doc.get("references", []) if r.get("url")}
    if not row["ast_methods"]:
        out["missing"].append("No linked production Java method diff")
        return out
    verifier = (
        _artifact_verifier(verifiers, gav, jar, verified_hashes=verified_hashes)
        if verifiers is not None else mapper.JarBytecodeVerifier(gav, jar)
    )
    overlays = {}
    ready = []
    for ast in row["ast_methods"]:
        name = ast["class_fqn"]
        key = [name, ast["method_name"], ast["param_types"]]
        if ast["commit_url"] not in refs:
            out["missing"].append([key, "Unlinked reference"])
            continue
        sigs = verifier.verify_method(gav, *key)
        if len(sigs) != 1:
            out["ambiguous" if sigs else "missing"].append([key, sigs or "Descriptor absent"])
            if not sigs:
                out.setdefault("descriptor_diagnostics", []).append({
                    "method": key,
                    "reason": "Descriptor absent",
                    "classification": _classify_absent_descriptor(jar, name),
                })
            continue
        decision = check_descriptor(owners, gav, jar, key, sigs[0], overlays,
                                    verifiers=verifiers, verified_hashes=verified_hashes)
        if decision["kind"] != "SINGLE":
            out.setdefault("ownership", []).append(dict(
                method=key, signature=sigs[0], reference=ast["commit_url"], **decision))
        if decision["kind"] in ("IDENTICAL", "CONFLICTING"):
            out["ambiguous"].append([key, decision["reason"]])
        if not decision["eligible"]:
            if decision["kind"] != "CONFLICTING":
                out["missing"].append([key, decision["reason"]])
            continue
        if (ast.get("file_status") or "").lower() == "removed":
            out["missing"].append([key, "File removed in fix commit; after-side snapshot absent"])
            continue
        try:
            ref = mapper.sources(row, ast)
            for side in ("before", "after"):
                url = mapper.raw(ref, side)
                if not url:
                    raise ValueError("Missing source revision")
                path = cache / hashlib.sha256(url.encode()).hexdigest()
                if not path.exists() and online:
                    getter = session.get if session is not None else mapper.requests.get
                    response = getter(url, timeout=20)
                    response.raise_for_status()
                    path.write_bytes(response.content)
                if not path.exists():
                    raise ValueError("Missing source snapshot")
            ready.append(ast)
        except (ValueError, OSError, StopIteration) as exc:
            out["missing"].append([key, str(exc) or "Missing commit"])
    if ready:
        result = mapper.map_candidates(dict(row, ast_methods=ready), advisory, gav, jar,
                                       application, role, cache, refs, state,
                                       verifier=verifier, snapshots=snapshots)
        out["missing"].extend(result["excluded"])
        for candidate in result["verified_methods"]:
            # Descriptor and diff agreement cannot distinguish identical providers.
            # Keep this evidence out of both the attributed counts and path join.
            cls_kind = owners.classify(candidate["class_fqn"])
            if cls_kind != "SINGLE":
                out.setdefault("unattributed_candidates", []).append(dict(
                    candidate,
                    resolution_status="UNVERIFIED",
                    attribution="UNVERIFIED",
                    reachability="UNVERIFIED",
                    ownership_kind=cls_kind,
                    bytecode_reachability="UNVERIFIED",
                ))
            else:
                out["candidates"].append(candidate)
    return out


def _reconstruct_witness(sig, parents, root_of, valid_roots):
    """Return a verified witness path starting at a root in reachable.tsv, or None if broken."""
    if sig not in parents:
        return None
    root = root_of.get(sig)
    if valid_roots is not None and root not in valid_roots:
        return None
    path = []
    seen = set()
    cur = sig
    while cur:
        if cur in seen or cur not in parents:
            return None
        seen.add(cur)
        path.append(cur)
        cur = parents[cur]
    if not path or path[-1] != root:
        return None
    return path[::-1]


def join(work, layer, pairs):
    targets = {}
    unattributed_targets = {}
    layer_complete = layer.get("status") == "COMPLETE"
    valid_roots = set(layer["roots"]) if "roots" in layer else None

    for pair in pairs:
        for m in pair["candidates"]:
            if m["owner_artifact"] != pair["owner"] or m["method_existence_status"] != "JAR_VERIFIED":
                raise ValueError("Inconsistent mapping owner or descriptor")
            m["reachability"] = "NO_PATH_OBSERVED" if layer_complete else "UNVERIFIED"
            targets.setdefault((pair["owner"], m["soot_signature"]), []).append(m)

        for m in pair.get("unattributed_candidates") or []:
            # Preserve strict separation: never modify attribution or reachability here.
            sig = m.get("soot_signature")
            verified_sig = bool(sig) and m.get("method_existence_status") == "JAR_VERIFIED"
            identical_owner = m.get("ownership_kind") == "IDENTICAL"
            if verified_sig and identical_owner:
                m["bytecode_reachability"] = "NO_PATH_OBSERVED" if layer_complete else "UNVERIFIED"
                unattributed_targets.setdefault(("IDENTICAL", sig), []).append(m)
            else:
                m["bytecode_reachability"] = "UNVERIFIED"

    if (not targets and not unattributed_targets) or not (work / "reachable.tsv").exists():
        return
    parents = {}
    root_of = {}
    with (work / "reachable.tsv").open(encoding="utf8") as stream:
        for line in stream:
            root, owner, sig, parent = line.rstrip("\r\n").split("\t")
            parents[sig] = parent
            root_of[sig] = root
            matches = targets.pop((owner, sig), [])
            if matches:
                path = _reconstruct_witness(sig, parents, root_of, valid_roots)
                if path is not None:
                    for match in matches:
                        match.update(reachability="CHA_PATH", witness=path)
            u_matches = unattributed_targets.pop((owner, sig), [])
            if u_matches:
                path = _reconstruct_witness(sig, parents, root_of, valid_roots)
                if path is not None:
                    for match in u_matches:
                        match.update(bytecode_reachability="CHA_PATH", bytecode_witness=path)

def analyze(report, work, folder, online=False, snapshot=None):
    own = report["application"]
    if folder.resolve() != (CACHE / "maven-central/applications" / Path(*own.split(":"))).resolve():
        raise ValueError("Application cache mismatch")
    hashes = json.loads((folder / "sha256.json").read_text())
    verified_hashes = {}
    for k, digest in hashes.items():
        target = folder / k
        with target.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Invalid cached artifact {k}")
        verified_hashes[str(target.resolve())] = digest
    paths = {}
    for line in (work / "jars.tsv").read_text().splitlines():
        src, dst = line.split("\t")
        paths[Path(dst)] = Path(src)
    jars = {}
    for line in (work / "locations.tsv").read_text().splitlines():
        gav, dst = line.split("\t")
        jars[gav] = paths[Path(dst)]
    import os
    cp = list(map(Path, (folder / "runtime.cp").read_text().strip().split(os.pathsep)))
    if list(jars) != [own, *report["runtime_order"]] or list(jars.values())[1:] != cp:
        raise ValueError("Layer 3 classpath mismatch")
    for gav, jar in jars.items():
        g, a, *classifier, v = gav.split(":")
        filename = "-".join([a, v, *classifier]) + ".jar"
        if gav == own:
            valid = jar == folder.resolve() / filename and filename in hashes
        else:
            valid = (str(jar) in hashes and jar.as_posix().endswith(
                "/" + "/".join([*g.split("."), a, v, filename])))
        if not valid:
            raise ValueError(f"Unverified JAR for {gav}")
    layer = report["layer3"]
    if (work / "counts.tsv").exists():
        replay = read_reachability(work, jars, own, lambda: None)
        if any(layer.get(k) != v for k, v in replay.items()):
            raise ValueError("Reachability replay mismatch")
    else:
        layer = dict(status="UNVERIFIED", reasons=["Missing reachability evidence"])
    owners = OwnershipIndex.load(work, jars, report["graph"])
    cache = CACHE / "maven-central/phase5"
    cache.mkdir(exist_ok=True)
    pairs, skipped = [], []
    verifiers = {}
    snapshots = {}
    with mapper.requests.Session() as http_session:
        for gav, advisory in sorted(set(map(tuple, report["affected_pairs"]))):
            scope = report["layer1"][gav]["status"]
            if scope != "RUNTIME":
                skipped.append([gav, advisory, scope])
                continue
            try:
                if gav not in jars or report["osv"][gav]["status"] != "AFFECTED":
                    raise ValueError("Missing affected runtime artifact")
                fallbacks = _fallback_ids(report, gav, advisory)
                result = match_pair(gav, advisory, jars[gav], own, report["graph"][gav]["scope"],
                                    evidence(cache, advisory, online, fallback_ids=fallbacks,
                                             snapshot=snapshot),
                                    cache, owners, online, verifiers=verifiers,
                                    verified_hashes=verified_hashes, session=http_session,
                                    snapshots=snapshots)
            except (OSError, ValueError, KeyError, BadZipFile, subprocess.SubprocessError) as exc:
                result = dict(candidates=[], missing=["Mapping unavailable"], ambiguous=[], errors=[str(exc)])
            pairs.append(dict(owner=gav, advisory=advisory, **result))
    if (work / "counts.tsv").exists():
        join(work, layer, pairs)
    else:
        for pair in pairs:
            for candidate in pair["candidates"]:
                candidate["reachability"] = "UNVERIFIED"
    return dict(application=own, reachability=layer["status"], reasons=layer["reasons"],
                skipped=skipped, pairs=pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--work", type=Path, help="Validated Layer 3 replay directory")
    parser.add_argument("--online", action="store_true")
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf8"))
    work = args.work or args.report.parent
    if args.work:
        report["layer3"] = json.loads((work / "result.json").read_text())
    result = analyze(report, work, args.report.parent.parent, args.online)
    output = work / "phase5.json"
    output.write_text(json.dumps(result, indent=2), encoding="utf8")
    print(output)
