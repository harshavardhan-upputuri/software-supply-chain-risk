"""Sequential CSV runner. From backend: python -m maven_central_analysis.dataset releases.csv results"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import os
import platform
import time
import csv
import hashlib
import json
from pathlib import Path
import re
import tempfile

from . import pipeline


def valid(gav):
    return len(gav) == 3 and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", x)
                                 and ".." not in x for x in gav)


def coordinates(source, isolate=False):
    with source.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = ("groupId", "artifactId", "version")
        if "group_id" in (reader.fieldnames or ()):
            fields = ("group_id", "artifact_id", "version")
        if not set(fields).issubset(reader.fieldnames or ()):
            raise ValueError("CSV requires groupId,artifactId,version")
        for row in reader:
            gav = tuple((row[k] or "").strip() for k in fields)
            if not isolate and not valid(gav):
                raise ValueError(f"Invalid coordinates on CSV line {reader.line_num}")
            yield gav


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def fingerprint():
    backend = pipeline.HERE.parent
    shared = [
        backend / "apps/dependency_graph/services/graph_builder.py",
        backend / "apps/dependency_graph/services/vulnerability_service.py",
        backend / "apps/dependency_graph/services/osv_client.py",
        backend / "apps/dependency_graph/services/deps_dev_client.py",
        backend / "apps/reachability_analysis/services/layer1_scope_filter.py",
        backend / "apps/reachability_analysis/services/layer2_import_analyzer.py",
        backend / "apps/reachability_analysis/services/maven_resolver.py",
        backend / "apps/reachability_analysis/services/maven_package_resolver.py",
        pipeline.ENGINE.parent / "pipeline.py",
        pipeline.ENGINE / "runner.py",
    ]
    files = [*(p for p in pipeline.HERE.glob("*.py") if not p.name.startswith("test_")),
             *pipeline.HERE.glob("*.java"),
             *pipeline.ENGINE.glob("*.java"), pipeline.ENGINE.parent/"mapper.py",
             pipeline.ENGINE.parent/"versions.py",
             *(p for p in shared if p.is_file())]
    return hashlib.sha256("".join(digest(p) for p in sorted(set(files))).encode()).hexdigest()


def reusable(target, manifest, name, metadata):
    try:
        saved = read(target)
        if (saved["status"] not in ("complete", "UNVERIFIED") or saved["application"] != name
                or saved["manifest_sha256"] != digest(manifest)
                or any(saved["metadata"][k] != v for k, v in metadata.items())
                or any(digest(Path(p)) != sha for p, sha in saved["evidence"].items())
                or saved["report_sha256"] != report_hash(saved["report"])):
            return None
        return saved
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        return None


def report_hash(report):
    return hashlib.sha256(json.dumps(report, default=str, sort_keys=True).encode()).hexdigest()


def live(gav, key, metadata):
    """Checkpoint expensive evidence before mapping, even if that stage is interrupted."""
    from .mapper_adapter import analyze
    cache = pipeline.CACHE / "maven-central" / "research"
    cache.mkdir(exist_ok=True)
    checkpoint = cache / (key + ".json")
    files = {}

    def remember(work):
        report = read(work/"report.json")
        if not report["layer3"].get("roots"):
            return
        files.update({str(p.resolve()): digest(p) for p in work.glob("*.tsv")})
        save(checkpoint, dict(metadata=metadata, report=report, evidence=files,
                              report_sha256=report_hash(report), work=str(work.resolve())))

    try:
        saved = read(checkpoint)
        report = saved["report"]
        work = Path(saved["work"])
        if (saved["metadata"] != metadata or report["application"] != ":".join(gav)
                or report_hash(report) != saved["report_sha256"]
                or not saved["evidence"]
                or any(digest(Path(p)) != sha for p, sha in saved["evidence"].items())):
            raise ValueError("Stale checkpoint")
    except (OSError, ValueError, KeyError, TypeError):
        report = pipeline.run(*gav, phase5=True, on_layer3_saved=remember)
        return report, list(map(Path, files)), False
    print("resuming from verified Layer 3 checkpoint", flush=True)
    start = time.perf_counter()
    report["phase5"] = analyze(report, work, work.parent, online=True)
    report["seconds"]["phase5"] = round(time.perf_counter()-start, 3)
    return report, list(map(Path, saved["evidence"])), True


def replay(folder, root, name):
    """Join archived stages by release, verifying the saved CLI tree with the existing adapter."""
    from .mapper_adapter import analyze

    def latest(pattern, accept):
        for p in sorted(folder.glob(pattern), key=lambda p: p.stat().st_mtime_ns, reverse=True):
            data = read(p)
            if data.get("application") == name and accept(data):
                return p, data
        raise ValueError("No matching cached " + pattern)

    matches = [p for p in root.glob("*/metrics.json") if read(p).get("application") == name]
    if len(matches) != 1:
        raise ValueError("Expected exactly one cached CLI evidence bundle for " + name)
    work = matches[0].parent
    layer = read(work/"result.json")
    base, report = latest("analysis-*/report.json", lambda r:
                          "layer3" in r and r["layer3"].get("roots") == layer["roots"]
                          and "layer2" in r and "layer1" in r)
    graph, baseline = latest("phase1-*/report.json", lambda r:
                             r.get("comparison", {}).get("status") == "COMPARED"
                             and r["graph"] == report["graph"]
                             and sorted(r["affected_pairs"]) == sorted(report["affected_pairs"]))
    for key in ("original_graph", "maven_graph", "comparison", "osv", "original_osv", "affected_pairs"):
        report[key] = baseline[key]
    report["errors"].update(baseline["errors"])
    report["seconds"].update(baseline["seconds"])
    report["seconds"]["layer3"] = read(matches[0])["seconds"]
    report["layer3"] = layer
    # Replay is strictly local. Fail closed on inconsistent classpath, owners or saved paths.
    start = time.perf_counter()
    report["phase5"] = analyze(report, work, folder, online=False)
    report["seconds"]["phase5"] = round(time.perf_counter()-start, 3)
    if (work/"phase5.json").exists() and read(work/"phase5.json") != report["phase5"]:
        raise ValueError("Offline mapping replay disagrees with archived Phase 5 evidence")
    evidence = [base, graph, matches[0], *work.glob("*.tsv"), work/"result.json"]
    if (work/"phase5.json").exists():
        evidence.append(work/"phase5.json")
    return report, evidence


def validate(report, name):
    if (report["application"] != name or report["layer3"]["policy"] != "cli"
            or report["phase5"]["application"] != name
            or not set(report["graph"]) == set(report["osv"]) == set(report["layer1"]) == set(report["layer2"])
            or set(report["runtime_order"]) != set(report["layer3"]["dependencies"])
            or not {"graph", "osv", "layer1", "layer2", "layer3", "phase5"} <= report["seconds"].keys()):
        raise ValueError("Inconsistent application, stages or dependency evidence")


def save(target, result):
    with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False, encoding="utf8") as f:
        json.dump(result, f, indent=2, default=str)
    Path(f.name).replace(target)


def run(source, output, evidence_root=None):
    from .acquire import acquire
    from .reporting import export, summarize

    releases = dict.fromkeys(coordinates(source, isolate=True))
    if not releases:
        raise ValueError("Empty dataset")
    output.mkdir(parents=True, exist_ok=True)
    results = []
    code = fingerprint()
    java_release = Path(os.getenv("JAVA_HOME", "")) / "release"
    java_hash = digest(java_release) if java_release.is_file() else None
    for index, gav in enumerate(releases, 1):
        name = ":".join(gav)
        key = hashlib.sha256(name.encode()).hexdigest()
        target = output / key / "result.json"
        folder = (pipeline.CACHE / "maven-central/applications").joinpath(*gav)
        manifest = folder/"sha256.json"
        print(f"[{index}/{len(releases)}]", name, flush=True)
        start = time.perf_counter()
        result = {"application": name, "status": "failed"}
        try:
            target.parent.mkdir(exist_ok=True)
            if not valid(gav):
                raise ValueError("Invalid Maven coordinates")
            if evidence_root and not (folder/"acquisition.json").is_file():
                raise ValueError("Missing cached acquisition receipt")
            result["acquisition"] = acquire(*gav, offline=bool(evidence_root))
            result["acquisition_seconds"] = round(time.perf_counter()-start, 3)
            meta = dict(code_sha256=code, python=platform.python_version(), jdk_release_sha256=java_hash,
                        mode="archived" if evidence_root else "pipeline",
                        evidence_root=str(evidence_root.resolve()) if evidence_root else None,
                        policy="cli", acquisition_sha256=digest(folder/"acquisition.json"))
            saved = reusable(target, manifest, name, meta)
            if saved:
                print("resumed", name, saved["status"], flush=True)
                results.append(saved)
                export(output, results)
                continue
            result["manifest_sha256"] = digest(manifest)
            result["metadata"] = dict(meta, recorded_utc=datetime.now(timezone.utc).isoformat(),
                                      platform=platform.platform(), java_home=os.getenv("JAVA_HOME"),
                                      timing="graph through layer3 historical, phase5 offline replay"
                                      if evidence_root else "live pipeline")
            if evidence_root:
                print("replaying cached CLI evidence and offline mapper", flush=True)
                report, evidence = replay(folder, evidence_root, name)
            else:
                report, evidence, resumed = live(gav, key, meta)
                if resumed:
                    result["metadata"]["timing"] = "graph through layer3 historical, phase5 live"
            result["report"] = report
            validate(report, name)
            if digest(manifest) != result["manifest_sha256"]:
                raise ValueError("Inputs changed during execution")
            result["evidence"] = {str(p.resolve()): digest(p) for p in evidence}
            result["metadata"]["input_sha256"] = read(manifest)
            result["report_sha256"] = report_hash(report)
            result["summary"], result["reasons"] = summarize(report)
            result["status"] = "UNVERIFIED" if result["reasons"] else "complete"
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        result["elapsed_seconds"] = round(time.perf_counter()-start, 3)
        try:
            save(target, result)
        except OSError as exc:
            result.update(status="failed", error=f"Could not persist result: {exc}")
        print(result["status"], name, result.get("error", ""), flush=True)
        results.append(result)
        export(output, results)
    save(output/"dataset.json", dict(input_sha256=digest(source), applications=len(results),
                                    statuses=dict(Counter(r["status"] for r in results)),
                                    results=[dict(application=r["application"], status=r["status"],
                                                  file=hashlib.sha256(r["application"].encode()).hexdigest()
                                                  + "/result.json",
                                                  error=r.get("error")) for r in results]))
    return sum(r["status"] == "failed" for r in results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--evidence-root", type=Path, help="Replay archived CLI evidence only, offline")
    args = parser.parse_args()
    raise SystemExit(int(bool(run(args.csv, args.output, args.evidence_root))))

