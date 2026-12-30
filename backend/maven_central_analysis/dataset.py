"""Sequential CSV runner. From backend: python -m maven_central_analysis.dataset releases.csv results"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import os
import platform
import time
import csv
import ctypes
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from . import pipeline


def valid(gav):
    return len(gav) == 3 and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", x)
                                 and ".." not in x for x in gav)


def entries(source, isolate=False):
    """Read (gav, policy) rows from CSV. Omitted policy defaults to 'cli' without name heuristics."""
    with source.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        fieldnames = reader.fieldnames or ()
        fields = ("groupId", "artifactId", "version")
        if "group_id" in fieldnames:
            fields = ("group_id", "artifact_id", "version")
        if not set(fields).issubset(fieldnames):
            raise ValueError("CSV requires groupId,artifactId,version")
        has_policy = "policy" in fieldnames
        for row in reader:
            gav = tuple((row[k] or "").strip() for k in fields)
            if not isolate and not valid(gav):
                raise ValueError(f"Invalid coordinates on CSV line {reader.line_num}")
            raw_policy = (row.get("policy") or "").strip().lower() if has_policy else ""
            policy = raw_policy or "cli"
            if policy not in pipeline.ENTRY_POLICIES:
                raise ValueError(
                    f"Invalid policy '{raw_policy}' on CSV line {reader.line_num}; "
                    f"expected one of {pipeline.ENTRY_POLICIES}"
                )
            yield gav, policy


def coordinates(source, isolate=False):
    for gav, _ in entries(source, isolate=isolate):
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


def _environment_metadata():
    """Capture host CPU, RAM, JDK, Maven versions and Layer 3 analysis budgets."""
    ram_gb = None
    try:
        if os.name == "nt":
            class _MemoryStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            status = _MemoryStatus()
            status.dwLength = ctypes.sizeof(_MemoryStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                ram_gb = round(status.ullTotalPhys / (1024 ** 3), 2)
        elif Path("/proc/meminfo").is_file():
            for line in Path("/proc/meminfo").read_text(encoding="utf8").splitlines():
                if line.startswith("MemTotal:"):
                    ram_kb = int(line.split()[1])
                    ram_gb = round(ram_kb / (1024 ** 2), 2)
                    break
    except (OSError, ValueError, AttributeError):
        pass

    jdk_version = None
    release_file = Path(os.getenv("JAVA_HOME", "")) / "release"
    if release_file.is_file():
        try:
            for line in release_file.read_text(encoding="utf8").splitlines():
                if line.startswith("JAVA_VERSION="):
                    jdk_version = line.partition("=")[2].strip().strip('"')
                    break
        except OSError:
            pass

    maven_version = None
    mvn = shutil.which("mvn.cmd" if os.name == "nt" else "mvn")
    if mvn:
        try:
            proc = subprocess.run([mvn, "--version"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, timeout=10)
            if proc.returncode == 0 and proc.stdout.strip():
                maven_version = proc.stdout.splitlines()[0].strip()
        except (OSError, subprocess.SubprocessError):
            pass

    return dict(
        cpu=dict(model=platform.processor() or None, logical_cores=os.cpu_count()),
        ram_gb=ram_gb,
        jdk_version=jdk_version,
        maven_version=maven_version,
        budgets=dict(
            layer3_prep_seconds=pipeline.LAYER3_PREP_SECONDS,
            layer3_seconds=pipeline.LAYER3_SECONDS,
        ),
    )


def live(gav, key, metadata, policy="cli", osv_snapshot=None):
    """Checkpoint expensive evidence before mapping, even if that stage is interrupted."""
    from .mapper_adapter import analyze
    from .osv_snapshot import load_snapshot
    snapshot = load_snapshot(osv_snapshot) if osv_snapshot else None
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
                or report.get("layer3", {}).get("policy") != policy
                or report_hash(report) != saved["report_sha256"]
                or not saved["evidence"]
                or any(digest(Path(p)) != sha for p, sha in saved["evidence"].items())):
            raise ValueError("Stale checkpoint")
    except (OSError, ValueError, KeyError, TypeError):
        report = pipeline.run(*gav, policy=policy, phase5=True,
                              on_layer3_saved=remember, osv_snapshot=osv_snapshot)
        return report, list(map(Path, files)), False
    print("resuming from verified Layer 3 checkpoint", flush=True)
    start = time.perf_counter()
    report["phase5"] = analyze(report, work, work.parent, online=True, snapshot=snapshot)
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


def validate(report, name, expected_policy="cli"):
    if (report["application"] != name or report["layer3"]["policy"] != expected_policy
            or report["phase5"]["application"] != name
            or not set(report["graph"]) == set(report["osv"]) == set(report["layer1"]) == set(report["layer2"])
            or set(report["runtime_order"]) != set(report["layer3"]["dependencies"])
            or not {"graph", "osv", "layer1", "layer2", "layer3", "phase5"} <= report["seconds"].keys()):
        raise ValueError("Inconsistent application, stages or dependency evidence")


def save(target, result):
    with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False, encoding="utf8") as f:
        json.dump(result, f, indent=2, default=str)
    Path(f.name).replace(target)


def run(source, output, evidence_root=None, osv_snapshot=None):
    from .acquire import acquire
    from .osv_snapshot import load_snapshot
    from .reporting import export, summarize

    snapshot_arg = osv_snapshot or os.getenv("OSV_SNAPSHOT_PATH")
    snapshot = load_snapshot(snapshot_arg) if snapshot_arg else None
    snapshot_meta = snapshot.metadata() if snapshot is not None else None

    releases = {}
    for gav, policy in entries(source, isolate=True):
        if gav in releases and releases[gav] != policy:
            raise ValueError(f"Conflicting policies for {':'.join(gav)}: {releases[gav]} vs {policy}")
        releases[gav] = policy
    if not releases:
        raise ValueError("Empty dataset")
    output.mkdir(parents=True, exist_ok=True)
    results = []
    code = fingerprint()
    java_release = Path(os.getenv("JAVA_HOME", "")) / "release"
    java_hash = digest(java_release) if java_release.is_file() else None
    env_meta = _environment_metadata()
    for index, (gav, policy) in enumerate(releases.items(), 1):
        name = ":".join(gav)
        key = hashlib.sha256(name.encode()).hexdigest()
        target = output / key / "result.json"
        folder = (pipeline.CACHE / "maven-central/applications").joinpath(*gav)
        manifest = folder/"sha256.json"
        print(f"[{index}/{len(releases)}]", name, f"(policy={policy})", flush=True)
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
                        policy=policy, acquisition_sha256=digest(folder/"acquisition.json"),
                        osv_snapshot_sha256=snapshot_meta["sha256"] if snapshot_meta else None)
            saved = reusable(target, manifest, name, meta)
            if saved:
                print("resumed", name, saved["status"], flush=True)
                results.append(saved)
                export(output, results)
                continue
            result["manifest_sha256"] = digest(manifest)
            result["metadata"] = dict(meta, recorded_utc=datetime.now(timezone.utc).isoformat(),
                                      platform=platform.platform(), java_home=os.getenv("JAVA_HOME"),
                                      environment=env_meta,
                                      timing="graph through layer3 historical, phase5 offline replay"
                                      if evidence_root else "live pipeline")
            if evidence_root:
                print("replaying cached CLI evidence and offline mapper", flush=True)
                report, evidence = replay(folder, evidence_root, name)
            else:
                if snapshot_arg:
                    report, evidence, resumed = live(gav, key, meta, policy=policy, osv_snapshot=snapshot_arg)
                else:
                    report, evidence, resumed = live(gav, key, meta, policy=policy)
                if resumed:
                    result["metadata"]["timing"] = "graph through layer3 historical, phase5 live"
            result["report"] = report
            validate(report, name, expected_policy=policy)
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
                                    code_sha256=code, environment=env_meta,
                                    osv_snapshot=snapshot_meta,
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
    parser.add_argument("--osv-snapshot", type=Path, default=None,
                        help="Local offline OSV Maven ZIP dump (e.g., all.zip); or set OSV_SNAPSHOT_PATH")
    args = parser.parse_args()
    raise SystemExit(int(bool(run(args.csv, args.output, args.evidence_root, args.osv_snapshot))))

