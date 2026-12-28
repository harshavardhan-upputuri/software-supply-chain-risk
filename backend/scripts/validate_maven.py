"""Single pinned Maven/CVE diagnostic using the production reachability coordinator."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["USE_SQLITE"] = "1"
os.environ["REACHABILITY_ALLOW_MAVEN_DOWNLOAD"] = "1"
os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"

import django
import requests

django.setup()
from django.conf import settings
from django.core.management import call_command
from apps.dependency_graph.models import Project
from apps.reachability_analysis.services.github_client import GitHubClient
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.vex_bench_importer import VexBenchImporter

CACHE = BACKEND_DIR / ".validation-cache"


def cached(path, fetch, result):
    hit = path.is_file()
    if not hit:
        response = fetch()
        response.raise_for_status()
        data = response.content
        if path.suffix == ".json":
            json.loads(data)
        temp = path.with_suffix(f".{os.getpid()}.tmp")
        temp.write_bytes(data)
        temp.replace(path)
    else:
        data = path.read_bytes()
    result["inputs"][path.name] = dict(cache_hit=hit, sha256=hashlib.sha256(data).hexdigest())
    return data


def advisory(cve, result):
    def load(key):
        data = json.loads(cached(CACHE / (key + ".json"), lambda: requests.get(
            "https://api.osv.dev/v1/vulns/" + key, timeout=20), result))
        if data.get("id") != key or data.get("withdrawn"):
            raise ValueError("Mismatched or withdrawn OSV record: " + key)
        return data

    base = load(cve)
    aliases = [a for a in base.get("aliases", []) if re.fullmatch(r"GHSA-[\w-]+", a)]
    records = [base] + [load(a) for a in aliases]
    affected = [entry for record in records for entry in record.get("affected", [])
                if (entry.get("package") or {}).get("ecosystem") == "Maven"]
    names = {entry["package"]["name"] for entry in affected}
    if len(names) != 1:
        raise ValueError(f"Expected one Maven package for {cve}, found {sorted(names)}")
    return dict(base, affected=affected)


def validate(args, result):
    if settings.DATABASES["default"]["NAME"] != ":memory:":
        raise RuntimeError("Validation requires in-memory SQLite")
    call_command("migrate", interactive=False, verbosity=0)
    CACHE.mkdir(exist_ok=True)
    raw = advisory(args.cve, result)

    class Case(VexBenchImporter):
        @classmethod
        def _resolve_package_from_osv(cls, cve_id, ecosystem):
            return cls._maven_advisory(raw, raw.get("summary") or raw.get("details", "")[:100])

    case = Case._import_single_task(dict(repo_url=args.url, commit_sha=args.commit,
                                         cve_id=args.cve, metadata={"language": "java"}))
    result["package"] = case["package_name"]
    client = GitHubClient()
    get = client.session.get
    archive = CACHE / ("_".join(args.url.split("/")[-2:]) + "_" + args.commit + ".tgz")

    def archive_get(url, **kwargs):
        if not url.endswith("/tarball/" + args.commit):
            return get(url, **kwargs)
        data = cached(archive, lambda: get(url, **kwargs), result)
        response = requests.Response()
        response.status_code = 200
        response._content = data
        return response

    client.session.get = archive_get
    coordinator = ReachabilityCoordinator(github_client=client)
    try:
        report = coordinator.analyze_project(Project.objects.get(pk=case["project_id"]), force_refresh=True)
    finally:
        starts = coordinator.stage_starts
        result["stage_start_seconds"] = starts
        def elapsed(start, end):
            if start in starts and end in starts:
                return round(starts[end] - starts[start], 3)
        end2 = "graph_build" if "graph_build" in starts else "verdicts"
        result["layer_seconds"] = dict(
            layer1=elapsed("maven_resolution", "ownership"),
            layer2=elapsed("ownership", end2),
            layer3=elapsed("graph_build", "verdicts"),
            layer4=sum(round(v * 1000) for v in [elapsed("findings", "workspace"),
                       elapsed("verdicts", "persistence")] if v is not None) / 1000
                   if "persistence" in starts else None)
    result.update(report_status=report.get("status"), observed_commit=report.get("commit_sha"),
                  snapshot_checksum=report.get("snapshot_checksum"), java_files=report.get("scanned_files_count"),
                  scan_completeness=report.get("scan_completeness"))
    reasons = result["failure_reasons"]
    if report.get("error_message"):
        reasons.append(report["error_message"])
    if report.get("commit_sha", "").lower() != args.commit:
        raise ValueError("Snapshot revision not verified")
    findings = [f for f in report["findings"] if f["cve_id"] == args.cve]
    if len(findings) != 1:
        raise ValueError(f"Expected one matching finding, got {len(findings)}")
    f = findings[0]
    l1 = f["layer1_metadata"]
    l2 = f["layer2_metadata"]
    result.update(pipeline_verdict=f["verdict"], evidence=f["evidence"], call_chain=f["call_chain"],
                  sink=f["vulnerable_symbol"], scope=f["layer1_scope"], usage=f["layer2_import"],
                  call=f["layer3_call"], resolution=l1.get("resolution_method"),
                  resolution_completeness=l1.get("resolution_completeness"),
                  bytecode=l2.get("bytecode_status"), sink_precision=l2.get("sink_precision"))
    version = l1.get("resolved_version") or f.get("package_version")
    result["resolved_version"] = version
    listed = bool(version and any(version in a.get("versions", []) for a in raw["affected"]))
    result["version_listed_by_osv"] = listed
    reasons.extend(l1.get("completeness_issues", []))
    reasons.extend(l2.get("uncertainty_reasons", []))
    if not listed:
        reasons.append("Resolved target version not confirmed in OSV's enumerated affected versions.")
    if not f["vulnerable_symbol"]:
        reasons.append("No method sink extracted from the advisory.")
    if listed and report["status"] in ("COMPLETED", "PARTIAL"):
        result["verdict"] = f["verdict"]
    if result["verdict"] == "UNVERIFIED":
        reasons.append(f["evidence"])
    result["failure_reasons"] = list(dict.fromkeys(reasons))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("commit", type=str.lower)
    parser.add_argument("cve", type=str.upper)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    args.url = args.url.rstrip("/").removesuffix(".git")
    if not (re.fullmatch(r"https://github\.com/[\w-]+/[\w.-]+", args.url)
            and re.fullmatch("[0-9a-f]{40}", args.commit)
            and re.fullmatch(r"CVE-\d{4}-\d{4,}", args.cve)):
        parser.error("Supply a GitHub HTTPS URL, full commit SHA and CVE ID")
    result = dict(repo=args.url, commit=args.commit, cve=args.cve, inputs={},
                  verdict="UNVERIFIED", failure_reasons=[])
    started = time.perf_counter()
    failed = False
    try:
        validate(args, result)
    except Exception as exc:
        failed = True
        result["failure_reasons"].append(f"{type(exc).__name__}: {exc}")
    result["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    output = json.dumps(result, indent=2)
    print(output)
    if args.out:
        args.out.write_text(output + "\n", encoding="utf-8")
    raise SystemExit(int(failed))
