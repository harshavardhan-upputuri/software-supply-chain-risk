"""Django management command to run all 25 Maven VEX-Bench tasks in parallel with automatic timeout retries."""

import csv
import hashlib
import json
import os
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional

from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections

from apps.dependency_graph.models import Project
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from .run_reachability_csv import compute_pipeline_code_hash


CSV_FIELDS = [
    "project_id",
    "task_id",
    "repo_url",
    "commit_sha",
    "cve_id",
    "ground_truth",
    "ground_truth_category",
    "report_status",
    "scan_completeness",
    "layer1_scope",
    "layer2_import",
    "layer3_call",
    "our_verdict",
    "outcome",
    "call_chain",
    "evidence",
    "execution_time_seconds",
    "attempts",
    "scoring_version",
    "pipeline_code_hash",
    "evidence_hash",
    "observed_commit_sha",
    "attempt_timings",
]


def _target(report, cve):
    if report.get("status") not in ("COMPLETED", "PARTIAL"):
        return {}
    matches = [f for f in report.get("findings") or []
               if (f.get("cve_id") or "").upper() == cve.upper()]
    # Do not choose an arbitrary package when several findings disagree.
    if len(matches) != 1:
        return {}
    # The importer historically created placeholder coordinates on OSV failure.
    package = (matches[0].get("package_name") or "").lower()
    return {} if package == f"dependency-{cve.lower()}" else matches[0]


def _evidence_hash(manifest):
    """Resume only within an explicitly frozen evidence set."""
    if not manifest:
        return uuid.uuid4().hex
    data = json.loads(Path(manifest).read_text(encoding="utf-8-sig"))
    for field in ("configuration", "dependencies", "advisories"):
        if not re.fullmatch("[a-fA-F0-9]{64}", data.get(field) or ""):
            raise CommandError(f"Evidence manifest requires a SHA-256 digest for {field}")
    env = {key: os.environ.get(key) for key in ("JAVA_HOME", "MAVEN_OPTS", "JAVA_TOOL_OPTIONS",
                                                 "REACHABILITY_ALLOW_MAVEN_DOWNLOAD")}
    return hashlib.sha256(json.dumps([data, env], sort_keys=True).encode()).hexdigest()


def _classify_outcome(gt: str, verdict: str) -> str:
    gt_u = (gt or "").upper()
    v_u = (verdict or "").upper()
    if v_u not in ("REACHABLE", "UNREACHABLE", "DEAD_CODE_PRUNED"):
        return "UNVERIFIED"
    if gt_u == "EXPLOITABLE":
        return "TP" if v_u == "REACHABLE" else "FN"
    if gt_u == "NOT_EXPLOITABLE":
        return "TN" if v_u in ("UNREACHABLE", "DEAD_CODE_PRUNED") else "FP"
    return "UNKNOWN"


def _compute_metrics(rows: List[Dict[str, Any]], total_tasks: int) -> Dict[str, Any]:
    tp = sum(1 for r in rows if r["outcome"] == "TP")
    tn = sum(1 for r in rows if r["outcome"] == "TN")
    fp = sum(1 for r in rows if r["outcome"] == "FP")
    fn = sum(1 for r in rows if r["outcome"] == "FN")
    uv = sum(1 for r in rows if r["outcome"] == "UNVERIFIED")
    failed = sum(1 for r in rows if r["report_status"] not in ("COMPLETED", "PARTIAL"))

    binary_eval = tp + tn + fp + fn
    def pct(num, den):
        return round(100 * num / den, 2) if den else None

    acc = pct(tp + tn, binary_eval)
    prec = pct(tp, tp + fp)
    rec = pct(tp, tp + fn)
    f1 = pct(2 * tp, 2 * tp + fp + fn)
    pruning = pct(tn, tn + fp)

    by_verdict: Dict[str, int] = {}
    for r in rows:
        v = r["our_verdict"]
        by_verdict[v] = by_verdict.get(v, 0) + 1

    return {
        "evaluation_timestamp": datetime.now(dt_timezone.utc).isoformat(),
        "dataset": "VEX-Bench (Maven / Java only)",
        "total_tasks": total_tasks,
        "completed_tasks": len(rows) - failed,
        "tasks_without_rows": total_tasks - len(rows),
        "binary_coverage_pct": pct(binary_eval, total_tasks),
        "failed_tasks": failed,
        "binary_evaluated_excluding_unverified": binary_eval,
        "unverified_count": uv,
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "accuracy_pct": acc,
        "precision_pct": prec,
        "recall_pct": rec,
        "f1_pct": f1,
        "specificity_on_decided_pct": pruning,
        "verdict_distribution": by_verdict,
    }


class Command(BaseCommand):
    help = "Run all Maven VEX-Bench tasks from backend/data/vex_bench.jsonl in parallel and store outputs in paper_artifacts/."

    def add_arguments(self, parser):
        parser.add_argument(
            "--jsonl",
            type=str,
            default=str(Path(__file__).resolve().parents[4] / "data" / "vex_bench.jsonl"),
        )
        parser.add_argument(
            "--out",
            type=str,
            default=str(Path(__file__).resolve().parents[5] / "paper_artifacts"),
        )
        parser.add_argument("--workers", type=int, default=5)
        parser.add_argument("--max-retries", type=int, default=4)
        parser.add_argument("--evidence-manifest", help="JSON of frozen configuration, dependencies and advisories SHA-256 digests. Omit for a fresh run.")

    def handle(self, *args, **options):
        jsonl_path = Path(options["jsonl"]).resolve()
        out_dir = Path(options["out"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        workers = max(1, int(options["workers"]))
        max_retries = max(1, int(options["max_retries"]))

        raw = jsonl_path.read_bytes()
        dataset_hash = hashlib.sha256(raw).hexdigest()
        records = (json.loads(line) for line in raw.decode("utf-8-sig").splitlines() if line.strip())
        tasks = [t for t in records if (t.get("metadata") or {}).get("language") == "java"]
        if len({t["task_id"] for t in tasks}) != len(tasks):
            raise CommandError("Duplicate Java task IDs in VEX input")
        if any(not re.fullmatch(r"[a-fA-F0-9]{40}", t.get("commit_sha") or "") for t in tasks):
            raise CommandError("Each Java task needs a full commit SHA")
        db_projs = list(Project.objects.filter(is_benchmark=True, ecosystem="MAVEN").order_by("id"))

        # Map each JSONL task to its DB Project by repo_name + target CVE + short commit prefix
        matched: List[tuple[Dict[str, Any], Project]] = []
        used_ids = set()
        for t in tasks:
            cve = t["cve_id"]
            short_sha = t["commit_sha"][:8].lower()
            cand = None
            for p in db_projs:
                if p.id in used_ids:
                    continue
                desc = (p.description or "").lower()
                if ((p.homepage or "").rstrip("/").lower() == t["repo_url"].rstrip("/").lower()
                        and f"target: {cve.lower()} (commit: {short_sha}" in desc):
                    cand = p
                    break
            if cand is not None:
                used_ids.add(cand.id)
                matched.append((t, cand))

        write_lock = Lock()
        results: List[Dict[str, Any]] = []
        done_project_ids: set[int] = set()
        code_hash = compute_pipeline_code_hash()
        evidence_hash = _evidence_hash(options.get("evidence_manifest"))
        identity = f"{code_hash}:{dataset_hash}:{evidence_hash}".encode()
        run_key = "v3_" + hashlib.sha256(identity).hexdigest()[:20]
        csv_path = out_dir / f"vex_bench_maven_results_{run_key}.csv"
        current = {str(p.id): t for t, p in matched}
        if csv_path.is_file():
            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    task = current.get(row.get("project_id"))
                    if (task and row.get("scoring_version") == "3"
                            and row.get("pipeline_code_hash") == code_hash
                            and row.get("evidence_hash") == evidence_hash
                            and row.get("observed_commit_sha") == task["commit_sha"].lower()
                            and row.get("report_status") in ("COMPLETED", "PARTIAL")
                            and int(row["project_id"]) not in done_project_ids
                            and all(row.get(k) == task[k] for k in
                                    ("task_id", "commit_sha", "repo_url", "cve_id", "ground_truth"))):
                        row["outcome"] = _classify_outcome(row["ground_truth"], row["our_verdict"])
                        results.append(row)
                        done_project_ids.add(int(row["project_id"]))

        pending_matched = [(t, p) for t, p in matched if p.id not in done_project_ids]
        self.stdout.write(
            f"Starting Maven VEX-Bench parallel run: {len(matched)} total | {len(done_project_ids)} already done | "
            f"{len(pending_matched)} pending | workers={workers} | max_retries={max_retries} | out={out_dir}"
        )
        self.stdout.flush()

        def _flush_files():
            ordered = sorted(results, key=lambda r: int(r["project_id"]))
            tmp = csv_path.with_suffix(".csv.tmp")
            with tmp.open("w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
                w.writeheader()
                w.writerows(ordered)
            tmp.replace(csv_path)
            metrics = _compute_metrics(ordered, len(tasks))
            metrics.update(pipeline_code_hash=code_hash, scoring_version="3", dataset_sha256=dataset_hash,
                           evidence_hash=evidence_hash, frozen_inputs=bool(options.get("evidence_manifest")))
            json_path = out_dir / f"vex_bench_maven_metrics_{run_key}.json"
            tmp = json_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
            tmp.replace(json_path)

        def _run_one(task: Dict[str, Any], proj: Project) -> Dict[str, Any]:
            t0 = time.perf_counter()
            last_err = ""
            report: Optional[Dict[str, Any]] = None
            # Only pass the pinned revision to the coordinator, without label metadata.
            proj.description = f"(Commit: {task['commit_sha']})"
            timings = []
            attempts = 0
            for attempt in range(1, max_retries + 1):
                attempts = attempt
                report, last_err, coord = None, "", None
                attempt_start = time.perf_counter()
                close_old_connections()
                try:
                    coord = ReachabilityCoordinator()
                    report = coord.analyze_project(proj, force_refresh=True)
                    rep_st = (report.get("status") or "").upper()
                    if rep_st != "FAILED":
                        break
                    last_err = report.get("error_message") or "Report status FAILED"
                except Exception as exc:
                    last_err = str(exc)
                finally:
                    timings.append({
                        "seconds": round(time.perf_counter() - attempt_start, 3),
                        "stage_start_seconds": getattr(coord, "stage_starts", {}),
                    })
                    close_old_connections()
                if attempt < max_retries:
                    time.sleep(min(5 * attempt, 15))

            elapsed = round(time.perf_counter() - t0, 2)
            cve = task["cve_id"]
            gt = task["ground_truth"].upper()
            gt_cat = task.get("ground_truth_category", "")

            target_finding = _target(report or {}, cve)
            if ((report or {}).get("commit_sha") or "").lower() != task["commit_sha"].lower():
                target_finding = {}
                last_err = last_err or "Missing or mismatched report revision"
            if not target_finding and not last_err:
                last_err = "No unique target CVE finding in a completed or partial report"

            our_verdict = (target_finding or {}).get("verdict") or "UNVERIFIED"
            report_status = (report or {}).get("status") or "ERROR"
            scan_comp = (report or {}).get("scan_completeness") or "FAILED"
            l1 = (target_finding or {}).get("layer1_scope") or "N/A"
            l2 = (target_finding or {}).get("layer2_import") or "N/A"
            l3 = (target_finding or {}).get("layer3_call") or "N/A"
            chain = (target_finding or {}).get("call_chain_string") or ""
            ev = (target_finding or {}).get("evidence") or last_err
            outcome = _classify_outcome(gt, our_verdict)

            return {
                "scoring_version": "3",
                "pipeline_code_hash": code_hash,
                "evidence_hash": evidence_hash,
                "observed_commit_sha": ((report or {}).get("commit_sha") or "").lower(),
                "project_id": proj.id,
                "task_id": task["task_id"],
                "repo_url": task["repo_url"],
                "commit_sha": task["commit_sha"],
                "cve_id": cve,
                "ground_truth": gt,
                "ground_truth_category": gt_cat,
                "report_status": report_status,
                "scan_completeness": scan_comp,
                "layer1_scope": l1,
                "layer2_import": l2,
                "layer3_call": l3,
                "our_verdict": our_verdict,
                "outcome": outcome,
                "call_chain": chain,
                "evidence": ev,
                "execution_time_seconds": elapsed,
                "attempts": attempts,
                "attempt_timings": json.dumps(timings),
            }

        with ThreadPoolExecutor(max_workers=workers) as executor:
            fut_map = {executor.submit(_run_one, t, p): (t, p) for t, p in pending_matched}
            for fut in as_completed(fut_map):
                row = fut.result()
                with write_lock:
                    results.append(row)
                    _flush_files()
                    done_n = len(results)
                self.stdout.write(
                    f"[{done_n}/{len(matched)}] id={row['project_id']} {row['task_id']} -> "
                    f"{row['our_verdict']} (GT={row['ground_truth']}, {row['outcome']}) in {row['execution_time_seconds']}s"
                )
                self.stdout.flush()

        _flush_files()
        final_metrics = _compute_metrics(results, len(tasks))
        self.stdout.write(self.style.SUCCESS(json.dumps(final_metrics, indent=2)))
        self.stdout.flush()

