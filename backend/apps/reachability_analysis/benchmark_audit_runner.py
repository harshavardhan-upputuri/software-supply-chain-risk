"""Diagnostic view of VEX-Bench reports. Use run_vex_bench_maven for evaluation."""
import sys
import os
import re
from pathlib import Path
import logging


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

import django
django.setup()

from apps.dependency_graph.models import Project
from apps.reachability_analysis.models import ProjectReachabilityReport
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator

from apps.reachability_analysis.management.commands.run_vex_bench_maven import (
    _classify_outcome, _compute_metrics, _target,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger("BenchmarkAudit")


def run_benchmark_audit(project_ids=None, force_refresh_ids=None):
    if project_ids is None:
        projects = Project.objects.filter(is_benchmark=True, ecosystem="MAVEN").order_by("id")
    else:
        projects = Project.objects.filter(id__in=project_ids).order_by("id")

    coord = ReachabilityCoordinator()
    results = []

    pending = 0

    print("=" * 110)
    print(f"{'ID':<4} | {'Project Name':<35} | {'Target CVE':<16} | {'Ground Truth':<15} | {'Our Verdict':<15} | {'Status':<10}")
    print("=" * 110)

    for p in projects:
        # 1. Parse target CVE and Ground Truth from description
        desc = p.description or ""
        gt_match = re.search(r"\[(.*?)\]\s*->\s*([A-Z_]+)", desc)
        cve_match = re.search(r"Target:\s*([A-Za-z0-9\-]+)", desc)

        if not gt_match or not cve_match:
            continue

        gt_cat = gt_match.group(1)
        ground_truth = gt_match.group(2)
        target_cve = cve_match.group(1)

        revision = re.search(r"\(Commit:\s*([a-fA-F0-9]{40})\)", desc)
        report = None
        if revision and force_refresh_ids and p.id in force_refresh_ids:
            try:
                report = coord.analyze_project(p, force_refresh=True)
            except Exception:
                logger.exception("Analysis failed for project %s", p.id)
        elif revision:
            cached = ProjectReachabilityReport.objects.filter(
                project=p, status=ProjectReachabilityReport.STATUS_COMPLETED,
                commit_sha__iexact=revision.group(1),
            ).order_by("-updated_at").first()
            if cached:
                report = coord._serialize_report(cached, is_cached=True)

        if (not report or not revision or
                (report.get("commit_sha") or "").lower() != revision.group(1).lower()):
            pending += 1
            continue
        target_finding = _target(report, target_cve)
        our_verdict = target_finding.get("verdict") or "UNVERIFIED"
        outcome_status = _classify_outcome(ground_truth, our_verdict)
        is_match = outcome_status in ("TP", "TN")

        res_item = {
            "project_id": p.id,
            "project_name": p.project_name,
            "ecosystem": p.ecosystem,
            "target_cve": target_cve,
            "ground_truth": ground_truth,
            "ground_truth_category": gt_cat,
            "our_verdict": our_verdict,
            "report_status": report["status"],
            "outcome": outcome_status,
            "outcome_status": outcome_status,
            "is_match": is_match,
            "layer1": target_finding.get("layer1_scope", "N/A"),
            "layer2": target_finding.get("layer2_import", "N/A"),
            "layer3": target_finding.get("layer3_call", "N/A"),
            "evidence": (target_finding.get("evidence") or "")[:100],
        }
        results.append(res_item)

        print(f"{p.id:<4} | {p.project_name[:35]:<35} | {target_cve:<16} | {ground_truth:<15} | {our_verdict:<15} | {outcome_status:<10}")

    print("=" * 110)
    metrics = _compute_metrics(results, len(projects))
    summary = {
        "total_evaluated": metrics["binary_evaluated_excluding_unverified"],
        "pending": pending,
        "unverified": metrics["unverified_count"],
        "binary_coverage_pct": metrics["binary_coverage_pct"],
        **metrics["confusion_matrix"],
        **{key: metrics[key + "_pct"] for key in ("accuracy", "precision", "recall", "f1")},
        "pruning_ratio": metrics["specificity_on_decided_pct"],
    }
    print(summary)
    return results, summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", nargs="*", type=int, help="Project IDs to force refresh")
    args = parser.parse_args()
    run_benchmark_audit(force_refresh_ids=args.refresh)
