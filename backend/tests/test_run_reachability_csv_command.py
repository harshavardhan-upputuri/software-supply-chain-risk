"""Tests for Django management command `run_reachability_csv`."""

import csv
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(1, str(PROJECT_ROOT))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ.setdefault("USE_SQLITE", "1")

import django

django.setup()

from django.core.management import call_command

call_command("migrate", interactive=False)

from apps.dependency_graph.models import Project, ProjectGraph, ProjectGraphNode, ProjectPackage
from apps.reachability_analysis.management.commands.run_reachability_csv import (
    CVE_DETAILS_FIELDS,
    PROJECT_SUMMARY_FIELDS,
)


def test_run_reachability_csv_outputs_and_smart_cache(tmp_path):
    """Verify headerless CSV parsing, all 3 research outputs, UNVERIFIED metric exclusion, and code-hash cache."""
    Project.objects.filter(project_name="csvorg/demo-app").delete()

    input_csv = tmp_path / "repos.csv"
    input_csv.write_text(
        "https://github.com/csvorg/demo-app\n\nhttps://invalid-url-row\n",
        encoding="utf-8",
    )
    gt_csv = tmp_path / "ground_truth.csv"
    gt_csv.write_text(
        "repository_url,cve_id,ground_truth\n"
        "https://github.com/csvorg/demo-app,CVE-2022-R1,EXPLOITABLE\n"
        "https://github.com/csvorg/demo-app,CVE-2022-U1,NOT_EXPLOITABLE\n"
        "https://github.com/csvorg/demo-app,CVE-2022-UV1,NOT_EXPLOITABLE\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    def _fake_import(self, repo_url):
        proj, created = Project.objects.get_or_create(
            ecosystem="MAVEN",
            project_type="GITHUB",
            project_name="csvorg/demo-app",
            defaults={"homepage": "https://github.com/csvorg/demo-app", "package_count": 2},
        )
        if created:
            ProjectPackage.objects.create(project=proj, package_name="org.yaml:snakeyaml", version="1.33")
        return {"status": "imported" if created else "skipped_duplicate", "projects": [proj]}

    def _fake_build_graph(self, proj, force_rebuild=False):
        graph, _ = ProjectGraph.objects.get_or_create(
            project=proj,
            defaults={"status": ProjectGraph.STATUS_COMPLETE, "input_fingerprint": "fp-csv"},
        )
        if not ProjectGraphNode.objects.filter(project_graph=graph).exists():
            ProjectGraphNode.objects.create(
                project_graph=graph, system="MAVEN", name="org.yaml:snakeyaml", version="1.33",
                is_original_project_package=True, relation="DIRECT", depth=1,
            )
        return graph, (not force_rebuild), {}

    seen_force_refresh = []

    def _fake_analyze_project(self, proj, force_refresh=False, *, trusted_maven_build, scan_resolved_maven):
        assert not trusted_maven_build and scan_resolved_maven
        seen_force_refresh.append(force_refresh)
        return {
            "report_id": 1,
            "project_id": proj.id,
            "status": "COMPLETED",
            "commit_sha": "deadbeef1234",
            "scan_completeness": "COMPLETE",
            "total_cves": 3,
            "reachable_cves": 1,
            "unreachable_cves": 1,
            "dead_code_pruned_cves": 0,
            "unverified_cves": 1,
            "pruning_ratio": 33.3,
            "findings": [
                {
                    "cve_id": "CVE-2022-R1",
                    "package_name": "org.yaml:snakeyaml",
                    "package_version": "1.33",
                    "layer1_scope": "RUNTIME",
                    "layer2_import": "IMPORTED",
                    "layer3_call": "CALLED",
                    "verdict": "REACHABLE",
                    "call_chain_string": "main() -> Yaml.load()",
                    "evidence": "Proven path",
                },
                {
                    "cve_id": "CVE-2022-U1",
                    "package_name": "commons-io:commons-io",
                    "package_version": "2.11.0",
                    "layer1_scope": "RUNTIME",
                    "layer2_import": "NOT_IMPORTED",
                    "layer3_call": "SKIPPED_NOT_IMPORTED",
                    "verdict": "UNREACHABLE",
                    "call_chain_string": "",
                    "evidence": "Verified unused",
                },
                {
                    "cve_id": "CVE-2022-UV1",
                    "package_name": "org.postgresql:postgresql",
                    "package_version": "42.5.0",
                    "layer1_scope": "PROVIDED",
                    "layer2_import": "NOT_IMPORTED",
                    "layer3_call": "SKIPPED_UNVERIFIED",
                    "verdict": "UNVERIFIED",
                    "call_chain_string": "",
                    "evidence": "Provided scope",
                },
            ],
        }

    with patch("apps.dependency_graph.services.github_manifest_importer.GitHubManifestImporter.import_repository", _fake_import), \
         patch("apps.dependency_graph.services.graph_builder.GraphBuilder.build_project_graph", _fake_build_graph), \
         patch("apps.dependency_graph.services.vulnerability_service.VulnerabilityService.analyze_project_graph", return_value={"summary": {}}), \
         patch("apps.reachability_analysis.services.reachability_coordinator.ReachabilityCoordinator.analyze_project", _fake_analyze_project):
        # First run: no cached hash -> force_refresh=True
        call_command("run_reachability_csv", input=str(input_csv), out=str(out_dir), ground_truth=str(gt_csv))
        # Second run with unchanged code hash -> force_refresh=False (uses cache!)
        call_command("run_reachability_csv", input=str(input_csv), out=str(out_dir), ground_truth=str(gt_csv))

    assert seen_force_refresh == [True, False]

    summary_path = out_dir / "project_summary.csv"
    details_path = out_dir / "cve_details.csv"
    metrics_path = out_dir / "evaluation_metrics.json"
    assert summary_path.is_file() and details_path.is_file() and metrics_path.is_file()

    with summary_path.open("r", encoding="utf-8", newline="") as fh:
        s_rows = list(csv.DictReader(fh))
        assert list(s_rows[0].keys()) == PROJECT_SUMMARY_FIELDS
    assert len(s_rows) == 2
    ok_row = s_rows[0]
    assert ok_row["scan_status"] == "SUCCESS"
    assert ok_row["scan_completeness"] == "Complete"
    assert ok_row["reachable"] == "1"
    assert ok_row["unreachable"] == "1"
    assert ok_row["unverified"] == "1"
    assert ok_row["baseline_flagged"] == "3"
    assert ok_row["proposed_flagged"] == "1"
    assert s_rows[1]["scan_status"] == "FAILED"

    with details_path.open("r", encoding="utf-8", newline="") as fh:
        d_rows = list(csv.DictReader(fh))
        assert list(d_rows[0].keys()) == CVE_DETAILS_FIELDS
    assert len(d_rows) == 3

    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert metrics["dataset_summary"]["completed_projects"] == 1
    assert metrics["dataset_summary"]["failed_projects"] == 1
    assert metrics["verdict_counts"]["unverified"] == 1
    # UNVERIFIED case must be excluded from binary accuracy (only CVE-2022-R1 & CVE-2022-U1 evaluated -> 100% accuracy)
    cm = metrics["classification_metrics"]
    assert cm["ground_truth_labelled_total"] == 3
    assert cm["unverified_excluded_count"] == 1
    assert cm["evaluated_binary_cases"] == 2
    assert cm["binary_coverage_pct"] == 66.67
    assert cm["accuracy"] == 1.0
    assert cm["precision"] == 1.0
    assert cm["recall"] == 1.0
