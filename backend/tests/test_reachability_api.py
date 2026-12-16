"""API endpoint tests for Reachability endpoints."""

import os
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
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

from django.test import Client
from apps.dependency_graph.models import Project
from apps.reachability_analysis.models import ProjectReachabilityReport


def test_reachability_api_flow():
    client = Client()

    proj = Project.objects.create(
        ecosystem="PYPI",
        project_type="GITHUB",
        project_name="testcorp/sample-api-app",
        homepage="https://github.com/testcorp/sample-api-app",
    )

    # 1. GET before analyze -> 404
    get_res = client.get(f"/api/projects/{proj.id}/reachability/")
    assert get_res.status_code == 404

    # 2. POST analyze (with coordinator returning mock result)
    with patch("apps.reachability_analysis.views.ReachabilityCoordinator.analyze_project") as mock_analyze:
        mock_analyze.return_value = {
            "report_id": 99,
            "project_id": proj.id,
            "status": "COMPLETED",
            "total_cves": 4,
            "reachable_cves": 1,
            "unreachable_cves": 1,
            "dead_code_pruned_cves": 1,
            "unverified_cves": 1,
            "proven_pruned_cves": 2,
            "pruning_ratio": 50.0,
            "proven_pruning_ratio": 50.0,
            "unverified_rate": 25.0,
            "is_cached": False,
            "findings": [
                {
                    "cve_id": "CVE-2022-1234",
                    "package_name": "pytest",
                    "layer1_scope": "TEST_ONLY",
                    "verdict": "UNREACHABLE",
                },
                {
                    "cve_id": "CVE-2021-5678",
                    "package_name": "pyyaml",
                    "layer3_call": "CALLED",
                    "verdict": "REACHABLE",
                },
                {
                    "cve_id": "CVE-2020-9999",
                    "package_name": "guava",
                    "layer3_call": "CALLED",
                    "verdict": "DEAD_CODE_PRUNED",
                },
                {
                    "cve_id": "CVE-2023-0001",
                    "package_name": "transitive-lib",
                    "layer2_import": "NOT_IMPORTED",
                    "verdict": "UNVERIFIED",
                },
            ],
        }

        post_res = client.post(f"/api/projects/{proj.id}/reachability/analyze/")
        assert post_res.status_code == 200
        data = post_res.json()
        assert data["total_cves"] == 4
        assert data["reachable_cves"] == 1
        assert data["unreachable_cves"] == 1
        assert data["dead_code_pruned_cves"] == 1
        assert data["unverified_cves"] == 1
        assert data["proven_pruned_cves"] == 2
        assert data["pruning_ratio"] == 50.0
        assert len(data["findings"]) == 4

        proj.refresh_from_db()
        assert proj.run_metrics["reachable_count"] == 1
        assert proj.run_metrics["unreachable_count"] == 1
        assert proj.run_metrics["dead_code_pruned_count"] == 1
        assert proj.run_metrics["unverified_count"] == 1
        assert proj.run_metrics["proven_pruned_count"] == 2

    # 3. Create real DB report to test GET endpoint
    report = ProjectReachabilityReport.objects.create(
        project=proj,
        status="COMPLETED",
        total_cves=4,
        reachable_cves=1,
        unreachable_cves=1,
        dead_code_pruned_cves=1,
        unverified_cves=1,
        pruning_ratio=50.0,
    )
    get_res2 = client.get(f"/api/projects/{proj.id}/reachability/")
    assert get_res2.status_code == 200
    data2 = get_res2.json()
    assert data2["report_id"] == report.id
    assert data2["reachable_cves"] == 1
    assert data2["unreachable_cves"] == 1
    assert data2["dead_code_pruned_cves"] == 1
    assert data2["unverified_cves"] == 1
    assert data2["proven_pruned_cves"] == 2
    assert data2["is_cached"] is True
