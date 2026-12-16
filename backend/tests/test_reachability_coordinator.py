"""Integration tests for ReachabilityCoordinator across all 3 layers."""

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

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

from django.utils import timezone
from apps.dependency_graph.models import Project, ProjectGraph, ProjectGraphNode, PackageVulnerabilityCache, VulnerabilityFinding
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.github_client import GitHubClient


def test_coordinator_end_to_end_3_layers():
    now = timezone.now()

    # Setup Project & Graph
    project = Project.objects.create(
        ecosystem="PYPI",
        project_type="GITHUB",
        project_name="testcorp/sample-py-app",
        homepage="https://github.com/testcorp/sample-py-app",
        package_count=3,
    )
    graph = ProjectGraph.objects.create(
        project=project,
        status=ProjectGraph.STATUS_COMPLETE,
        input_fingerprint="fp123",
    )

    # 3 Nodes in Graph
    ProjectGraphNode.objects.create(project_graph=graph, system="PYPI", name="pytest", version="7.0.0")
    ProjectGraphNode.objects.create(project_graph=graph, system="PYPI", name="urllib3", version="1.26.5")
    ProjectGraphNode.objects.create(project_graph=graph, system="PYPI", name="pyyaml", version="5.3.1")

    # 3 Vulnerabilities
    c1 = PackageVulnerabilityCache.objects.create(
        ecosystem="PYPI", package_name="pytest", package_version="7.0.0",
        check_status=PackageVulnerabilityCache.STATUS_VULNERABLE,
        last_checked_at=now, next_check_at=now,
    )
    VulnerabilityFinding.objects.create(cache=c1, vulnerability_id="CVE-2022-TEST1", summary="pytest bug")

    c2 = PackageVulnerabilityCache.objects.create(
        ecosystem="PYPI", package_name="urllib3", package_version="1.26.5",
        check_status=PackageVulnerabilityCache.STATUS_VULNERABLE,
        last_checked_at=now, next_check_at=now,
    )
    VulnerabilityFinding.objects.create(cache=c2, vulnerability_id="CVE-2021-TEST2", summary="urllib3 bug")

    c3 = PackageVulnerabilityCache.objects.create(
        ecosystem="PYPI", package_name="pyyaml", package_version="5.3.1",
        check_status=PackageVulnerabilityCache.STATUS_VULNERABLE,
        last_checked_at=now, next_check_at=now,
    )
    VulnerabilityFinding.objects.create(
        cache=c3, vulnerability_id="CVE-2020-TEST3", summary="pyyaml load vulnerability",
        raw_data={"symbol": "load"},
    )

    # Mock GitHubClient
    mock_gh = MagicMock(spec=GitHubClient)
    mock_gh.download_and_extract_tarball.return_value = (None, "Tarball fallback in mock")
    mock_gh.get_repo_tree.return_value = (["requirements.txt", "app/main.py"], None)
    mock_gh.filter_source_files.return_value = {
        "manifests": ["requirements.txt"],
        "source_files": ["app/main.py"],
    }

    def fake_get_file_content(owner, repo, file_path, branch="HEAD"):
        if file_path == "requirements.txt":
            return "pyyaml==5.3.1\nurllib3==1.26.5\n"
        elif file_path == "app/main.py":
            # Imports yaml and calls yaml.load(...)
            # Notice urllib3 is NEVER imported!
            return "import yaml\n\ndef run(data):\n    return yaml.load(data)\n"
        return ""

    mock_gh.get_file_content.side_effect = fake_get_file_content

    coordinator = ReachabilityCoordinator(github_client=mock_gh)
    res = coordinator.analyze_project(project, force_refresh=True)

    assert res["status"] == "COMPLETED"
    assert res["total_cves"] == 3
    assert res["reachable_cves"] == 1
    assert res["unreachable_cves"] == 2
    assert res["pruning_ratio"] == 66.7
    assert res["is_cached"] is False

    findings_map = {f["cve_id"]: f for f in res["findings"]}

    # CVE 1 (pytest) -> pruned at Layer 1 as test tool
    f1 = findings_map["CVE-2022-TEST1"]
    assert f1["layer1_scope"] in ("TEST_ONLY", "DEV_ONLY")
    assert f1["verdict"] == "UNREACHABLE"

    # CVE 2 (urllib3) -> Layer 1 runtime, but Layer 2 pruned as NOT_IMPORTED
    f2 = findings_map["CVE-2021-TEST2"]
    assert f2["layer1_scope"] == "RUNTIME"
    assert f2["layer2_import"] == "NOT_IMPORTED"
    assert f2["verdict"] == "UNREACHABLE"

    # CVE 3 (pyyaml) -> Layer 1 runtime, Layer 2 imported, Layer 3 called -> REACHABLE!
    f3 = findings_map["CVE-2020-TEST3"]
    assert f3["layer1_scope"] == "RUNTIME"
    assert f3["layer2_import"] == "IMPORTED"
    assert f3["layer3_call"] == "CALLED"
    assert f3["verdict"] == "REACHABLE"
    assert "app/main.py" in f3["evidence"]
    assert len(f3.get("call_chain", [])) >= 1
    assert "load" in f3.get("call_chain_string", "")

    # Test Caching: second call with force_refresh=False must hit DB cache directly
    res_cached = coordinator.analyze_project(project, force_refresh=False)
    assert res_cached["is_cached"] is True
    assert res_cached["report_id"] == res["report_id"]
