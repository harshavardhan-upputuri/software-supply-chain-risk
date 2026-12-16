"""End-to-end verdict integrity tests for the 4 mutually exclusive classification outcomes."""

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
from apps.dependency_graph.models import (
    PackageVulnerabilityCache,
    Project,
    ProjectGraph,
    ProjectGraphNode,
    VulnerabilityFinding,
)
from apps.reachability_analysis.models import (
    CVEReachabilityFinding,
    ProjectReachabilityReport,
)
from apps.reachability_analysis.services.github_client import GitHubClient
from apps.reachability_analysis.services.reachability_coordinator import (
    ReachabilityCoordinator,
)


def _create_isolated_vuln(
    ecosystem: str,
    package_name: str,
    version: str,
    cve_id: str,
    summary: str,
    raw_data=None,
):
    now = timezone.now()
    cache, _ = PackageVulnerabilityCache.objects.update_or_create(
        ecosystem=ecosystem,
        package_name=package_name,
        package_version=version,
        defaults={
            "check_status": PackageVulnerabilityCache.STATUS_VULNERABLE,
            "last_checked_at": now,
            "next_check_at": now,
        },
    )
    cache.findings.all().delete()
    VulnerabilityFinding.objects.create(
        cache=cache,
        vulnerability_id=cve_id,
        summary=summary,
        raw_data=raw_data or {},
    )


def _build_mock_gh(files_map: dict, tree_truncated: bool = False):
    all_paths = list(files_map.keys())
    manifests = [p for p in all_paths if p.endswith(("pom.xml", "requirements.txt"))]
    sources = [p for p in all_paths if p.endswith((".java", ".py"))]

    mock_gh = MagicMock(spec=GitHubClient)
    mock_gh.download_and_extract_tarball.return_value = (None, "Use fallback API tree in unit test")
    mock_gh.get_repo_tree.return_value = (all_paths, None)
    mock_gh.last_tree_truncated = tree_truncated
    mock_gh.filter_source_files.return_value = {
        "manifests": manifests,
        "source_files": sources,
    }
    mock_gh.get_file_content.side_effect = lambda owner, repo, path, branch="HEAD": files_map.get(path)
    return mock_gh


def test_four_verdicts_persisted_and_mutually_exclusive_counters():
    """Verify REACHABLE, UNREACHABLE, DEAD_CODE_PRUNED, and UNVERIFIED are counted separately."""
    Project.objects.filter(ecosystem="MAVEN", project_name="verdict-org/four-verdicts-app").delete()
    project = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="verdict-org/four-verdicts-app",
        homepage="https://github.com/verdict-org/four-verdicts-app",
    )
    graph = ProjectGraph.objects.create(
        project=project,
        status=ProjectGraph.STATUS_COMPLETE,
        input_fingerprint="fp-four-verdicts",
    )

    # 1. Direct REACHABLE: org.yaml:snakeyaml -> Yaml.load called from main
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.yaml:snakeyaml", version="1.30.99-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "org.yaml:snakeyaml", "1.30.99-vi", "CVE-2022-REACH", "SnakeYAML load issue", {"symbol": "Yaml.load"})

    # 2. Use test scope for the negative control. Missing imports alone cannot prove it.
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="commons-io:commons-io", version="2.6.99-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "commons-io:commons-io", "2.6.99-vi", "CVE-2021-UNREACH", "Commons IO issue", {"symbol": "FileUtils.cleanDirectory"})

    # 3. Direct imported + called only in disconnected helper -> DEAD_CODE_PRUNED
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.google.guava:guava", version="29.0.99-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "com.google.guava:guava", "29.0.99-vi", "CVE-2020-DEAD", "Guava createTempDir", {"symbol": "Files.createTempDir"})

    # 4. Transitive NOT_IMPORTED -> intermediate L2 NOT_IMPORTED, final verdict UNVERIFIED
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="io.netty:netty-handler", version="4.1.60.99-vi",
        is_original_project_package=False, relation="INDIRECT", depth=2,
    )
    _create_isolated_vuln("MAVEN", "io.netty:netty-handler", "4.1.60.99-vi", "CVE-2021-TRANS-UV", "Netty handler", {"symbol": "SslHandler.handshake"})

    # 5. Direct PROVIDED dependency imported with missing sink symbols -> PROVIDED preserved, final UNVERIFIED
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.postgresql:postgresql", version="42.2.99-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "org.postgresql:postgresql", "42.2.99-vi", "CVE-2023-PROV-UV", "Driver bug with no method details", {})

    pom_xml = """<project>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.30.99-vi</version></dependency>
        <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.6.99-vi</version><scope>test</scope></dependency>
        <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>29.0.99-vi</version></dependency>
        <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.2.99-vi</version><scope>provided</scope></dependency>
      </dependencies>
    </project>"""

    files_map = {
        "pom.xml": pom_xml,
        "src/main/java/com/app/App.java": """
package com.app;
import org.yaml.snakeyaml.Yaml;
import com.google.common.io.Files;
import org.postgresql.Driver;

public class App {
    public static void main(String[] args) {
        Yaml yaml = new Yaml();
        yaml.load(args[0]);
        new Driver();
    }

    private void unusedLegacyHelper() {
        Files.createTempDir();
    }
}
""",
    }

    coordinator = ReachabilityCoordinator(github_client=_build_mock_gh(files_map))
    res = coordinator.analyze_project(project, force_refresh=True)

    assert res["total_cves"] == 5
    assert res["reachable_cves"] == 1
    assert res["unreachable_cves"] == 1
    assert res["dead_code_pruned_cves"] == 1
    assert res["unverified_cves"] == 2
    assert (
        res["reachable_cves"]
        + res["unreachable_cves"]
        + res["dead_code_pruned_cves"]
        + res["unverified_cves"]
        == res["total_cves"]
    )
    # Proven Pruned = UNREACHABLE (1) + DEAD_CODE_PRUNED (1) = 2 -> 40.0% (UNVERIFIED excluded!)
    assert res["proven_pruned_cves"] == 2
    assert res["pruning_ratio"] == 40.0
    assert res["unverified_rate"] == 40.0

    # Persistence check
    db_report = ProjectReachabilityReport.objects.get(id=res["report_id"])
    assert db_report.reachable_cves == 1
    assert db_report.unreachable_cves == 1
    assert db_report.dead_code_pruned_cves == 1
    assert db_report.unverified_cves == 2
    assert db_report.pruning_ratio == 40.0

    findings_map = {f["cve_id"]: f for f in res["findings"]}
    assert findings_map["CVE-2022-REACH"]["verdict"] == "REACHABLE"
    assert findings_map["CVE-2021-UNREACH"]["layer2_import"] == "SKIPPED_TEST_SCOPE"
    assert findings_map["CVE-2021-UNREACH"]["verdict"] == "UNREACHABLE"
    assert findings_map["CVE-2020-DEAD"]["layer3_call"] == "CALLED"
    assert findings_map["CVE-2020-DEAD"]["verdict"] == "DEAD_CODE_PRUNED"
    assert findings_map["CVE-2021-TRANS-UV"]["layer2_import"] == "NOT_IMPORTED"
    assert findings_map["CVE-2021-TRANS-UV"]["verdict"] == "UNVERIFIED"
    assert findings_map["CVE-2023-PROV-UV"]["layer1_scope"] == "PROVIDED"
    assert findings_map["CVE-2023-PROV-UV"]["verdict"] == "UNVERIFIED"


def test_maven_provided_can_reach_and_is_never_auto_pruned():
    """Maven <scope>provided</scope> must preserve PROVIDED status and prove REACHABLE if called."""
    Project.objects.filter(ecosystem="MAVEN", project_name="verdict-org/provided-reach").delete()
    project = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="verdict-org/provided-reach",
        homepage="https://github.com/verdict-org/provided-reach",
    )
    graph = ProjectGraph.objects.create(
        project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-prov",
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.postgresql:postgresql", version="42.2.98-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln(
        "MAVEN", "org.postgresql:postgresql", "42.2.98-vi",
        "CVE-2023-PG-PROV", "PostgreSQL Driver connect", {"symbol": "Driver.connect"},
    )

    files_map = {
        "pom.xml": """<project><dependencies><dependency>
            <groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><scope>provided</scope>
        </dependency></dependencies></project>""",
        "src/main/java/com/app/DbHandler.java": """
package com.app;
import org.postgresql.Driver;

public class DbHandler {
    public void open(Driver driver) {
        driver.connect("jdbc:postgresql://localhost/db", null);
    }
}
""",
    }
    res = ReachabilityCoordinator(github_client=_build_mock_gh(files_map)).analyze_project(project, force_refresh=True)
    assert res["reachable_cves"] == 1
    assert res["unreachable_cves"] == 0
    f = res["findings"][0]
    assert f["layer1_scope"] == "PROVIDED"
    assert f["verdict"] == "REACHABLE"


def test_maven_provided_not_imported_stays_unverified():
    """Maven <scope>provided</scope> not imported statically must not auto-classify as UNREACHABLE."""
    Project.objects.filter(ecosystem="MAVEN", project_name="verdict-org/provided-not-imported").delete()
    project = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="verdict-org/provided-not-imported",
        homepage="https://github.com/verdict-org/provided-not-imported",
    )
    graph = ProjectGraph.objects.create(
        project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-prov-ni",
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.postgresql:postgresql", version="42.2.97-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln(
        "MAVEN", "org.postgresql:postgresql", "42.2.97-vi",
        "CVE-2023-PG-NI", "Driver issue", {"symbol": "Driver.connect"},
    )

    files_map = {
        "pom.xml": """<project><dependencies><dependency>
            <groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><scope>provided</scope>
        </dependency></dependencies></project>""",
        "src/main/java/com/app/App.java": "package com.app;\npublic class App { public static void main(String[] a) {} }\n",
    }
    res = ReachabilityCoordinator(github_client=_build_mock_gh(files_map)).analyze_project(project, force_refresh=True)
    assert res["unreachable_cves"] == 0
    assert res["unverified_cves"] == 1
    f = res["findings"][0]
    assert f["layer1_scope"] == "PROVIDED"
    assert f["layer2_import"] == "NOT_IMPORTED"
    assert f["verdict"] == "UNVERIFIED"


def test_partial_or_truncated_scan_with_nonzero_files_returns_unverified():
    """scanned_files_count > 0 alone must NOT allow NOT_IMPORTED direct deps to become UNREACHABLE."""
    Project.objects.filter(ecosystem="PYPI", project_name="verdict-org/truncated-scan").delete()
    project = Project.objects.create(
        ecosystem="PYPI",
        project_type="GITHUB",
        project_name="verdict-org/truncated-scan",
        homepage="https://github.com/verdict-org/truncated-scan",
    )
    graph = ProjectGraph.objects.create(
        project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-trunc",
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="PYPI", name="urllib3", version="1.26.91-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("PYPI", "urllib3", "1.26.91-vi", "CVE-2021-TRUNC", "urllib3 pool bug", {"symbol": "PoolManager"})

    files_map = {
        "requirements.txt": "urllib3==1.26.91-vi\n",
        "app/main.py": "def main():\n    return 'ok'\n",
    }
    res = ReachabilityCoordinator(
        github_client=_build_mock_gh(files_map, tree_truncated=True)
    ).analyze_project(project, force_refresh=True)

    assert res["scanned_files_count"] == 1
    assert res["unreachable_cves"] == 0
    assert res["unverified_cves"] == 1
    assert res["pruning_ratio"] == 0.0
    assert res["findings"][0]["layer2_import"] == "NOT_IMPORTED"
    assert res["findings"][0]["verdict"] == "UNVERIFIED"


def test_skipped_file_read_error_prevents_unreachable():
    """If a source file fails to fetch/read, non-imported direct deps become UNVERIFIED."""
    Project.objects.filter(ecosystem="PYPI", project_name="verdict-org/skipped-file").delete()
    project = Project.objects.create(
        ecosystem="PYPI",
        project_type="GITHUB",
        project_name="verdict-org/skipped-file",
        homepage="https://github.com/verdict-org/skipped-file",
    )
    graph = ProjectGraph.objects.create(
        project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-skip",
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="PYPI", name="urllib3", version="1.26.92-vi",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("PYPI", "urllib3", "1.26.92-vi", "CVE-2021-SKIP", "urllib3 pool bug", {"symbol": "PoolManager"})

    files_map = {
        "requirements.txt": "urllib3==1.26.92-vi\n",
        "app/main.py": "def main():\n    return 'ok'\n",
        "app/missing_module.py": None,
    }
    res = ReachabilityCoordinator(github_client=_build_mock_gh(files_map)).analyze_project(project, force_refresh=True)

    assert res["scanned_files_count"] == 1
    assert res["unreachable_cves"] == 0
    assert res["unverified_cves"] == 1
    assert res["findings"][0]["verdict"] == "UNVERIFIED"


def test_historical_report_compatibility_reconciliation():
    """Legacy reports that mixed DEAD_CODE_PRUNED/UNVERIFIED into unreachable_cves reconcile cleanly."""
    Project.objects.filter(ecosystem="MAVEN", project_name="verdict-org/legacy-compat").delete()
    project = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="verdict-org/legacy-compat",
        homepage="https://github.com/verdict-org/legacy-compat",
    )
    legacy_report = ProjectReachabilityReport.objects.create(
        project=project,
        status=ProjectReachabilityReport.STATUS_COMPLETED,
        total_cves=3,
        reachable_cves=0,
        unreachable_cves=3,  # Legacy bug stored all non-reachable rows under unreachable_cves
        dead_code_pruned_cves=0,
        unverified_cves=0,
        pruning_ratio=100.0,
    )
    CVEReachabilityFinding.objects.bulk_create([
        CVEReachabilityFinding(report=legacy_report, cve_id="CVE-1", package_name="a:b", verdict="UNREACHABLE"),
        CVEReachabilityFinding(report=legacy_report, cve_id="CVE-2", package_name="c:d", verdict="DEAD_CODE_PRUNED"),
        CVEReachabilityFinding(report=legacy_report, cve_id="CVE-3", package_name="e:f", verdict="UNVERIFIED"),
    ])

    serialized = ReachabilityCoordinator._serialize_report(legacy_report, is_cached=True)
    assert serialized["total_cves"] == 3
    assert serialized["reachable_cves"] == 0
    assert serialized["unreachable_cves"] == 1
    assert serialized["dead_code_pruned_cves"] == 1
    assert serialized["unverified_cves"] == 1
    assert serialized["proven_pruned_cves"] == 2
    assert serialized["pruning_ratio"] == 66.7
    assert serialized["unverified_rate"] == 33.3
