"""Comprehensive Maven Layer 1 tests covering all 20+ Maven semantics,
authoritative CLI vs XML fallback behavior, multi-path exclusions,
build/plugin separation, reproducibility metadata, and coordinator integration.
"""

import hashlib
import os
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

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
from apps.reachability_analysis.models import CVEReachabilityFinding
from apps.reachability_analysis.services.github_client import GitHubClient
from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
from apps.reachability_analysis.services.maven_resolver import MavenDependencyResolver
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator


def _write_repo_pom(repo_dir: Path, group_id: str, artifact_id: str, version: str, xml_content: str) -> None:
    pom_path = repo_dir / Path(*group_id.split(".")) / artifact_id / version / f"{artifact_id}-{version}.pom"
    pom_path.parent.mkdir(parents=True, exist_ok=True)
    pom_path.write_text(xml_content, encoding="utf-8")


def _create_isolated_vuln(ecosystem: str, package_name: str, version: str, cve_id: str, summary: str, raw_data=None):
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


def _mock_gh_from_files(files_map: dict):
    all_paths = list(files_map.keys())
    manifests = [p for p in all_paths if p.endswith("pom.xml")]
    sources = [p for p in all_paths if p.endswith(".java")]
    gh = MagicMock(spec=GitHubClient)
    gh.download_and_extract_tarball.return_value = (None, "Use mocked tree")
    gh.get_repo_tree.return_value = (all_paths, None)
    gh.last_tree_truncated = False
    gh.filter_source_files.return_value = {"manifests": manifests, "source_files": sources}
    gh.get_file_content.side_effect = lambda owner, repo, path, branch="HEAD": files_map.get(path)
    return gh


# ---------------------------------------------------------------------------
# Fixtures 1-5: Core Maven scopes + removal of unverified name heuristic
# ---------------------------------------------------------------------------


@pytest.fixture
def single_pom_cli(tmp_path):
    """Isolate scope decisions from Maven startup and the user's repository.

    These standalone POMs have no inherited or profile-dependent scopes.
    Supply their effective declarations, but no resolved transitive tree.
    Real CLI resolution is exercised separately by the multimodule test.
    """
    def resolve(pom, *, effective=True):
        model = ET.fromstring(pom)
        issues = []
        if not effective:
            issues.append("Maven effective-pom timed out")
        elif model.find("{*}dependencies/{*}dependency") is not None:
            issues.append("Maven dependency:tree unavailable offline")
        cli_result = {
            "effective_poms": {"pom.xml": model} if effective else {},
            "effective_pom_sha256": hashlib.sha256(pom.encode()).hexdigest() if effective else None,
            "effective_pom_ok": effective,
            "tree_roots": [],
            "dependency_tree_sha256": None,
            "dependency_tree_ok": False,
            "active_profiles": [],
            "issues": issues,
        }
        with patch(
            "apps.reachability_analysis.services.maven_resolver._detect_maven_and_java",
            return_value=("mvn", None, None),
        ), patch.object(MavenDependencyResolver, "_run_maven_cli", return_value=cli_result) as cli:
            result = Layer1ScopeFilter.analyze_maven_project(
                {"pom.xml": pom}, local_repo_dirs=[tmp_path], offline=True
            )
        cli.assert_called_once()
        return result

    return resolve


def test_fixture_01_to_05_core_maven_scopes_and_no_heuristic_override(single_pom_cli):
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId>
      <artifactId>core-scopes</artifactId>
      <version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>org.yaml</groupId>
          <artifactId>snakeyaml</artifactId>
          <version>1.30</version>
        </dependency>
        <dependency>
          <groupId>com.mysql</groupId>
          <artifactId>mysql-connector-j</artifactId>
          <version>8.0.33</version>
          <scope>runtime</scope>
        </dependency>
        <dependency>
          <groupId>jakarta.servlet</groupId>
          <artifactId>jakarta.servlet-api</artifactId>
          <version>6.0.0</version>
          <scope>provided</scope>
        </dependency>
        <dependency>
          <groupId>junit</groupId>
          <artifactId>junit</artifactId>
          <version>4.13.2</version>
          <scope>test</scope>
        </dependency>
        <dependency>
          <groupId>com.vendor</groupId>
          <artifactId>native-sdk</artifactId>
          <version>1.2.3</version>
          <scope>system</scope>
          <systemPath>${project.basedir}/lib/native-sdk.jar</systemPath>
        </dependency>
        <dependency>
          <groupId>com.h2database</groupId>
          <artifactId>h2</artifactId>
          <version>2.2.224</version>
        </dependency>
      </dependencies>
    </project>"""
    res = single_pom_cli(pom)

    # 1. Default compile dependency
    c = res.classify_package("org.yaml:snakeyaml")
    assert c["status"] == "RUNTIME"
    assert c["dependency_role"] == "PRODUCTION_COMPILE"
    assert c["provenance"] == "DIRECT"
    assert c["declared_scope"] is None
    assert c["effective_scope"] == "compile"
    assert c["is_production"] is True

    # 2. Explicit runtime dependency (separate role from compile!)
    r = res.classify_package("com.mysql:mysql-connector-j")
    assert r["status"] == "RUNTIME"
    assert r["dependency_role"] == "PRODUCTION_RUNTIME"
    assert r["provenance"] == "DIRECT"
    assert r["declared_scope"] == "runtime"
    assert r["effective_scope"] == "runtime"
    assert r["is_production"] is True

    # 3. Provided dependency
    p = res.classify_package("jakarta.servlet:jakarta.servlet-api")
    assert p["status"] == "PROVIDED"
    assert p["dependency_role"] == "PROVIDED"
    assert p["provenance"] == "DIRECT"
    assert p["is_production"] is True

    # 4. Test-only dependency
    t = res.classify_package("junit:junit")
    assert t["status"] == "TEST_ONLY"
    assert t["dependency_role"] == "TEST_ONLY"
    assert t["provenance"] == "DIRECT"
    assert t["is_production"] is False
    assert t["is_scope_verified"] is True

    fallback = single_pom_cli(pom, effective=False)
    uncertain = fallback.classify_package("junit:junit")
    assert fallback.resolution_completeness == "PARTIAL"
    assert uncertain["status"] == "UNVERIFIED"
    assert uncertain["should_continue_pipeline"] is True

    # 5. System dependency (conservative: kept distinct and is_production=True)
    s = res.classify_package("com.vendor:native-sdk")
    assert s["status"] == "SYSTEM"
    assert s["dependency_role"] == "SYSTEM"
    assert s["provenance"] == "DIRECT"
    assert s["is_production"] is True

    # H2 explicitly declared compile must NOT be overridden by name heuristic
    h2 = res.classify_package("com.h2database:h2")
    assert h2["dependency_role"] == "PRODUCTION_COMPILE"
    assert h2["is_production"] is True

    # Unresolved junit without any POM must NEVER be silently classified TEST_ONLY
    no_pom = Layer1ScopeFilter.evaluate_scope("junit:junit", manifests={}, ecosystem="MAVEN")
    assert no_pom["status"] == "UNVERIFIED"
    assert no_pom["is_production"] is True
    assert no_pom["is_scope_verified"] is False


def test_no_group_or_artifact_overmatching():
    """Verify sibling artifacts in the same groupId do NOT false-match each other."""
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>sibling-check</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>com.fasterxml.jackson.core</groupId>
          <artifactId>jackson-core</artifactId>
          <version>2.15.2</version>
          <scope>test</scope>
        </dependency>
      </dependencies>
    </project>"""
    # Under XML fallback (PARTIAL), sibling jackson-databind must remain UNVERIFIED (never TEST_ONLY)
    res_xml = Layer1ScopeFilter.evaluate_scope(
        "com.fasterxml.jackson.core:jackson-databind",
        manifests={"pom.xml": pom},
        ecosystem="MAVEN",
        allow_maven_cli=False,
    )
    assert res_xml["status"] == "UNVERIFIED"
    assert res_xml["is_production"] is True

    # Even if Maven CLI proves complete resolution of jackson-core only, jackson-databind is ABSENT (never TEST_ONLY)
    res_cli = Layer1ScopeFilter.evaluate_scope(
        "com.fasterxml.jackson.core:jackson-databind",
        manifests={"pom.xml": pom},
        ecosystem="MAVEN",
    )
    assert res_cli["status"] in ("UNVERIFIED", "NOT_IN_GRAPH")
    assert res_cli["dependency_role"] != "TEST_ONLY"


# ---------------------------------------------------------------------------
# Fixtures 6-11: dependencyManagement, inheritance, properties, BOM, profiles, multi-module
# ---------------------------------------------------------------------------


def test_fixture_06_dependency_management_alone_does_not_add_dependency(single_pom_cli):
    pom_empty_deps = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>dm-only</artifactId><version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
          </dependency>
        </dependencies>
      </dependencyManagement>
    </project>"""
    # Authoritative Maven effective-pom proves zero active <dependencies> -> COMPLETE
    res_complete = single_pom_cli(pom_empty_deps)
    assert res_complete.resolution_completeness == "COMPLETE"
    assert res_complete.get_application_candidates() == []

    fallback = single_pom_cli(pom_empty_deps, effective=False)
    assert fallback.resolution_completeness == "PARTIAL"
    assert fallback.classify_package("org.apache.logging.log4j:log4j-core")["status"] == "UNVERIFIED"

    m = res_complete.classify_package("org.apache.logging.log4j:log4j-core")
    assert m["dependency_role"] == "MANAGED_ONLY"
    assert m["provenance"] == "MANAGED_ONLY"
    assert m["in_resolved_graph"] is False
    assert m["is_direct"] is False
    assert m["is_production"] is False

    # If POM ALSO has active unresolved transitives (PARTIAL), managed-only stays UNVERIFIED (never absent!)
    pom_with_active = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>dm-partial</artifactId><version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
          </dependency>
        </dependencies>
      </dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>com.example</groupId><artifactId>unresolvable-parent-lib</artifactId><version>9.9.9</version>
        </dependency>
      </dependencies>
    </project>"""
    res_partial = single_pom_cli(pom_with_active)
    assert res_partial.resolution_completeness == "PARTIAL"
    m_partial = res_partial.classify_package("org.apache.logging.log4j:log4j-core")
    assert m_partial["is_direct"] is False
    assert m_partial["provenance"] == "MANAGED_ONLY"
    assert m_partial["status"] == "UNVERIFIED"
    assert m_partial["is_production"] is True


def test_fixture_07_and_08_parent_inheritance_and_property_interpolation():
    parent_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId>
      <artifactId>parent-app</artifactId>
      <version>2.0.0</version>
      <packaging>pom</packaging>
      <modules><module>child</module></modules>
      <properties>
        <guava.version>32.1.3-jre</guava.version>
        <netty.scope>runtime</netty.scope>
      </properties>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>com.google.guava</groupId>
            <artifactId>guava</artifactId>
            <version>${guava.version}</version>
          </dependency>
        </dependencies>
      </dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>org.slf4j</groupId>
          <artifactId>slf4j-api</artifactId>
          <version>2.0.9</version>
        </dependency>
      </dependencies>
    </project>"""
    child_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent>
        <groupId>com.example</groupId>
        <artifactId>parent-app</artifactId>
        <version>2.0.0</version>
      </parent>
      <artifactId>child</artifactId>
      <dependencies>
        <dependency>
          <groupId>com.google.guava</groupId>
          <artifactId>guava</artifactId>
        </dependency>
        <dependency>
          <groupId>io.netty</groupId>
          <artifactId>netty-handler</artifactId>
          <version>${project.version}</version>
          <scope>${netty.scope}</scope>
        </dependency>
      </dependencies>
    </project>"""

    manifests = {"pom.xml": parent_pom, "child/pom.xml": child_pom}
    # Test authoritative Maven effective-pom path
    res = Layer1ScopeFilter.analyze_maven_project(manifests)
    assert res.effective_pom_sha256 is not None

    g = res.classify_package("com.google.guava:guava")
    assert g["resolved_version"] == "32.1.3-jre"
    assert g["dependency_role"] == "PRODUCTION_COMPILE"
    assert g["source_pom"] == "child/pom.xml"

    n = res.classify_package("io.netty:netty-handler")
    assert n["resolved_version"] == "2.0.0"
    assert n["effective_scope"] == "runtime"
    assert n["dependency_role"] == "PRODUCTION_RUNTIME"

    s = res.classify_package("org.slf4j:slf4j-api")
    assert s["dependency_role"] == "PRODUCTION_COMPILE"


def test_fixture_09_imported_bom_and_failed_bom(tmp_path):
    bom_xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.acme</groupId><artifactId>acme-bom</artifactId><version>1.5.0</version>
      <packaging>pom</packaging>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.17.1</version>
            <scope>runtime</scope>
          </dependency>
        </dependencies>
      </dependencyManagement>
    </project>"""
    _write_repo_pom(tmp_path, "com.acme", "acme-bom", "1.5.0", bom_xml)

    app_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>bom-consumer</artifactId><version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>com.acme</groupId><artifactId>acme-bom</artifactId>
            <version>1.5.0</version><type>pom</type><scope>import</scope>
          </dependency>
        </dependencies>
      </dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>com.fasterxml.jackson.core</groupId>
          <artifactId>jackson-databind</artifactId>
        </dependency>
      </dependencies>
    </project>"""

    # XML fallback resolving local BOM repo must never claim COMPLETE
    res = Layer1ScopeFilter.analyze_maven_project(
        {"pom.xml": app_pom},
        local_repo_dirs=[tmp_path],
        allow_maven_cli=False,
    )
    assert res.resolution_method == "XML_POM_FALLBACK"
    assert res.resolution_completeness == "PARTIAL"
    j = res.classify_package("com.fasterxml.jackson.core:jackson-databind")
    assert j["resolved_version"] == "2.17.1"
    assert j["effective_scope"] == "runtime"
    assert j["dependency_role"] == "PRODUCTION_RUNTIME"

    # Unresolved BOM import must record unresolved_boms and degrade completeness
    bad_bom_pom = app_pom.replace("1.5.0", "9.9.9-MISSING")
    res_bad = Layer1ScopeFilter.analyze_maven_project(
        {"pom.xml": bad_bom_pom},
        local_repo_dirs=[],
        allow_maven_cli=False,
    )
    assert res_bad.unresolved_boms
    assert res_bad.resolution_completeness == "PARTIAL"


def test_fixture_10_active_and_conditional_profiles():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>profiles-app</artifactId><version>1.0.0</version>
      <profiles>
        <profile>
          <id>default-prod</id>
          <activation><activeByDefault>true</activeByDefault></activation>
          <dependencies>
            <dependency>
              <groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version>
            </dependency>
          </dependencies>
        </profile>
        <profile>
          <id>optional-cloud</id>
          <activation><property><name>cloud</name><value>aws</value></property></activation>
          <dependencies>
            <dependency>
              <groupId>software.amazon.awssdk</groupId><artifactId>s3</artifactId><version>2.25.0</version>
            </dependency>
          </dependencies>
        </profile>
      </profiles>
    </project>"""
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom})
    assert "default-prod" in res.active_profiles
    assert "optional-cloud" in res.unknown_condition_profiles

    c = res.classify_package("org.apache.commons:commons-lang3")
    assert c["dependency_role"] == "PRODUCTION_COMPILE"
    assert c["is_production"] is True

    # Profile-conditional dependency stays conservatively UNVERIFIED
    s3 = res.classify_package("software.amazon.awssdk:s3")
    assert s3["status"] == "UNVERIFIED"
    assert s3["provenance"] == "PROFILE_CONDITIONAL"
    assert s3["is_production"] is True

    # Explicitly activating `optional-cloud` resolves s3 as active direct dependency
    res_cloud = Layer1ScopeFilter.analyze_maven_project(
        {"pom.xml": pom}, active_profiles=["optional-cloud"]
    )
    assert "optional-cloud" in res_cloud.active_profiles
    s3_active = res_cloud.classify_package("software.amazon.awssdk:s3")
    assert s3_active["dependency_role"] == "PRODUCTION_COMPILE"
    assert s3_active["provenance"] == "DIRECT"


def test_fixture_11_multimodule_parent_and_child_poms():
    root_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.multi</groupId><artifactId>multi-root</artifactId><version>1.0.0</version>
      <packaging>pom</packaging>
      <modules><module>mod-test</module><module>mod-prod</module></modules>
    </project>"""
    mod_test = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent><groupId>com.multi</groupId><artifactId>multi-root</artifactId><version>1.0.0</version></parent>
      <artifactId>mod-test</artifactId>
      <dependencies>
        <dependency><groupId>org.apache.httpcomponents</groupId><artifactId>httpclient</artifactId><version>4.5.14</version><scope>test</scope></dependency>
      </dependencies>
    </project>"""
    mod_prod = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent><groupId>com.multi</groupId><artifactId>multi-root</artifactId><version>1.0.0</version></parent>
      <artifactId>mod-prod</artifactId>
      <dependencies>
        <dependency><groupId>org.apache.httpcomponents</groupId><artifactId>httpclient</artifactId><version>4.5.14</version><scope>compile</scope></dependency>
      </dependencies>
    </project>"""

    res = Layer1ScopeFilter.analyze_maven_project({
        "pom.xml": root_pom,
        "mod-test/pom.xml": mod_test,
        "mod-prod/pom.xml": mod_prod,
    })
    hc = res.classify_package("org.apache.httpcomponents:httpclient")
    # Production compile in mod-prod must beat test in mod-test
    assert hc["dependency_role"] == "PRODUCTION_COMPILE"
    assert hc["is_production"] is True
    assert len(hc["metadata"]["module_occurrences"]) == 2


# ---------------------------------------------------------------------------
# Fixtures 12-16: Optional, exclusions, multi-path, transitive scope, conflicts
# ---------------------------------------------------------------------------


def test_fixture_12_optional_direct_dependency_retained():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>opt-direct</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>io.micrometer</groupId><artifactId>micrometer-core</artifactId>
          <version>1.12.0</version><optional>true</optional>
        </dependency>
      </dependencies>
    </project>"""
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom})
    mc = res.classify_package("io.micrometer:micrometer-core")
    assert mc["dependency_role"] == "PRODUCTION_COMPILE"
    assert mc["provenance"] == "DIRECT"
    assert mc["is_optional"] is True
    assert mc["metadata"]["optional_direct"] is True
    assert mc["is_production"] is True


def test_fixture_13_to_16_transitive_optional_exclusions_multipath_scope_conflicts(tmp_path):
    # Build local POM repository graph:
    # Root -> A (1.0, compile, excludes X) -> X (1.0, compile)   [Path 1 excluded]
    # Root -> A -> OptLib (1.0, compile, optional=true)            [Transitive optional only]
    # Root -> A -> RuntimeLib (1.0, runtime)                       [compile -> runtime = runtime]
    # Root -> B (1.0, compile) -> C (1.0, compile) -> Shared (2.0, compile) [Depth 3]
    # Root -> D (1.0, compile) -> Shared (1.0, compile)            [Depth 2: nearest-wins 1.0!]
    # Root -> D -> MultiTarget (1.0, compile)                      [Path 2 unexcluded!]
    # Root -> P (1.0, provided) -> ProvChild (1.0, compile)        [provided -> compile = provided]
    # Root -> T (1.0, test) -> TestChild (1.0, compile)            [test -> compile = test]
    # Root -> D -> ExcludedAll (1.0, compile) [D excludes ExcludedAll]
    _write_repo_pom(tmp_path, "com.t", "lib-a", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-a</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>multi-target</artifactId><version>1.0</version></dependency>
        <dependency><groupId>com.t</groupId><artifactId>opt-lib</artifactId><version>1.0</version><optional>true</optional></dependency>
        <dependency><groupId>com.t</groupId><artifactId>runtime-lib</artifactId><version>1.0</version><scope>runtime</scope></dependency>
        <dependency><groupId>com.t</groupId><artifactId>test-transitive-ignored</artifactId><version>1.0</version><scope>test</scope></dependency>
      </dependencies></project>""")
    _write_repo_pom(tmp_path, "com.t", "lib-b", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-b</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>lib-c</artifactId><version>1.0</version></dependency>
      </dependencies></project>""")
    _write_repo_pom(tmp_path, "com.t", "lib-c", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-c</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>shared</artifactId><version>2.0</version></dependency>
      </dependencies></project>""")
    _write_repo_pom(tmp_path, "com.t", "lib-d", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-d</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>shared</artifactId><version>1.0</version></dependency>
        <dependency><groupId>com.t</groupId><artifactId>multi-target</artifactId><version>1.0</version></dependency>
        <dependency><groupId>com.t</groupId><artifactId>excluded-all</artifactId><version>1.0</version></dependency>
      </dependencies></project>""")
    _write_repo_pom(tmp_path, "com.t", "lib-p", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-p</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>prov-child</artifactId><version>1.0</version></dependency>
      </dependencies></project>""")
    _write_repo_pom(tmp_path, "com.t", "lib-t", "1.0", """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>lib-t</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>com.t</groupId><artifactId>test-child</artifactId><version>1.0</version></dependency>
      </dependencies></project>""")
    for leaf in ("multi-target", "opt-lib", "runtime-lib", "prov-child", "test-child", "excluded-all"):
        for ver in (("1.0", "2.0") if leaf == "shared" else ("1.0",)):
            _write_repo_pom(tmp_path, "com.t", leaf, ver, f"""<project><modelVersion>4.0.0</modelVersion>
              <groupId>com.t</groupId><artifactId>{leaf}</artifactId><version>{ver}</version></project>""")
    for ver in ("1.0", "2.0"):
        _write_repo_pom(tmp_path, "com.t", "shared", ver, f"""<project><modelVersion>4.0.0</modelVersion>
          <groupId>com.t</groupId><artifactId>shared</artifactId><version>{ver}</version></project>""")

    root_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.t</groupId><artifactId>root-app</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>com.t</groupId><artifactId>lib-a</artifactId><version>1.0</version>
          <exclusions><exclusion><groupId>com.t</groupId><artifactId>multi-target</artifactId></exclusion></exclusions>
        </dependency>
        <dependency><groupId>com.t</groupId><artifactId>lib-b</artifactId><version>1.0</version></dependency>
        <dependency>
          <groupId>com.t</groupId><artifactId>lib-d</artifactId><version>1.0</version>
          <exclusions><exclusion><groupId>com.t</groupId><artifactId>excluded-all</artifactId></exclusion></exclusions>
        </dependency>
        <dependency><groupId>com.t</groupId><artifactId>lib-p</artifactId><version>1.0</version><scope>provided</scope></dependency>
        <dependency><groupId>com.t</groupId><artifactId>lib-t</artifactId><version>1.0</version><scope>test</scope></dependency>
      </dependencies>
    </project>"""

    # A. XML fallback checks (never claims COMPLETE!)
    res_xml = Layer1ScopeFilter.analyze_maven_project(
        {"pom.xml": root_pom}, local_repo_dirs=[tmp_path], allow_maven_cli=False
    )
    assert res_xml.resolution_completeness == "PARTIAL"

    # Multi-path exclusion: excluded on A -> multi-target, still included via D -> multi-target!
    mt = res_xml.classify_package("com.t:multi-target")
    assert mt["in_resolved_graph"] is True
    assert mt["dependency_role"] == "PRODUCTION_COMPILE"
    assert mt["provenance"] == "TRANSITIVE"
    assert len(mt["metadata"]["dependency_paths"]) >= 1
    assert len(mt["metadata"]["excluded_paths"]) == 1

    # Transitive scope propagation: compile -> runtime
    rt = res_xml.classify_package("com.t:runtime-lib")
    assert rt["dependency_role"] == "PRODUCTION_RUNTIME"
    assert rt["provenance"] == "TRANSITIVE"
    assert rt["effective_scope"] == "runtime"

    # Transitive scope propagation: provided -> compile = provided
    pc = res_xml.classify_package("com.t:prov-child")
    assert pc["dependency_role"] == "PROVIDED"
    assert pc["provenance"] == "TRANSITIVE"

    # Transitive scope propagation: test -> compile = test, BUT under PARTIAL stays conservatively UNVERIFIED!
    tc = res_xml.classify_package("com.t:test-child")
    assert tc["status"] == "UNVERIFIED"
    assert tc["is_production"] is True

    # Under PARTIAL, optional-omitted and excluded-all also stay conservatively UNVERIFIED
    assert res_xml.classify_package("com.t:opt-lib")["status"] == "UNVERIFIED"
    assert res_xml.classify_package("com.t:excluded-all")["status"] == "UNVERIFIED"

    # Version conflict mediation: depth 2 (1.0) beats depth 3 (2.0)
    sh = res_xml.classify_package("com.t:shared")
    assert sh["resolved_version"] == "1.0"
    assert any(c["losing_version"] == "2.0" for c in sh["metadata"]["version_conflicts"])

    # B. Now simulate authoritative COMPLETE Maven CLI (`effective-pom` + `dependency:tree`)
    fake_tree_output = "\n".join([
        "[INFO] com.t:root-app:jar:1.0.0",
        "[INFO] +- com.t:lib-a:jar:1.0:compile",
        "[INFO] |  \\- com.t:runtime-lib:jar:1.0:runtime",
        "[INFO] +- com.t:lib-b:jar:1.0:compile",
        "[INFO] |  \\- com.t:lib-c:jar:1.0:compile",
        "[INFO] +- com.t:lib-d:jar:1.0:compile",
        "[INFO] |  +- com.t:shared:jar:1.0:compile",
        "[INFO] |  \\- com.t:multi-target:jar:1.0:compile",
        "[INFO] +- com.t:lib-p:jar:1.0:provided",
        "[INFO] |  \\- com.t:prov-child:jar:1.0:provided",
        "[INFO] \\- com.t:lib-t:jar:1.0:test",
        "[INFO]    \\- com.t:test-child:jar:1.0:test",
    ])
    import xml.etree.ElementTree as ET
    eff_root_el = ET.fromstring(root_pom)
    with patch.object(
        MavenDependencyResolver,
        "_run_maven_cli",
        return_value={
            "effective_poms": {"pom.xml": eff_root_el},
            "tree_roots": MavenDependencyResolver._parse_dependency_tree_text(fake_tree_output),
            "active_profiles": [],
            "effective_pom_sha256": "eff-sha",
            "dependency_tree_sha256": "tree-sha",
            "effective_pom_ok": True,
            "dependency_tree_ok": True,
            "issues": [],
        },
    ):
        res_cli = Layer1ScopeFilter.analyze_maven_project(
            {"pom.xml": root_pom}, local_repo_dirs=[tmp_path]
        )

    assert res_cli.resolution_completeness == "COMPLETE"
    assert res_cli.resolution_method == "MAVEN_CLI_TREE"
    assert res_cli.dependency_tree_sha256 == "tree-sha"

    # Under COMPLETE authoritative tree:
    assert res_cli.classify_package("com.t:opt-lib")["dependency_role"] == "OPTIONAL_OMITTED"
    assert res_cli.classify_package("com.t:opt-lib")["is_production"] is False
    assert res_cli.classify_package("com.t:excluded-all")["dependency_role"] == "EXCLUDED"
    assert res_cli.classify_package("com.t:excluded-all")["is_production"] is False
    assert res_cli.classify_package("com.t:test-child")["dependency_role"] == "TEST_ONLY"
    assert res_cli.classify_package("com.t:test-child")["is_production"] is False
    assert res_cli.classify_package("com.t:test-transitive-ignored")["dependency_role"] == "ABSENT"
    assert res_cli.classify_package("com.t:multi-target")["dependency_role"] == "PRODUCTION_COMPILE"
    assert res_cli.classify_package("com.t:runtime-lib")["dependency_role"] == "PRODUCTION_RUNTIME"
    assert res_cli.classify_package("com.t:prov-child")["dependency_role"] == "PROVIDED"


# ---------------------------------------------------------------------------
# Fixtures 17-20: Unresolved parent/property, malformed POM, duplicates/classifiers, incomplete
# ---------------------------------------------------------------------------


def test_fixture_17_unresolved_parent_and_property():
    pom_missing_parent = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent>
        <groupId>com.missing</groupId><artifactId>ghost-parent</artifactId><version>9.9.9</version>
      </parent>
      <artifactId>orphan-child</artifactId>
      <dependencies>
        <dependency>
          <groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope>
        </dependency>
        <dependency>
          <groupId>com.example</groupId><artifactId>prop-dep</artifactId>
          <version>${unresolved.ver}</version><scope>${unresolved.scope}</scope>
        </dependency>
      </dependencies>
    </project>"""
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom_missing_parent})
    assert res.resolution_completeness == "PARTIAL"
    assert res.unresolved_parents
    assert res.unresolved_properties

    # Unresolved parent prevents blindly trusting test scope
    j = res.classify_package("junit:junit")
    assert j["status"] == "UNVERIFIED"
    assert j["is_production"] is True

    # Unresolved property in version/scope -> UNVERIFIED
    p = res.classify_package("com.example:prop-dep")
    assert p["status"] == "UNVERIFIED"
    assert p["is_production"] is True
    assert p["metadata"]["unresolved_placeholders"]


def test_fixture_18_malformed_pom():
    malformed = "<project><dependencies><dependency><groupId>junit</groupId>"
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": malformed})
    assert res.resolution_completeness == "FAILED"
    assert "pom.xml" in res.malformed_poms

    j = res.classify_package("junit:junit")
    assert j["status"] == "UNVERIFIED"
    assert j["is_production"] is True
    assert j["is_scope_verified"] is False


def test_fixture_19_duplicate_coordinates_and_classifiers():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>dup-clf</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>io.netty</groupId><artifactId>netty-transport-native-epoll</artifactId>
          <version>4.1.100.Final</version><classifier>linux-x86_64</classifier>
        </dependency>
        <dependency>
          <groupId>io.netty</groupId><artifactId>netty-transport-native-epoll</artifactId>
          <version>4.1.100.Final</version><type>test-jar</type><classifier>tests</classifier><scope>test</scope>
        </dependency>
        <dependency>
          <groupId>org.example</groupId><artifactId>dup-lib</artifactId><version>1.0.0</version><scope>test</scope>
        </dependency>
        <dependency>
          <groupId>org.example</groupId><artifactId>dup-lib</artifactId><version>1.1.0</version><scope>compile</scope>
        </dependency>
      </dependencies>
    </project>"""
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom}, allow_maven_cli=False)

    # Coordinate without classifier selects highest-priority production role and keeps variants
    netty_ga = res.classify_package("io.netty:netty-transport-native-epoll")
    assert netty_ga["dependency_role"] == "PRODUCTION_COMPILE"
    assert len(netty_ga["metadata"]["variants"]) == 2

    # Explicit classifier query matches test-jar variant cleanly
    netty_test = res.classify_package("io.netty:netty-transport-native-epoll:test-jar:tests")
    assert netty_test["dependency_role"] == "TEST_ONLY"
    assert netty_test["is_production"] is False

    # Duplicate coordinate records duplicate_declarations and uses Maven overriding declaration
    dup = res.classify_package("org.example:dup-lib")
    assert dup["resolved_version"] == "1.1.0"
    assert dup["dependency_role"] == "PRODUCTION_COMPILE"
    assert len(dup["metadata"]["duplicate_declarations"]) == 2


def test_fixture_20_incomplete_dependency_resolution_and_reproducibility_metadata(single_pom_cli):
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>incomplete-app</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>6.1.0</version>
        </dependency>
      </dependencies>
    </project>"""
    # Exercise partial resolution even if spring-core and spring-jcl are cached.
    res = single_pom_cli(pom)
    assert res.resolution_completeness == "PARTIAL"
    assert res.effective_pom_sha256 is not None
    assert res.input_manifests_sha256
    assert res.resolution_timestamp
    assert res.completeness_issues

    # Unresolved transitive library missing from incomplete graph MUST be UNVERIFIED
    trans = res.classify_package("org.springframework:spring-jcl")
    assert trans["status"] == "UNVERIFIED"
    assert trans["is_production"] is True
    assert trans["is_scope_verified"] is False


# ---------------------------------------------------------------------------
# Build / Plugin separation + Coordinator end-to-end integration
# ---------------------------------------------------------------------------


def test_build_plugin_separation():
    pom_with_plugin_only = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId><artifactId>plugin-sep</artifactId><version>1.0.0</version>
      <build>
        <plugins>
          <plugin>
            <groupId>org.apache.maven.plugins</groupId>
            <artifactId>maven-checkstyle-plugin</artifactId>
            <version>3.3.1</version>
            <dependencies>
              <dependency>
                <groupId>com.puppycrawl.tools</groupId>
                <artifactId>checkstyle</artifactId>
                <version>10.12.5</version>
              </dependency>
            </dependencies>
          </plugin>
        </plugins>
      </build>
    </project>"""
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom_with_plugin_only})
    assert res.resolution_completeness == "COMPLETE"
    # Plugin deps must NOT leak into application dependency candidates
    assert res.get_application_candidates() == []

    chk = res.classify_package("com.puppycrawl.tools:checkstyle")
    assert chk["status"] == "BUILD_ONLY"
    assert chk["dependency_role"] == "BUILD_PLUGIN"
    assert chk["provenance"] == "BUILD_ONLY"
    assert chk["is_production"] is False
    assert chk["is_scope_verified"] is True


def test_coordinator_runtime_system_build_and_vexbench_provenance_integrity():
    Project.objects.filter(ecosystem="MAVEN", project_name="layer1-org/maven-role-suite").delete()
    project = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="layer1-org/maven-role-suite",
        homepage="https://github.com/layer1-org/maven-role-suite",
    )
    graph = ProjectGraph.objects.create(
        project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-l1-suite"
    )

    # 1. Direct compile NOT imported -> UNREACHABLE
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="commons-io:commons-io", version="2.11.0-l1t",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "commons-io:commons-io", "2.11.0-l1t", "CVE-L1-COMPILE-NI", "Unused compile dep", {"symbol": "FileUtils.copyFile"})

    # 2. Direct runtime NOT imported -> must remain UNVERIFIED (not auto-excluded!)
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.mysql:mysql-connector-j", version="8.0.33-l1t",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "com.mysql:mysql-connector-j", "8.0.33-l1t", "CVE-L1-RUNTIME-NI", "JDBC runtime SPI dep", {"symbol": "NonRegisteringDriver.connect"})

    # 3. Direct system NOT imported -> must remain UNVERIFIED conservatively
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.vendor:local-jni", version="1.0.0-l1t",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "com.vendor:local-jni", "1.0.0-l1t", "CVE-L1-SYSTEM-NI", "System dep", {"symbol": "NativeLib.init"})

    # 4. Direct test -> UNREACHABLE at L1
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="junit:junit", version="4.13.2-l1t",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "junit:junit", "4.13.2-l1t", "CVE-L1-TEST", "Test framework", {"symbol": "Assert.assertEquals"})

    # 5. Package NOT in pom.xml even if ProjectGraphNode says DIRECT -> must NOT be trusted as DIRECT (UNVERIFIED!)
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.apache.logging.log4j:log4j-core", version="2.14.1-l1t",
        is_original_project_package=False, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "org.apache.logging.log4j:log4j-core", "2.14.1-l1t", "CVE-L1-MANAGED-PARTIAL", "Managed only under partial graph", {"symbol": "JndiLookup.lookup"})

    pom_xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.layer1</groupId><artifactId>suite</artifactId><version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1-l1t</version></dependency>
        </dependencies>
      </dependencyManagement>
      <dependencies>
        <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0-l1t</version></dependency>
        <dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.0.33-l1t</version><scope>runtime</scope></dependency>
        <dependency><groupId>com.vendor</groupId><artifactId>local-jni</artifactId><version>1.0.0-l1t</version><scope>system</scope><systemPath>${project.basedir}/lib/local.jar</systemPath></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2-l1t</version><scope>test</scope></dependency>
      </dependencies>
    </project>"""

    files_map = {
        "pom.xml": pom_xml,
        "src/main/java/com/layer1/App.java": (
            "package com.layer1;\n"
            "public class App {\n"
            "    public static void main(String[] args) { System.out.println(\"hello\"); }\n"
            "}\n"
        ),
    }

    res = ReachabilityCoordinator(github_client=_mock_gh_from_files(files_map)).analyze_project(
        project, force_refresh=True
    )
    fmap = {f["cve_id"]: f for f in res["findings"]}

    # Another production dependency can call this library despite no application import.
    assert fmap["CVE-L1-COMPILE-NI"]["verdict"] == "UNVERIFIED"
    assert fmap["CVE-L1-COMPILE-NI"]["layer2_import"] == "NOT_IMPORTED"
    assert fmap["CVE-L1-COMPILE-NI"]["layer1_metadata"]["dependency_role"] == "PRODUCTION_COMPILE"

    # Runtime NOT_IMPORTED must NOT be auto-pruned
    assert fmap["CVE-L1-RUNTIME-NI"]["layer1_scope"] == "RUNTIME"
    assert fmap["CVE-L1-RUNTIME-NI"]["layer1_metadata"]["dependency_role"] == "PRODUCTION_RUNTIME"
    assert fmap["CVE-L1-RUNTIME-NI"]["layer2_import"] == "NOT_IMPORTED"
    assert fmap["CVE-L1-RUNTIME-NI"]["verdict"] == "UNVERIFIED"

    # System with unverified heuristic package mapping cannot claim NOT_IMPORTED and stays UNVERIFIED
    assert fmap["CVE-L1-SYSTEM-NI"]["layer1_scope"] == "SYSTEM"
    assert fmap["CVE-L1-SYSTEM-NI"]["layer2_import"] == "UNVERIFIED"
    assert fmap["CVE-L1-SYSTEM-NI"]["verdict"] == "UNVERIFIED"

    # Direct test -> UNREACHABLE
    assert fmap["CVE-L1-TEST"]["layer1_scope"] == "TEST_ONLY"
    assert fmap["CVE-L1-TEST"]["verdict"] == "UNREACHABLE"

    # Managed-only under partial graph stays UNVERIFIED
    assert fmap["CVE-L1-MANAGED-PARTIAL"]["layer1_scope"] == "UNVERIFIED"
    assert fmap["CVE-L1-MANAGED-PARTIAL"]["verdict"] == "UNVERIFIED"

    # Persisted DB row carries layer1_metadata
    db_finding = CVEReachabilityFinding.objects.filter(
        report_id=res["report_id"], cve_id="CVE-L1-RUNTIME-NI"
    ).first()
    assert db_finding is not None
    assert db_finding.layer1_metadata.get("dependency_role") == "PRODUCTION_RUNTIME"
    assert db_finding.layer1_metadata.get("effective_pom_sha256")


def test_partial_multimodule_malformed_preserves_valid_evidence():
    """Partial POM failure preserves valid module evidence while marking PARTIAL and blocking test pruning."""
    valid_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.partial</groupId><artifactId>valid-mod</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.0</version></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
      </dependencies>
    </project>"""
    broken_pom = "<project><artifactId>broken-mod"

    res = Layer1ScopeFilter.analyze_maven_project({
        "valid-mod/pom.xml": valid_pom,
        "broken-mod/pom.xml": broken_pom,
    })
    assert res.resolution_completeness == "PARTIAL"
    assert "broken-mod/pom.xml" in res.malformed_poms

    # Valid module's compile dependency evidence is preserved
    sn = res.classify_package("org.yaml:snakeyaml")
    assert sn["dependency_role"] == "PRODUCTION_COMPILE"
    assert sn["source_pom"] == "valid-mod/pom.xml"

    # Because sibling module failed to parse, test scope cannot safely be pruned as TEST_ONLY
    jn = res.classify_package("junit:junit")
    assert jn["status"] == "UNVERIFIED"
    assert jn["is_production"] is True


def test_plugin_management_partial_vs_complete_and_coordinator_build_skip(single_pom_cli):
    pom_partial_plugin = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.plug</groupId><artifactId>app</artifactId><version>1.0.0</version>
      <build>
        <pluginManagement>
          <plugins>
            <plugin>
              <groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId><version>3.1.0</version>
              <dependencies>
                <dependency><groupId>com.plug</groupId><artifactId>plugin-helper</artifactId><version>1.0.0</version></dependency>
              </dependencies>
            </plugin>
          </plugins>
        </pluginManagement>
      </build>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.0</version></dependency>
      </dependencies>
    </project>"""
    # A warm ~/.m2 can resolve SnakeYAML offline. Explicitly model a missing
    # dependency tree here; leave the coordinator's real Maven call below intact.
    res_partial = single_pom_cli(pom_partial_plugin)
    assert res_partial.resolution_completeness == "PARTIAL"
    ph = res_partial.classify_package("com.plug:plugin-helper")
    assert ph["status"] == "UNVERIFIED"
    assert ph["provenance"] == "BUILD_ONLY"
    assert ph["is_production"] is True

    # Coordinator end-to-end: COMPLETE empty-app-deps POM with plugin-only CVE -> SKIPPED_BUILD_SCOPE / UNREACHABLE;
    # and PRODUCTION_RUNTIME imported & called -> REACHABLE
    Project.objects.filter(ecosystem="MAVEN", project_name="layer1-org/build-plugin-coord").delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="layer1-org/build-plugin-coord",
        homepage="https://github.com/layer1-org/build-plugin-coord",
    )
    graph = ProjectGraph.objects.create(project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-bp")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.puppycrawl.tools:checkstyle", version="10.12.5-bp",
        is_original_project_package=False, relation="DIRECT", depth=1,
    )
    _create_isolated_vuln("MAVEN", "com.puppycrawl.tools:checkstyle", "10.12.5-bp", "CVE-BP-1", "Checkstyle plugin vuln", {"symbol": "Checker.process"})

    pom_plugin_only = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.bp</groupId><artifactId>bp-app</artifactId><version>1.0.0</version>
      <build>
        <plugins>
          <plugin>
            <groupId>org.apache.maven.plugins</groupId><artifactId>maven-checkstyle-plugin</artifactId><version>3.3.1</version>
            <dependencies>
              <dependency><groupId>com.puppycrawl.tools</groupId><artifactId>checkstyle</artifactId><version>10.12.5-bp</version></dependency>
            </dependencies>
          </plugin>
        </plugins>
      </build>
    </project>"""
    res_bp = ReachabilityCoordinator(
        github_client=_mock_gh_from_files({
            "pom.xml": pom_plugin_only,
            "src/main/java/com/bp/Main.java": "package com.bp; public class Main { public static void main(String[] a) {} }\n",
        })
    ).analyze_project(proj, force_refresh=True)
    assert res_bp["unreachable_cves"] == 1
    f_bp = res_bp["findings"][0]
    assert f_bp["layer1_scope"] == "BUILD_ONLY"
    assert f_bp["layer2_import"] == "SKIPPED_BUILD_SCOPE"
    assert f_bp["layer3_call"] == "SKIPPED_BUILD_SCOPE"
    assert f_bp["verdict"] == "UNREACHABLE"
    assert f_bp["layer1_metadata"]["dependency_role"] == "BUILD_PLUGIN"


def _has_real_offline_maven_cache() -> bool:
    mvn = shutil.which("mvn")
    m2 = Path.home() / ".m2" / "repository"
    required = [
        m2 / "com/fasterxml/jackson/core/jackson-databind/2.17.2/jackson-databind-2.17.2.pom",
        m2 / "commons-beanutils/commons-beanutils/1.9.4/commons-beanutils-1.9.4.pom",
        m2 / "org/apache/httpcomponents/httpclient/4.5.14/httpclient-4.5.14.pom",
        m2 / "org/apache/commons/commons-compress/1.26.1/commons-compress-1.26.1.pom",
        m2 / "ch/qos/logback/logback-classic/1.4.14/logback-classic-1.4.14.pom",
        m2 / "com/google/guava/guava/32.1.3-jre/guava-32.1.3-jre.pom",
        m2 / "junit/junit/4.13.2/junit-4.13.2.pom",
        m2 / "org/yaml/snakeyaml/2.2/snakeyaml-2.2.pom",
    ]
    return bool(mvn and all(p.is_file() for p in required))


@pytest.mark.skipif(not _has_real_offline_maven_cache(), reason="Real Maven CLI and cached .m2 artifacts required")
def test_real_maven_cli_offline_multimodule_integration_and_xml_comparison():
    """Run real `mvn -o -B dependency:tree` multi-module resolution and compare directly against XML fallback."""
    parent_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.research.val</groupId>
  <artifactId>real-parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>helper</module>
    <module>app</module>
  </modules>
  <properties>
    <jackson.ver>2.17.2</jackson.ver>
    <logback.ver>1.4.14</logback.ver>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>${jackson.ver}</version>
      </dependency>
      <dependency>
        <groupId>org.apache.httpcomponents</groupId>
        <artifactId>httpcore</artifactId>
        <version>4.4.16</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"""

    helper_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.research.val</groupId>
    <artifactId>real-parent</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>helper</artifactId>
  <dependencies>
    <dependency>
      <groupId>commons-beanutils</groupId>
      <artifactId>commons-beanutils</artifactId>
      <version>1.9.4</version>
    </dependency>
    <dependency>
      <groupId>org.apache.httpcomponents</groupId>
      <artifactId>httpclient</artifactId>
      <version>4.5.14</version>
      <exclusions>
        <exclusion>
          <groupId>commons-logging</groupId>
          <artifactId>commons-logging</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
  </dependencies>
</project>"""

    app_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.research.val</groupId>
    <artifactId>real-parent</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>app</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>com.research.val</groupId>
      <artifactId>helper</artifactId>
      <version>1.0.0</version>
    </dependency>
    <dependency>
      <groupId>ch.qos.logback</groupId>
      <artifactId>logback-classic</artifactId>
      <version>${logback.ver}</version>
      <scope>runtime</scope>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-compress</artifactId>
      <version>1.26.1</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>32.1.3-jre</version>
      <scope>provided</scope>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>2.2</version>
      <optional>true</optional>
    </dependency>
  </dependencies>
</project>"""

    manifests = {
        "pom.xml": parent_pom,
        "helper/pom.xml": helper_pom,
        "app/pom.xml": app_pom,
    }
    res_cli = Layer1ScopeFilter.analyze_maven_project(manifests, allow_maven_cli=True, offline=True)
    res_xml = Layer1ScopeFilter.analyze_maven_project(manifests, allow_maven_cli=False, offline=True)

    assert res_cli.resolution_method == "MAVEN_CLI_TREE"
    assert res_cli.resolution_completeness == "COMPLETE"
    assert res_cli.resolution_mode == "MAVEN_OFFLINE"
    assert res_cli.effective_pom_sha256
    assert res_cli.dependency_tree_sha256
    assert res_xml.resolution_method == "XML_POM_FALLBACK"
    assert res_xml.resolution_completeness == "PARTIAL"

    # Active resolved coordinate sets AND per-module occurrences must match 1-to-1
    cli_coords = {
        (k[0], k[1]): (v.resolved_version, v.effective_scope, v.provenance)
        for k, v in res_cli.application_dependencies.items()
    }
    xml_coords = {
        (k[0], k[1]): (v.resolved_version, v.effective_scope, v.provenance)
        for k, v in res_xml.application_dependencies.items()
    }
    assert cli_coords == xml_coords

    cli_per_mod = {
        (occ["source_pom"], k[0], k[1]): (occ["resolved_version"], occ["effective_scope"], occ["is_direct"])
        for k, v in res_cli.application_dependencies.items()
        for occ in v.module_occurrences
    }
    xml_per_mod = {
        (occ["source_pom"], k[0], k[1]): (occ["resolved_version"], occ["effective_scope"], occ["is_direct"])
        for k, v in res_xml.application_dependencies.items()
        for occ in v.module_occurrences
    }
    assert cli_per_mod == xml_per_mod
    assert cli_per_mod[("helper/pom.xml", "commons-codec", "commons-codec")][0] == "1.11"
    assert cli_per_mod[("app/pom.xml", "commons-codec", "commons-codec")][0] == "1.16.1"

    # Multi-module direct provenance preserved across reactor modules
    cb = res_cli.classify_package("commons-beanutils:commons-beanutils")
    assert cb["dependency_role"] == "PRODUCTION_COMPILE"
    assert cb["provenance"] == "DIRECT"
    assert cb["is_production_scope_confirmed"] is True

    # Exclusion on httpclient path does NOT drop commons-logging reachable via commons-beanutils
    cl = res_cli.classify_package("commons-logging:commons-logging")
    assert cl["dependency_role"] == "PRODUCTION_COMPILE"
    assert cl["provenance"] == "TRANSITIVE"
    assert cl["metadata"]["excluded_paths"]
    assert any("commons-beanutils:commons-beanutils" in " -> ".join(p) for p in cl["metadata"]["dependency_paths"])

    # Runtime scope propagation (logback-classic runtime -> logback-core & slf4j-api runtime)
    lc = res_cli.classify_package("ch.qos.logback:logback-core")
    slf = res_cli.classify_package("org.slf4j:slf4j-api")
    assert lc["dependency_role"] == "PRODUCTION_RUNTIME"
    assert lc["effective_scope"] == "runtime"
    assert slf["dependency_role"] == "PRODUCTION_RUNTIME"
    assert slf["effective_scope"] == "runtime"

    # Provided direct + transitive propagation
    gv = res_cli.classify_package("com.google.guava:guava")
    fa = res_cli.classify_package("com.google.guava:failureaccess")
    assert gv["dependency_role"] == "PROVIDED"
    assert gv["provenance"] == "DIRECT"
    assert fa["dependency_role"] == "PROVIDED"
    assert fa["provenance"] == "TRANSITIVE"

    # Test direct + transitive propagation
    ju = res_cli.classify_package("junit:junit")
    hc = res_cli.classify_package("org.hamcrest:hamcrest-core")
    assert ju["dependency_role"] == "TEST_ONLY"
    assert ju["is_production"] is False
    assert hc["dependency_role"] == "TEST_ONLY"
    assert hc["provenance"] == "TRANSITIVE"

    # Direct optional retained; transitive optional (commons-compress -> xz) omitted only on COMPLETE CLI
    sy = res_cli.classify_package("org.yaml:snakeyaml")
    assert sy["dependency_role"] == "PRODUCTION_COMPILE"
    assert sy["is_optional"] is True
    assert sy["metadata"]["optional_direct"] is True

    xz_cli = res_cli.classify_package("org.tukaani:xz")
    assert xz_cli["status"] == "OPTIONAL_OMITTED"
    assert xz_cli["is_production"] is False
    xz_xml = res_xml.classify_package("org.tukaani:xz")
    assert xz_xml["status"] == "UNVERIFIED"
    assert xz_xml["is_production"] is True
    assert xz_xml["is_production_scope_confirmed"] is False
    assert xz_xml["should_continue_pipeline"] is True


def test_unverified_continuation_signal_and_coordinator_never_falsely_excludes():
    """Ensure UNVERIFIED sets is_production_scope_confirmed=False and partial metadata never yields TEST_ONLY/ABSENT/MANAGED_ONLY/UNREACHABLE."""
    Project.objects.filter(ecosystem="MAVEN", project_name="layer1-org/partial-safety").delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="layer1-org/partial-safety",
        homepage="https://github.com/layer1-org/partial-safety",
    )
    graph = ProjectGraph.objects.create(project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-safety")

    cves = [
        ("com.safety:unresolved-scope-dep", "1.0.0", "DIRECT", 1, "CVE-SAFE-1"),
        ("com.safety:managed-uncertain", "1.0.0", "INDIRECT", 2, "CVE-SAFE-2"),
        ("com.safety:absent-on-partial", "1.0.0", "INDIRECT", 2, "CVE-SAFE-3"),
        ("org.hamcrest:hamcrest-core", "1.3", "INDIRECT", 2, "CVE-SAFE-4"),
    ]
    for pkg, ver, rel, depth, cve_id in cves:
        ProjectGraphNode.objects.create(
            project_graph=graph, system="MAVEN", name=pkg, version=ver,
            is_original_project_package=(rel == "DIRECT"), relation=rel, depth=depth,
        )
        _create_isolated_vuln("MAVEN", pkg, ver, cve_id, "Partial safety CVE", {"symbol": "Target.run"})

    # POM with unresolved property + uncached transitive dependency -> PARTIAL XML fallback
    pom_partial = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.safety</groupId>
      <artifactId>partial-app</artifactId>
      <version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency><groupId>com.safety</groupId><artifactId>managed-uncertain</artifactId><version>1.0.0</version></dependency>
        </dependencies>
      </dependencyManagement>
      <dependencies>
        <dependency><groupId>com.safety</groupId><artifactId>unresolved-scope-dep</artifactId><version>1.0.0</version><scope>${deploy.scope}</scope></dependency>
        <dependency><groupId>com.uncached</groupId><artifactId>missing-parent-dep</artifactId><version>9.9.9</version></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
      </dependencies>
    </project>"""

    # Direct Layer 1 check on UNVERIFIED signal distinction
    res = Layer1ScopeFilter.analyze_maven_project({"pom.xml": pom_partial})
    assert res.resolution_completeness == "PARTIAL"
    for check_pkg in ("com.safety:unresolved-scope-dep", "com.safety:managed-uncertain", "com.safety:absent-on-partial", "org.hamcrest:hamcrest-core"):
        ev = res.classify_package(check_pkg)
        assert ev["status"] == "UNVERIFIED"
        assert ev["is_production"] is True
        assert ev["is_production_scope_confirmed"] is False
        assert ev["should_continue_pipeline"] is True
        assert ev["is_scope_verified"] is False

    # If a full POM fails Maven CLI effective-pom check, even direct <scope>test</scope> must NOT verify TEST_ONLY
    res_cli_fail = Layer1ScopeFilter.analyze_maven_project({
        "pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <modelVersion>4.0.0</modelVersion>
          <parent><groupId>com.missing</groupId><artifactId>nope</artifactId><version>1.0.0</version></parent>
          <artifactId>broken-eff</artifactId>
          <dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies>
        </project>"""
    })
    assert res_cli_fail.classify_package("junit:junit")["status"] == "UNVERIFIED"

    # End-to-end Coordinator must keep all four UNVERIFIED (never TEST_ONLY/ABSENT/MANAGED_ONLY/UNREACHABLE)
    report = ReachabilityCoordinator(
        github_client=_mock_gh_from_files({
            "pom.xml": pom_partial,
            "src/main/java/com/safety/App.java": "package com.safety; public class App { public void ok() {} }\n",
        })
    ).analyze_project(proj, force_refresh=True)

    assert report["unreachable_cves"] == 0
    assert report["unverified_cves"] == 4
    for f in report["findings"]:
        assert f["layer1_scope"] == "UNVERIFIED"
        assert f["verdict"] == "UNVERIFIED"
        assert f["layer1_metadata"]["is_production_scope_confirmed"] is False
        assert f["layer1_metadata"]["should_continue_pipeline"] is True


