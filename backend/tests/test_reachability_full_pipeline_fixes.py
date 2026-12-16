"""Comprehensive end-to-end tests verifying all 5 Maven Layer 2/3 & workspace fixes."""

import io
import json
import os
import subprocess
import sys
import tarfile
import threading
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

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

from django.db import DatabaseError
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
from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
from apps.reachability_analysis.services.maven_package_resolver import (
    ClassOwnershipRegistry,
    MavenPackageResolver,
)
from apps.reachability_analysis.services.maven_source_classifier import MavenSourceClassifier
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.reachability_path_solver import ReachabilityPathSolver
from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder


def _create_vuln(ecosystem: str, package_name: str, version: str, cve_id: str, summary: str, raw_data=None):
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


def _create_m2_jar(
    repo_dir: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    class_entries: list[str],
    *,
    classifier: str = "",
    dep_type: str = "jar",
    manifest_text: str = "",
) -> Path:
    jar_dir = repo_dir / Path(*group_id.split(".")) / artifact_id / version
    jar_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"-{classifier}" if classifier else ""
    jar_path = jar_dir / f"{artifact_id}-{version}{suffix}.{dep_type}"
    with zipfile.ZipFile(jar_path, "w") as zf:
        for entry in class_entries:
            zf.writestr(entry, b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34")
        if manifest_text:
            zf.writestr("META-INF/MANIFEST.MF", manifest_text)
    return jar_path


def _build_tar_gz_bytes(root_prefix: str, files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel_path, content in files.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            ti = tarfile.TarInfo(name=f"{root_prefix}/{rel_path.lstrip('/')}")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _mock_requests_for_tarball(tar_bytes: bytes, status_code: int = 200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {"Content-Type": "application/gzip"}
    resp.content = tar_bytes
    resp.text = "" if status_code == 200 else f"HTTP {status_code}"
    resp.__enter__ = lambda self: self
    resp.__exit__ = lambda self, *args: None
    return resp


def _setup_project(name: str, ecosystem: str = "MAVEN") -> tuple[Project, ProjectGraph]:
    Project.objects.filter(ecosystem=ecosystem, project_name=name).delete()
    proj = Project.objects.create(
        ecosystem=ecosystem,
        project_type="GITHUB",
        project_name=name,
        homepage=f"https://github.com/{name}",
    )
    graph = ProjectGraph.objects.create(
        project=proj,
        status=ProjectGraph.STATUS_COMPLETE,
        input_fingerprint=f"fp-{name}",
    )
    return proj, graph


def test_01_layer2_evidence_reaches_layer3_shaded_and_fqn_and_missing_is_unverified(tmp_path):
    """Layer 2 resolved packages, JAR classes, FQN refs, and shade relocations drive Layer 3."""
    fake_m2 = tmp_path / "m2"
    _create_m2_jar(
        fake_m2,
        "com.acme",
        "vuln-codec",
        "1.2.3",
        [
            "org/acme/codec/DangerCodec.class",
            "org/acme/codec/DeadCodec.class",
        ],
    )

    pom_xml = """<project>
      <dependencies>
        <dependency><groupId>com.acme</groupId><artifactId>vuln-codec</artifactId><version>1.2.3</version></dependency>
      </dependencies>
      <build><plugins><plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-shade-plugin</artifactId>
        <configuration><relocations><relocation>
          <pattern>org.acme.codec</pattern>
          <shadedPattern>com.app.shaded.codec</shadedPattern>
        </relocation></relocations></configuration>
      </plugin></plugins></build>
    </project>"""

    app_java = """package com.app;
import com.app.shaded.codec.DeadCodec;

public class MainApp {
    public static void main(String[] args) {
        com.app.shaded.codec.DangerCodec.decodeUnsafe(args[0]);
    }

    private void neverCalledLegacy() {
        DeadCodec.dangerCall();
    }
}
"""
    files = {"pom.xml": pom_xml, "src/main/java/com/app/MainApp.java": app_java}
    tar_bytes = _build_tar_gz_bytes("fullfix-shaded-abcdef1", files)

    proj, graph = _setup_project("fullfix/shaded-l2-l3")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.acme:vuln-codec", version="1.2.3",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_vuln(
        "MAVEN", "com.acme:vuln-codec", "1.2.3",
        "CVE-2024-SHADE-DEAD", "DeadCodec.dangerCall RCE",
        {"symbol": "org.acme.codec.DeadCodec.dangerCall"},
    )
    cache = PackageVulnerabilityCache.objects.get(
        ecosystem="MAVEN", package_name="com.acme:vuln-codec", package_version="1.2.3"
    )
    VulnerabilityFinding.objects.create(
        cache=cache,
        vulnerability_id="CVE-2024-SHADE-REACH",
        summary="DangerCodec.decodeUnsafe issue",
        raw_data={"symbol": "org.acme.codec.DangerCodec.decodeUnsafe"},
    )

    ws_root = tmp_path / "workspaces"
    with patch("pathlib.Path.home", return_value=tmp_path / "home"), \
         patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_bytes)):
        # Also spy on get_import_candidates to prove Layer 3 used Layer 2's unified evidence
        with patch.object(
            Layer2ImportAnalyzer,
            "get_import_candidates",
            side_effect=AssertionError("Layer 3 must not fall back to legacy get_import_candidates when layer2_evidence is supplied"),
        ):
            res = ReachabilityCoordinator(workspaces_root=ws_root).analyze_project(proj, force_refresh=True)

    assert res["status"] == "COMPLETED"
    by_cve = {f["cve_id"]: f for f in res["findings"]}
    assert by_cve["CVE-2024-SHADE-REACH"]["layer2_import"] == "IMPORTED"
    assert by_cve["CVE-2024-SHADE-REACH"]["verdict"] == "REACHABLE"
    assert by_cve["CVE-2024-SHADE-DEAD"]["layer2_import"] == "IMPORTED"
    assert by_cve["CVE-2024-SHADE-DEAD"]["verdict"] == "DEAD_CODE_PRUNED"

    # Conservative check: unverified/ambiguous Layer 2 evidence passed directly to Layer 3 stays UNVERIFIED
    cg = CallGraphBuilder.build({"src/main/java/com/app/Safe.java": "package com.app;\npublic class Safe { public void ok() {} }\n"}, ecosystem="MAVEN")
    l3_unverified = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["DangerCodec.decodeUnsafe"],
        package_name="com.acme:vuln-codec",
        dependency_type="DIRECT",
        layer2_evidence={"is_mapping_verified": False, "is_heuristic_only": True},
    )
    assert l3_unverified.verdict == "UNVERIFIED"


def test_02_uncached_unknown_artifact_resolution_classifier_cache_and_failure(tmp_path):
    """Resolve cached g:a:v:classifier:type, simulate mvn dependency:get, and fail conservatively."""
    m2_dir = tmp_path / "m2repo"
    cache_dir = tmp_path / "pkgcache"
    _create_m2_jar(
        m2_dir, "com.ex", "widget", "1.4.0",
        ["com/ex/widget/jdk15/FastWidget.class"],
        classifier="jdk15",
    )
    _create_m2_jar(
        m2_dir, "com.ex", "widget", "1.4.0",
        ["com/ex/widget/core/BaseWidget.class"],
        classifier="",
    )

    resolver = MavenPackageResolver(local_repo_dirs=[m2_dir], cache_dir=cache_dir, allow_maven_download=False)
    m_cls = resolver.resolve_package(
        "com.ex:widget", "1.4.0", l1_metadata={"classifier": "jdk15", "dependency_type_packaging": "jar"}
    )
    m_std = resolver.resolve_package("com.ex:widget", "1.4.0")

    assert m_cls.artifact_resolution_status == "LOCAL_CACHE_HIT"
    assert m_cls.coordinate_key == "com.ex:widget:1.4.0:jdk15:jar"
    assert "com.ex.widget.jdk15" in m_cls.exact_packages
    assert "com.ex.widget.core" not in m_cls.exact_packages
    assert m_std.coordinate_key == "com.ex:widget:1.4.0::jar"
    assert "com.ex.widget.core" in m_std.exact_packages

    # Verify disk cache written & reused even in a fresh resolver instance without calling ZipFile again
    fresh = MavenPackageResolver(local_repo_dirs=[m2_dir], cache_dir=cache_dir, allow_maven_download=False)
    with patch("zipfile.ZipFile", side_effect=AssertionError("Should hit disk JSON cache without re-reading JAR")):
        m_cached = fresh.resolve_package(
            "com.ex:widget", "1.4.0", l1_metadata={"classifier": "jdk15", "dependency_type_packaging": "jar"}
        )
    assert "com.ex.widget.jdk15" in m_cached.exact_packages

    # Uncached artifact resolved via mocked `mvn dependency:get`
    def _fake_mvn_get(cmd, **kwargs):
        _create_m2_jar(
            m2_dir, "org.unseen", "custom-codec", "3.0.0",
            ["org/unseen/wire/PacketReader.class"],
        )
        proc = MagicMock()
        proc.returncode = 0
        proc.stdout = ""
        proc.stderr = ""
        return proc

    dl_resolver = MavenPackageResolver(local_repo_dirs=[m2_dir], cache_dir=cache_dir, allow_maven_download=True)
    with patch("shutil.which", return_value="mvn"), \
         patch("apps.reachability_analysis.services.maven_package_resolver.subprocess.run", side_effect=_fake_mvn_get):
        m_dl = dl_resolver.resolve_package("org.unseen:custom-codec", "3.0.0")
    assert m_dl.artifact_resolution_status == "MAVEN_DOWNLOADED"
    assert m_dl.is_mapping_verified is True
    assert "org.unseen.wire" in m_dl.exact_packages

    # Failed download must record failure and stay unverified -> never NOT_IMPORTED / UNREACHABLE
    def _fake_mvn_fail(cmd, **kwargs):
        proc = MagicMock()
        proc.returncode = 1
        proc.stdout = ""
        proc.stderr = "[ERROR] Could not find artifact com.missing:nope:jar:9.9.9 in central"
        return proc

    fail_resolver = MavenPackageResolver(local_repo_dirs=[m2_dir], cache_dir=cache_dir, allow_maven_download=True)
    with patch("shutil.which", return_value="mvn"), \
         patch("apps.reachability_analysis.services.maven_package_resolver.subprocess.run", side_effect=_fake_mvn_fail):
        m_fail = fail_resolver.resolve_package("com.missing:nope", "9.9.9")

    assert m_fail.artifact_resolution_status == "DOWNLOAD_FAILED"
    assert m_fail.is_mapping_verified is False
    assert any("Could not find artifact" in r or "Failed to resolve" in r for r in m_fail.resolution_failures)

    # End-to-end Coordinator check for unknown uncached artifact -> must be UNVERIFIED, NEVER UNREACHABLE
    proj, graph = _setup_project("fullfix/uncached-unknown")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.missing:nope", version="9.9.9",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_vuln("MAVEN", "com.missing:nope", "9.9.9", "CVE-2024-UNRESOLV", "Bug in Unknown", {"symbol": "Nope.boom"})
    tar_bytes = _build_tar_gz_bytes("repo-main", {
        "pom.xml": "<project><dependencies><dependency><groupId>com.missing</groupId><artifactId>nope</artifactId><version>9.9.9</version></dependency></dependencies></project>",
        "src/main/java/com/app/App.java": "package com.app;\npublic class App { public static void main(String[] a) {} }\n",
    })
    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_bytes)):
        res = ReachabilityCoordinator(workspaces_root=tmp_path / "ws").analyze_project(proj, force_refresh=True)
    assert res["findings"][0]["layer2_import"] == "UNVERIFIED"
    assert res["findings"][0]["verdict"] == "UNVERIFIED"


def test_03_full_tarball_over_100_java_and_50_resources_plus_shallow_clone_and_no_partial_fallback(tmp_path):
    """Over 100 Java files & 50 resources scanned in single snapshot; shallow clone fallback; no capped tree fallback."""
    repo_files: dict[str, bytes | str] = {
        "pom.xml": """<project><dependencies>
            <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
            <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.5.0</version><scope>runtime</scope></dependency>
        </dependencies></project>""",
        "assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00",
    }
    for i in range(1, 126):
        if i == 125:
            repo_files[f"src/main/java/com/bulk/p{i:03d}/File{i:03d}.java"] = (
                f"package com.bulk.p{i:03d};\n"
                "import org.yaml.snakeyaml.Yaml;\n"
                f"public class File{i:03d} {{\n"
                "    public static void main(String[] args) {\n"
                "        new Yaml().load(args[0]);\n"
                "    }\n"
                "}\n"
            )
        else:
            repo_files[f"src/main/java/com/bulk/p{i:03d}/File{i:03d}.java"] = (
                f"package com.bulk.p{i:03d};\npublic class File{i:03d} {{ public void noop() {{}} }}\n"
            )
    for r in range(1, 66):
        if r == 65:
            repo_files[f"src/main/resources/cfg/r{r:02d}.properties"] = "spring.datasource.driver-class-name=org.postgresql.Driver\n"
        else:
            repo_files[f"src/main/resources/cfg/r{r:02d}.properties"] = f"key{r}=val{r}\n"

    tar_bytes = _build_tar_gz_bytes("bulk-owner-repo-deadbeef01234567", repo_files)
    proj, graph = _setup_project("fullfix/bulk-125-files")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.yaml:snakeyaml", version="1.33",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.postgresql:postgresql", version="42.5.0",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    # The real JAR overloads load. This synthetic positive control targets the String overload.
    _create_vuln("MAVEN", "org.yaml:snakeyaml", "1.33", "CVE-2022-BULK", "Yaml load", {"symbol": "org.yaml.snakeyaml.Yaml.load(java.lang.String)"})
    _create_vuln("MAVEN", "org.postgresql:postgresql", "42.5.0", "CVE-2022-RES65", "Driver connect", {"symbol": "Driver.connect"})

    ws_root = tmp_path / "ws_bulk"
    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_bytes)) as mock_get:
        res = ReachabilityCoordinator(workspaces_root=ws_root).analyze_project(proj, force_refresh=True)

    assert mock_get.call_count == 1
    assert res["status"] == "COMPLETED"
    assert res["scanned_files_count"] == 125
    assert res["file_inventory_summary"]["production_source_files_count"] == 125
    assert res["file_inventory_summary"]["resource_files_count"] == 65
    assert res["file_inventory_summary"]["binary_files_count"] == 1
    by_bulk_cve = {f["cve_id"]: f for f in res["findings"]}
    assert by_bulk_cve["CVE-2022-BULK"]["verdict"] == "REACHABLE"
    assert "File125.java" in by_bulk_cve["CVE-2022-BULK"]["call_chain_string"]
    assert by_bulk_cve["CVE-2022-RES65"]["layer2_import"] == "UNVERIFIED"
    assert any("r65.properties" in r.get("file", "") for r in by_bulk_cve["CVE-2022-RES65"]["layer2_metadata"].get("spi_and_config_references", []))
    assert by_bulk_cve["CVE-2022-RES65"]["verdict"] == "UNVERIFIED"
    assert res["snapshot_checksum"]
    assert res["workspace_retained"] is False

    # Real local git shallow clone test (when archive fails with 404 -> git clone --depth 1)
    src_git = tmp_path / "real_git_src"
    (src_git / "src" / "main" / "java" / "com" / "ex").mkdir(parents=True)
    (src_git / "pom.xml").write_text(repo_files["pom.xml"], encoding="utf-8")
    (src_git / "src" / "main" / "java" / "com" / "ex" / "CloneApp.java").write_text(
        "package com.ex;\nimport org.yaml.snakeyaml.Yaml;\n"
        "public class CloneApp { public static void main(String[] a) { new Yaml().load(a[0]); } }\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=src_git, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=src_git, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=src_git, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=src_git, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=src_git, check=True, capture_output=True)
    expected_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src_git, check=True, capture_output=True, text=True).stdout.strip()

    proj2, graph2 = _setup_project("fullfix/clone-fallback")
    ProjectGraphNode.objects.create(
        project_graph=graph2, system="MAVEN", name="org.yaml:snakeyaml", version="1.33",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    orig_sub_run = subprocess.run

    def _redirect_git_clone(cmd, *args, **kwargs):
        if isinstance(cmd, list) and cmd and "git" in str(cmd[0]).lower() and "clone" in cmd:
            assert "--depth" in cmd and "1" in cmd
            import shutil as _sh
            dest_dir = Path(cmd[-1])
            _sh.copytree(src_git, dest_dir, dirs_exist_ok=True)
            res_p = MagicMock()
            res_p.returncode = 0
            res_p.stdout = ""
            res_p.stderr = ""
            return res_p
        return orig_sub_run(cmd, *args, **kwargs)

    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(b"", status_code=404)), \
         patch("subprocess.run", side_effect=_redirect_git_clone):
        res_clone = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_clone").analyze_project(proj2, force_refresh=True)
    assert res_clone["status"] == "COMPLETED"
    assert res_clone["commit_sha"] == expected_sha
    assert res_clone["findings"][0]["verdict"] == "REACHABLE"

    # Both tarball and shallow clone fail on real GitHubClient -> FAILED & retained (no capped REST API fallback)
    proj3, graph3 = _setup_project("fullfix/snapshot-fail")
    ProjectGraphNode.objects.create(
        project_graph=graph3, system="MAVEN", name="org.yaml:snakeyaml", version="1.33",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    ws_fail = tmp_path / "ws_fail"
    gh_real = GitHubClient()
    with patch.object(gh_real, "download_and_extract_tarball", return_value=(None, "HTTP 500")), \
         patch.object(gh_real, "shallow_clone_repo", return_value=(None, "git failed", "")):
        res_fail = ReachabilityCoordinator(github_client=gh_real, workspaces_root=ws_fail).analyze_project(proj3, force_refresh=True)
    assert res_fail["status"] == "FAILED"
    assert res_fail["scan_completeness"] == "FAILED"
    assert res_fail["workspace_retained"] is True
    assert (ws_fail / res_fail["workspace_id"]).is_dir()


def test_04_custom_maven_source_and_test_roots_multimodule_and_generated_and_ambiguous(tmp_path):
    """Custom sourceDirectory/testSourceDirectory, build-helper, generated-sources, /test/ package safety, and ambiguous roots."""
    root_pom = """<project>
      <groupId>com.mm</groupId><artifactId>parent</artifactId><version>1.0</version>
      <packaging>pom</packaging>
      <properties><custom.src.dir>custom-src</custom.src.dir></properties>
      <modules><module>module-a</module></modules>
    </project>"""
    child_pom = """<project>
      <parent><groupId>com.mm</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
      <artifactId>module-a</artifactId>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
        <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></dependency>
      </dependencies>
      <build>
        <sourceDirectory>${custom.src.dir}</sourceDirectory>
        <testSourceDirectory>custom-tests</testSourceDirectory>
        <plugins><plugin>
          <groupId>org.codehaus.mojo</groupId><artifactId>build-helper-maven-plugin</artifactId>
          <executions><execution><goals><goal>add-source</goal></goals>
            <configuration><sources><source>extra-src</source></sources></configuration>
          </execution></executions>
        </plugin></plugins>
      </build>
    </project>"""

    files = {
        "pom.xml": root_pom,
        "module-a/pom.xml": child_pom,
        # Contains `test/mock/fixture` inside declared custom PRODUCTION root -> must NOT be skipped!
        "module-a/custom-src/com/prod/test/mock/fixture/ProdTestHelper.java": (
            "package com.prod.test.mock.fixture;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "public class ProdTestHelper { public static void main(String[] a) { new Yaml().load(a[0]); } }\n"
        ),
        "module-a/extra-src/com/prod/ExtraApi.java": "package com.prod;\npublic class ExtraApi { public void ok() {} }\n",
        "module-a/target/generated-sources/antlr4/GenParser.java": "package com.gen;\npublic class GenParser {}\n",
        # Custom test root imports & calls commons-io -> must NOT trigger production import or reachability!
        "module-a/custom-tests/com/suite/CustomSpec.java": (
            "package com.suite;\n"
            "import org.apache.commons.io.FileUtils;\n"
            "public class CustomSpec { public void testClean() throws Exception { FileUtils.cleanDirectory(null); } }\n"
        ),
    }

    tar_bytes = _build_tar_gz_bytes("custom-roots-main", files)
    proj, graph = _setup_project("fullfix/custom-roots")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.yaml:snakeyaml", version="1.33",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="commons-io:commons-io", version="2.11.0",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_vuln("MAVEN", "org.yaml:snakeyaml", "1.33", "CVE-MM-YAML", "Yaml.load", {"symbol": "Yaml.load"})
    _create_vuln("MAVEN", "commons-io:commons-io", "2.11.0", "CVE-MM-IO", "FileUtils.cleanDirectory", {"symbol": "FileUtils.cleanDirectory"})

    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_bytes)):
        res = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_roots").analyze_project(proj, force_refresh=True)

    assert res["status"] == "COMPLETED"
    inv = res["file_inventory_summary"]
    assert inv["production_source_files_count"] == 3  # ProdTestHelper + ExtraApi + GenParser
    assert inv["generated_java_files_count"] == 1
    assert inv["test_source_files_count"] == 1
    by_cve = {f["cve_id"]: f for f in res["findings"]}
    assert by_cve["CVE-MM-YAML"]["verdict"] == "REACHABLE"
    assert by_cve["CVE-MM-IO"]["layer2_import"] == "NOT_IMPORTED"
    assert by_cve["CVE-MM-IO"]["verdict"] == "UNVERIFIED"

    # Ambiguous unrooted Java file -> preserves uncertainty, blocks UNREACHABLE -> UNVERIFIED
    files_amb = dict(files)
    files_amb["module-a/mystery-dir/Unclassified.java"] = "package com.mys;\npublic class Unclassified {}\n"
    tar_amb = _build_tar_gz_bytes("custom-roots-amb", files_amb)
    proj_amb, graph_amb = _setup_project("fullfix/ambiguous-roots")
    ProjectGraphNode.objects.create(
        project_graph=graph_amb, system="MAVEN", name="commons-io:commons-io", version="2.11.0",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_amb)):
        res_amb = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_amb").analyze_project(proj_amb, force_refresh=True)
    assert res_amb["status"] == "PARTIAL"
    assert res_amb["findings"][0]["verdict"] == "UNVERIFIED"
    assert res_amb["workspace_retained"] is True


def test_05_same_package_disambiguation_duplicates_project_overlap_and_shaded(tmp_path):
    """Disambiguate project vs single-dep vs duplicate-dep vs shaded same-package references."""
    fake_m2 = tmp_path / "m2"
    _create_m2_jar(
        fake_m2, "com.shared", "alpha-lib", "1.0.0",
        ["com/shared/AlphaOnly.class", "com/shared/Twin.class", "com/shared/Clash.class"],
    )
    _create_m2_jar(
        fake_m2, "com.shared", "beta-lib", "1.0.0",
        ["com/shared/Twin.class", "com/shared/BetaOnly.class"],
    )
    _create_m2_jar(
        fake_m2, "com.orig", "shade-src", "1.0.0",
        ["org/orig/impl/ShadedSink.class"],
    )

    pom_xml = """<project>
      <dependencies>
        <dependency><groupId>com.shared</groupId><artifactId>alpha-lib</artifactId><version>1.0.0</version></dependency>
        <dependency><groupId>com.shared</groupId><artifactId>beta-lib</artifactId><version>1.0.0</version></dependency>
        <dependency><groupId>com.orig</groupId><artifactId>shade-src</artifactId><version>1.0.0</version></dependency>
      </dependencies>
      <build><plugins><plugin>
        <groupId>org.apache.maven.plugins</groupId><artifactId>maven-shade-plugin</artifactId>
        <configuration><relocations><relocation>
          <pattern>org.orig.impl</pattern>
          <shadedPattern>com.myapp.reloc.impl</shadedPattern>
        </relocation></relocations></configuration>
      </plugin></plugins></build>
    </project>"""

    # 1. Single-dep same-package call -> IMPORTED & REACHABLE
    proj1, g1 = _setup_project("fullfix/samepkg-single")
    ProjectGraphNode.objects.create(project_graph=g1, system="MAVEN", name="com.shared:alpha-lib", version="1.0.0", is_original_project_package=True, relation="DIRECT", depth=1)
    _create_vuln("MAVEN", "com.shared:alpha-lib", "1.0.0", "CVE-SP-ALPHA", "AlphaOnly.trigger", {"symbol": "AlphaOnly.trigger"})
    tar1 = _build_tar_gz_bytes("sp1", {
        "pom.xml": pom_xml,
        "src/main/java/com/shared/ProjectOnly.java": "package com.shared;\npublic class ProjectOnly { public void hi() {} }\n",
        "src/main/java/com/shared/AppCaller.java": "package com.shared;\npublic class AppCaller { public static void main(String[] a) { new ProjectOnly().hi(); AlphaOnly.trigger(); } }\n",
    })
    with patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar1)):
        r1 = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_sp1").analyze_project(proj1, force_refresh=True)
    assert r1["findings"][0]["layer2_import"] == "IMPORTED"
    assert r1["findings"][0]["verdict"] == "REACHABLE"

    # 2. Duplicate Twin across alpha-lib and beta-lib -> AMBIGUOUS_OWNERSHIP -> UNVERIFIED (not IMPORTED, not NOT_IMPORTED)
    proj2, g2 = _setup_project("fullfix/samepkg-dup")
    ProjectGraphNode.objects.create(project_graph=g2, system="MAVEN", name="com.shared:alpha-lib", version="1.0.0", is_original_project_package=True, relation="DIRECT", depth=1)
    tar2 = _build_tar_gz_bytes("sp2", {
        "pom.xml": pom_xml,
        "src/main/java/com/shared/DupCaller.java": "package com.shared;\npublic class DupCaller { public static void main(String[] a) { Twin.run(); } }\n",
    })
    with patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar2)):
        r2 = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_sp2").analyze_project(proj2, force_refresh=True)
    assert r2["findings"][0]["layer2_import"] == "UNVERIFIED"
    assert r2["findings"][0]["verdict"] == "UNVERIFIED"
    assert r2["findings"][0]["layer2_metadata"].get("has_ambiguous_ownership") is True

    # 3. Project class Clash collides with JAR Clash -> AMBIGUOUS_OWNERSHIP -> UNVERIFIED
    proj3, g3 = _setup_project("fullfix/samepkg-proj-clash")
    ProjectGraphNode.objects.create(project_graph=g3, system="MAVEN", name="com.shared:alpha-lib", version="1.0.0", is_original_project_package=True, relation="DIRECT", depth=1)
    tar3 = _build_tar_gz_bytes("sp3", {
        "pom.xml": pom_xml,
        "src/main/java/com/shared/Clash.java": "package com.shared;\npublic class Clash {}\n",
        "src/main/java/com/shared/UseClash.java": "package com.shared;\npublic class UseClash { public void go() { new Clash(); } }\n",
    })
    with patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar3)):
        r3 = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_sp3").analyze_project(proj3, force_refresh=True)
    assert r3["findings"][0]["layer2_import"] == "UNVERIFIED"
    assert r3["findings"][0]["verdict"] == "UNVERIFIED"

    # 4. Relocated shaded same-package reference without import -> IMPORTED & REACHABLE
    proj4, g4 = _setup_project("fullfix/samepkg-shaded")
    ProjectGraphNode.objects.create(project_graph=g4, system="MAVEN", name="com.orig:shade-src", version="1.0.0", is_original_project_package=True, relation="DIRECT", depth=1)
    _create_vuln("MAVEN", "com.orig:shade-src", "1.0.0", "CVE-SP-SHADE", "ShadedSink.exec", {"symbol": "org.orig.impl.ShadedSink.exec"})
    tar4 = _build_tar_gz_bytes("sp4", {
        "pom.xml": pom_xml,
        "src/main/java/com/myapp/reloc/impl/ShadeConsumer.java": (
            "package com.myapp.reloc.impl;\n"
            "public class ShadeConsumer { public static void main(String[] a) { ShadedSink.exec(); } }\n"
        ),
    })
    with patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar4)):
        r4 = ReachabilityCoordinator(workspaces_root=tmp_path / "ws_sp4").analyze_project(proj4, force_refresh=True)
    assert r4["findings"][0]["layer2_import"] == "IMPORTED"
    assert r4["findings"][0]["verdict"] == "REACHABLE"


def test_06_workspace_retention_on_interrupt_and_db_failure_plus_safe_resume(tmp_path):
    """Retain workspace on mid-run interrupt & DB failure; resume without re-downloading; cleanup strictly after commit."""
    tar_bytes = _build_tar_gz_bytes("ws-lifecycle-sha1234", {
        "pom.xml": "<project><dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>",
        "src/main/java/com/app/App.java": "package com.app;\nimport org.yaml.snakeyaml.Yaml;\npublic class App { public static void main(String[] a) { new Yaml().load(a[0]); } }\n",
    })
    proj, graph = _setup_project("fullfix/ws-lifecycle")
    ProjectGraphNode.objects.create(project_graph=graph, system="MAVEN", name="org.yaml:snakeyaml", version="1.33", is_original_project_package=True, relation="DIRECT", depth=1)
    _create_vuln("MAVEN", "org.yaml:snakeyaml", "1.33", "CVE-WS-1", "Yaml load", {"symbol": "org.yaml.snakeyaml.Yaml.load(java.lang.String)"})

    ws_root = tmp_path / "workspaces"
    coord = ReachabilityCoordinator(workspaces_root=ws_root)

    # A) Simulate KeyboardInterrupt during Layer 3 -> workspace & L1/L2 checkpoints preserved
    with patch("requests.Session.get", return_value=_mock_requests_for_tarball(tar_bytes)), \
         patch.object(CallGraphBuilder, "build", side_effect=KeyboardInterrupt("Simulated SIGINT")):
        with pytest.raises(KeyboardInterrupt):
            coord.analyze_project(proj, force_refresh=True)

    ws_dirs = list(ws_root.glob(f"proj_{proj.id}_*"))
    assert len(ws_dirs) == 1
    ws_dir = ws_dirs[0]
    ws_id = ws_dir.name
    state_after_int = json.loads((ws_dir / "workspace_state.json").read_text(encoding="utf-8"))
    assert state_after_int["layer_statuses"]["layer1"]["status"] == "COMPLETED"
    assert state_after_int["layer_statuses"]["layer2"]["status"] == "COMPLETED"
    assert state_after_int["layer_statuses"]["layer3"]["status"] == "INTERRUPTED"
    assert (ws_dir / "checkpoints" / "layer1_cache.json").is_file()
    assert (ws_dir / "checkpoints" / "layer2_cache.json").is_file()

    # B) Resume cleanly WITHOUT re-downloading, then simulate DB persistence failure -> workspace MUST remain!
    with patch("requests.Session.get", side_effect=AssertionError("Must NOT re-download when resuming!")), \
         patch.object(CVEReachabilityFinding.objects, "bulk_create", side_effect=DatabaseError("Simulated DB crash")):
        with pytest.raises(DatabaseError):
            coord.analyze_project(proj, force_refresh=True, resume_workspace_id=ws_id)

    assert ws_dir.is_dir()
    state_after_db_fail = json.loads((ws_dir / "workspace_state.json").read_text(encoding="utf-8"))
    assert state_after_db_fail["layer_statuses"]["layer3"]["status"] == "COMPLETED"
    assert state_after_db_fail["layer_statuses"]["persistence"]["status"] == "FAILED"
    assert state_after_db_fail["report_persisted"] is False
    # Atomic transaction rolled back -> zero orphaned COMPLETED reports for this failed commit
    assert ProjectReachabilityReport.objects.filter(project=proj, status="COMPLETED").count() == 0

    # C) Final resume from Layer 3 checkpoint -> commits DB report and DELETES workspace strictly afterward!
    with patch("requests.Session.get", side_effect=AssertionError("Must NOT re-download when resuming!")):
        res_final = coord.analyze_project(proj, force_refresh=True, resume_workspace_id=ws_id)

    assert res_final["status"] == "COMPLETED"
    assert res_final["workspace_id"] == ws_id
    assert res_final["workspace_retained"] is False
    assert res_final["layer_status_metadata"]["snapshot"]["status"] == "COMPLETED"
    assert res_final["layer_status_metadata"]["layer1"]["status"] == "COMPLETED"
    assert res_final["layer_status_metadata"]["layer2"]["status"] == "COMPLETED"
    assert res_final["layer_status_metadata"]["layer3"]["status"] == "COMPLETED"
    assert res_final["layer_status_metadata"]["layer4"]["status"] == "COMPLETED"
    assert res_final["layer_status_metadata"]["persistence"]["status"] == "COMPLETED"
    assert res_final["findings"][0]["verdict"] == "REACHABLE"
    assert not ws_dir.exists()


def test_07_concurrent_analyses_isolated_workspaces(tmp_path):
    """Two concurrent analyses create separate isolated workspaces and never overwrite or delete each other."""
    from apps.reachability_analysis.services.workspace_manager import RepositoryWorkspaceManager

    ws_root = tmp_path / "concurrent_ws"
    mgr = RepositoryWorkspaceManager(workspaces_root=ws_root)

    tar_a = _build_tar_gz_bytes("repo-a-111", {
        "pom.xml": "<project/>",
        "src/main/java/com/a/ServiceA.java": "package com.a;\npublic class ServiceA {}\n",
    })
    tar_b = _build_tar_gz_bytes("repo-b-222", {
        "pom.xml": "<project/>",
        "src/main/java/com/b/ServiceB.java": "package com.b;\npublic class ServiceB {}\n",
    })

    barrier = threading.Barrier(2, timeout=15)
    results = {}
    errors = []

    def _routed_session_get(self_sess, url, *args, **kwargs):
        if "repo101" in str(url):
            return _mock_requests_for_tarball(tar_a)
        return _mock_requests_for_tarball(tar_b)

    def _run_ws(key: int):
        try:
            gh = GitHubClient()
            snap, state = mgr.create_or_resume_workspace(
                project_id=key, owner="org", repo_name=f"repo{key}",
                requested_ref="HEAD", ecosystem="MAVEN", github_client=gh,
            )
            # Both workspaces must simultaneously exist on disk before cleanup
            barrier.wait()
            results[key] = {
                "workspace_id": snap.workspace_id,
                "ws_exists_while_concurrent": snap.workspace_dir.is_dir(),
                "files": set(snap.source_files_content.keys()),
                "checksum": snap.snapshot_checksum,
            }
            barrier.wait()
            retained = mgr.finalize_and_cleanup(
                snap.workspace_dir, state, all_layers_complete=True, report_persisted=True
            )
            results[key]["retained_after_cleanup"] = retained
            results[key]["exists_after_cleanup"] = snap.workspace_dir.exists()
        except BaseException as exc:
            errors.append(exc)

    with patch("requests.Session.get", autospec=True, side_effect=_routed_session_get):
        t1 = threading.Thread(target=_run_ws, args=(101,))
        t2 = threading.Thread(target=_run_ws, args=(202,))
        t1.start()
        t2.start()
        t1.join(timeout=20)
        t2.join(timeout=20)

    assert not errors
    assert results[101]["workspace_id"] != results[202]["workspace_id"]
    assert results[101]["ws_exists_while_concurrent"] is True
    assert results[202]["ws_exists_while_concurrent"] is True
    assert results[101]["files"] == {"src/main/java/com/a/ServiceA.java"}
    assert results[202]["files"] == {"src/main/java/com/b/ServiceB.java"}
    assert results[101]["checksum"] != results[202]["checksum"]
    assert results[101]["retained_after_cleanup"] is False
    assert results[202]["retained_after_cleanup"] is False
    assert results[101]["exists_after_cleanup"] is False
    assert results[202]["exists_after_cleanup"] is False
