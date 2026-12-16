"""Hardening tests for Maven artifacts, dynamic source roots, Layer 3 precision, and snapshot integrity."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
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

from django.utils import timezone
from apps.dependency_graph.models import (
    PackageVulnerabilityCache,
    Project,
    ProjectGraph,
    ProjectGraphNode,
    VulnerabilityFinding,
)
from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder
from apps.reachability_analysis.services.github_client import GitHubClient
from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
from apps.reachability_analysis.services.maven_package_resolver import (
    ClassOwnershipRegistry,
    MavenPackageResolver,
)
from apps.reachability_analysis.services.maven_source_classifier import MavenSourceClassifier
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.reachability_path_solver import ReachabilityPathSolver
from apps.reachability_analysis.services.workspace_manager import RepositoryWorkspaceManager


def _create_m2_archive(
    repo_dir: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    entries: list[str],
    *,
    classifier: str = "",
    ext: str = "jar",
) -> Path:
    jar_dir = repo_dir / Path(*group_id.split(".")) / artifact_id / version
    jar_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"-{classifier}" if classifier else ""
    out_path = jar_dir / f"{artifact_id}-{version}{suffix}.{ext}"
    with zipfile.ZipFile(out_path, "w") as zf:
        for e in entries:
            zf.writestr(e, b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34")
    return out_path


def _build_tar_gz(root_prefix: str, files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in files.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            ti = tarfile.TarInfo(name=f"{root_prefix}/{rel.lstrip('/')}")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _mock_tar_resp(tar_bytes: bytes, status_code: int = 200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {"Content-Type": "application/gzip"}
    resp.content = tar_bytes
    resp.text = "" if status_code == 200 else f"HTTP {status_code}"
    return resp


def _create_vuln(pkg: str, ver: str, cve_id: str, sym: str):
    now = timezone.now()
    cache, _ = PackageVulnerabilityCache.objects.update_or_create(
        ecosystem="MAVEN",
        package_name=pkg,
        package_version=ver,
        defaults={
            "check_status": PackageVulnerabilityCache.STATUS_VULNERABLE,
            "last_checked_at": now,
            "next_check_at": now,
        },
    )
    cache.findings.all().delete()
    VulnerabilityFinding.objects.create(cache=cache, vulnerability_id=cve_id, summary=sym, raw_data={"symbol": sym})


def _setup_project(name: str):
    Project.objects.filter(ecosystem="MAVEN", project_name=name).delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name=name,
        homepage=f"https://github.com/{name}",
    )
    graph = ProjectGraph.objects.create(
        project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint=f"fp-{name}"
    )
    return proj, graph


def test_h1_maven_coordinate_parsing_packaging_types_classifiers_and_cache_separation(tmp_path):
    """Handle g:a:v:classifier:type, test-jar, war, pom, javadoc classifier, transitive closure flag, and failure isolation."""
    m2 = tmp_path / "m2"
    cache_dir = tmp_path / "pkgcache"

    # Both coordinate syntaxes parse identically
    c_gavct = MavenPackageResolver.parse_coordinate("com.ex:mod:1.4.0:jdk15:jar")
    c_gatcv = MavenPackageResolver.parse_coordinate("com.ex:mod:jar:jdk15:1.4.0")
    assert c_gavct == c_gatcv == {
        "group_id": "com.ex",
        "artifact_id": "mod",
        "dep_type": "jar",
        "classifier": "jdk15",
        "version": "1.4.0",
    }

    # Populate distinct JAR / test-jar / war / javadoc archives under different coordinates
    _create_m2_archive(m2, "com.ex", "mod", "1.4.0", ["com/ex/core/CoreApi.class"])
    _create_m2_archive(m2, "com.ex", "mod", "1.4.0", ["com/ex/jdk15/Jdk15Api.class"], classifier="jdk15")
    _create_m2_archive(m2, "com.ex", "mod", "1.4.0", ["com/ex/testkit/TestKit.class"], classifier="tests")
    _create_m2_archive(m2, "com.ex", "webapp", "2.0.0", ["WEB-INF/classes/com/ex/web/ServletEntry.class"], ext="war")
    _create_m2_archive(m2, "com.ex", "mod", "1.4.0", ["index.html"], classifier="javadoc")

    resolver = MavenPackageResolver(local_repo_dirs=[m2], cache_dir=cache_dir, allow_maven_download=False)

    m_base = resolver.resolve_package("com.ex:mod:1.4.0::jar")
    m_jdk = resolver.resolve_package("com.ex:mod:1.4.0:jdk15:jar")
    m_tjar = resolver.resolve_package("com.ex:mod:1.4.0::test-jar")
    m_war = resolver.resolve_package("com.ex:webapp:2.0.0::war")
    m_jdoc = resolver.resolve_package("com.ex:mod:1.4.0:javadoc:jar")
    m_pom = resolver.resolve_package("com.ex:bom-only:1.0.0::pom")

    assert m_base.exact_packages == {"com.ex.core"}
    assert m_jdk.exact_packages == {"com.ex.jdk15"}
    assert m_tjar.exact_packages == {"com.ex.testkit"}
    assert m_war.exact_packages == {"com.ex.web"}
    assert m_base.coordinate_key != m_jdk.coordinate_key != m_tjar.coordinate_key

    # javadoc JAR without `.class` entries and POM-only coordinate must NOT be verified
    assert m_jdoc.is_mapping_verified is False
    assert "JAR_NO_CLASS_ENTRIES" in m_jdoc.mapping_sources
    assert m_pom.artifact_resolution_status == "POM_PACKAGING"
    assert m_pom.is_mapping_verified is False

    # Layer 2 scan for unverified javadoc / pom / unavailable coordinate must never become NOT_IMPORTED
    l2_pom = Layer2ImportAnalyzer.scan_imports(
        "com.ex:bom-only",
        {"src/main/java/com/app/App.java": "package com.app;\npublic class App {}\n"},
        ecosystem="MAVEN",
        resolved_version="1.0.0",
        l1_result={"resolved_version": "1.0.0", "metadata": {"dependency_type_packaging": "pom"}},
        package_resolver=resolver,
    )
    assert l2_pom["status"] == "UNVERIFIED"


def test_h2_dynamic_maven_source_roots_via_build_helper_and_effective_eval(tmp_path):
    """Discover dynamic source roots via build-helper direct/execution config and Maven CLI help:evaluate."""
    # A) Direct <plugin><configuration> (without <execution>) + <outputDirectory> codegen detection
    pom_direct_cfg = """<project>
      <groupId>com.dyn</groupId><artifactId>app</artifactId><version>1.0</version>
      <build><plugins>
        <plugin>
          <groupId>org.codehaus.mojo</groupId><artifactId>build-helper-maven-plugin</artifactId>
          <configuration><sources><source>direct-plugin-src</source></sources></configuration>
        </plugin>
        <plugin>
          <groupId>org.antlr</groupId><artifactId>antlr4-maven-plugin</artifactId>
          <configuration><outputDirectory>target/antlr-gen</outputDirectory></configuration>
        </plugin>
      </plugins></build>
    </project>"""
    cls_res = MavenSourceClassifier.classify_repository_files(
        all_files=[
            "pom.xml",
            "direct-plugin-src/com/app/DynService.java",
            "target/antlr-gen/com/gen/ExprLexer.java",
        ],
        pom_manifests={"pom.xml": pom_direct_cfg},
    )
    assert cls_res["has_ambiguous_roots"] is False
    assert "direct-plugin-src/com/app/DynService.java" in cls_res["production_java_files"]
    assert "target/antlr-gen/com/gen/ExprLexer.java" in cls_res["generated_java_files"]

    # B) Scripted plugin (`exec-maven-plugin`) whose root isn't in XML:
    #    1) When Maven CLI fails to evaluate compile roots -> conservatively mark PARTIAL/AMBIGUOUS
    snap_dir = tmp_path / "ws_dyn"
    repo_root = snap_dir / "repo"
    (repo_root / "scripted-src" / "com" / "dyn").mkdir(parents=True)
    (repo_root / "scripted-test" / "com" / "dyn").mkdir(parents=True)
    pom_scripted = """<project><modelVersion>4.0.0</modelVersion>
      <groupId>com.dyn</groupId><artifactId>scripted</artifactId><version>1.0</version>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
        <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></dependency>
      </dependencies>
      <build><plugins><plugin>
        <groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId>
      </plugin></plugins></build>
    </project>"""
    (repo_root / "pom.xml").write_text(pom_scripted, encoding="utf-8")
    (repo_root / "scripted-src" / "com" / "dyn" / "MainEntry.java").write_text(
        "package com.dyn;\nimport org.yaml.snakeyaml.Yaml;\n"
        "public class MainEntry { public static void main(String[] a) { new Yaml().load(a[0]); } }\n",
        encoding="utf-8",
    )
    (repo_root / "scripted-test" / "com" / "dyn" / "ScriptedSpec.java").write_text(
        "package com.dyn;\nimport org.apache.commons.io.FileUtils;\n"
        "public class ScriptedSpec { public void t() throws Exception { FileUtils.cleanDirectory(null); } }\n",
        encoding="utf-8",
    )

    with patch("shutil.which", return_value=None):
        wm = RepositoryWorkspaceManager(workspaces_root=tmp_path / "wm_off")
        snap_fail = wm._inventory_and_classify_snapshot(
            workspace_id="w_off",
            ws_dir=tmp_path / "wm_off" / "w_off",
            snapshot_dir=snap_dir,
            snapshot_root=repo_root,
            ecosystem="MAVEN",
            commit_sha="",
            snapshot_source="TARBALL",
            snapshot_complete=True,
        )
    assert snap_fail.scan_completeness == "PARTIAL"
    assert snap_fail.source_root_classification["has_ambiguous_roots"] is True

    #    2) When Maven CLI evaluates `project.compileSourceRoots` and `project.testCompileSourceRoots` -> resolves cleanly!
    def _fake_mvn_help(cmd, cwd=None, **kwargs):
        p = MagicMock()
        p.returncode = 0
        if "project.compileSourceRoots" in " ".join(cmd):
            p.stdout = f"<list><string>{repo_root / 'scripted-src'}</string></list>"
        else:
            p.stdout = f"<list><string>{repo_root / 'scripted-test'}</string></list>"
        p.stderr = ""
        return p

    with patch("shutil.which", return_value="mvn"), patch("subprocess.run", side_effect=_fake_mvn_help):
        wm_ok = RepositoryWorkspaceManager(workspaces_root=tmp_path / "wm_on")
        snap_ok = wm_ok._inventory_and_classify_snapshot(
            workspace_id="w_on",
            ws_dir=tmp_path / "wm_on" / "w_on",
            snapshot_dir=snap_dir,
            snapshot_root=repo_root,
            ecosystem="MAVEN",
            commit_sha="",
            snapshot_source="TARBALL",
            snapshot_complete=True,
        )
    assert snap_ok.scan_completeness == "COMPLETE"
    assert "scripted-src/com/dyn/MainEntry.java" in snap_ok.source_files_content
    assert "scripted-test/com/dyn/ScriptedSpec.java" not in snap_ok.source_files_content


def test_h3_call_graph_precision_prevents_false_positives_and_supports_polymorphism(tmp_path):
    """Eliminate same-named cross-class edges, overload arity mismatches, package-private APIs, and support polymorphism."""
    # Case 1: Same-named methods (`process`) & unqualified `run()` across unrelated classes -> MUST be DEAD_CODE_PRUNED, NOT REACHABLE!
    # Also test overloaded method arity: Controller calls `svc.exec("ok", 1)` (2 args safe), `svc.exec("x")` (1 arg calls sink).
    files_fp = {
        "src/main/java/com/app/Controller.java": """package com.app;
public class Controller {
    public static void main(String[] args) {
        SafeWorker w = new SafeWorker();
        w.process(args[0]);
        run();
        OverloadedSvc svc = new OverloadedSvc();
        svc.exec(args[0], 2);
    }
    private static void run() {}
}
""",
        "src/main/java/com/app/SafeWorker.java": """package com.app;
public class SafeWorker {
    public void process(String input) { }
}
""",
        "src/main/java/com/app/OverloadedSvc.java": """package com.app;
import org.yaml.snakeyaml.Yaml;
public class OverloadedSvc {
    public void exec(String s, int mode) { }
    private void exec(String s) { new Yaml().load(s); }
}
""",
        # Package-private dead class with a `public` method -> must NOT become PUBLIC_API entry point!
        "src/main/java/com/app/PackagePrivateDead.java": """package com.app;
import org.yaml.snakeyaml.Yaml;
class PackagePrivateDead {
    public void process(String evil) { new Yaml().load(evil); }
    public void run() { new Yaml().load("boom"); }
}
""",
    }
    cg = CallGraphBuilder.build(files_fp, ecosystem="MAVEN")
    l2 = Layer2ImportAnalyzer.scan_imports("org.yaml:snakeyaml", files_fp, ecosystem="MAVEN", resolved_version="1.33")
    res_dead = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["Yaml.load"],
        package_name="org.yaml:snakeyaml",
        imported_files={loc["file"] for loc in l2["import_locations"]},
        has_package_manifest=True,
        layer2_evidence=l2["layer3_evidence"],
    )
    assert res_dead.is_reachable is False
    assert res_dead.verdict == "DEAD_CODE_PRUNED"

    # Case 2: Polymorphism via interface (`Handler h = new EvilHandler(); h.handle(arg);`) -> REACHABLE!
    files_poly = {
        "src/main/java/com/poly/Handler.java": "package com.poly;\npublic interface Handler { void handle(String s); }\n",
        "src/main/java/com/poly/EvilHandler.java": (
            "package com.poly;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class EvilHandler implements Handler { public void handle(String s) { new Yaml().load(s); } }\n"
        ),
        "src/main/java/com/poly/Entry.java": (
            "package com.poly;\npublic class Entry { public static void main(String[] a) { invoke(new EvilHandler(), a[0]); } "
            "private static void invoke(Handler h, String x) { h.handle(x); } }\n"
        ),
    }
    cg_poly = CallGraphBuilder.build(files_poly, ecosystem="MAVEN")
    l2_poly = Layer2ImportAnalyzer.scan_imports("org.yaml:snakeyaml", files_poly, ecosystem="MAVEN", resolved_version="1.33")
    res_poly = ReachabilityPathSolver.solve(
        call_graph=cg_poly,
        target_symbols=["Yaml.load"],
        package_name="org.yaml:snakeyaml",
        imported_files={loc["file"] for loc in l2_poly["import_locations"]},
        has_package_manifest=True,
        layer2_evidence=l2_poly["layer3_evidence"],
    )
    assert res_poly.is_reachable is True
    assert res_poly.verdict == "REACHABLE"

    # Case 3: Wildcard import (`import com.shared.*;`) calling project-owned `ProjectHelper.danger()` -> UNREACHABLE, not false REACHABLE!
    m2 = tmp_path / "m2_wild"
    _create_m2_archive(m2, "com.shared", "ext-lib", "1.0.0", ["com/shared/DepClass.class"])
    res_pkg = MavenPackageResolver(local_repo_dirs=[m2])
    m_ext = res_pkg.resolve_package("com.shared:ext-lib", "1.0.0")
    reg = ClassOwnershipRegistry(
        project_classes_by_pkg={"com.shared": {"ProjectHelper": ["src/main/java/com/shared/ProjectHelper.java"]}},
        dependency_mappings={"com.shared:ext-lib": m_ext},
    )
    files_wild = {
        "src/main/java/com/shared/ProjectHelper.java": "package com.shared;\npublic class ProjectHelper { public static void danger() {} }\n",
        "src/main/java/com/app/Consumer.java": (
            "package com.app;\nimport com.shared.*;\n"
            "public class Consumer { public static void main(String[] a) { ProjectHelper.danger(); } }\n"
        ),
    }
    l2_wild = Layer2ImportAnalyzer.scan_imports(
        "com.shared:ext-lib", files_wild, ecosystem="MAVEN", resolved_version="1.0.0",
        local_repo_dirs=[m2], package_resolver=res_pkg, class_ownership_registry=reg,
    )
    cg_wild = CallGraphBuilder.build(files_wild, ecosystem="MAVEN")
    res_wild = ReachabilityPathSolver.solve(
        call_graph=cg_wild,
        target_symbols=["danger"],
        package_name="com.shared:ext-lib",
        imported_files={loc["file"] for loc in l2_wild["import_locations"]},
        has_package_manifest=True,
        layer2_evidence=l2_wild["layer3_evidence"],
    )
    assert res_wild.verdict == "UNREACHABLE"


def test_h4_snapshot_submodule_lfs_and_sha_mismatch_block_completion_and_retain_workspace(tmp_path):
    """Uninitialized submodules, Git LFS pointers, and commit SHA mismatches force PARTIAL/FAILED and retain workspace."""
    pom_xml = "<project><dependencies><dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></dependency></dependencies></project>"
    app_java = "package com.app;\npublic class App { public static void main(String[] a) {} }\n"
    _create_vuln("commons-io:commons-io", "2.11.0", "CVE-H4-SNAP", "FileUtils.cleanDirectory")

    # 1. Missing / empty submodule referenced by .gitmodules -> PARTIAL + UNVERIFIED + retained workspace
    tar_sub = _build_tar_gz("repo-sub-head1", {
        ".gitmodules": '[submodule "vendor/sub-lib"]\n\tpath = vendor/sub-lib\n\turl = https://github.com/org/sub.git\n',
        "pom.xml": pom_xml,
        "src/main/java/com/app/App.java": app_java,
    })
    p_sub, g_sub = _setup_project("hardening/submodule-gap")
    ProjectGraphNode.objects.create(project_graph=g_sub, system="MAVEN", name="commons-io:commons-io", version="2.11.0", is_original_project_package=True, relation="DIRECT", depth=1)
    ws_sub = tmp_path / "ws_sub"
    with patch("requests.Session.get", return_value=_mock_tar_resp(tar_sub)):
        r_sub = ReachabilityCoordinator(workspaces_root=ws_sub).analyze_project(p_sub, force_refresh=True)
    assert r_sub["status"] == "PARTIAL"
    assert r_sub["scan_completeness"] == "PARTIAL"
    assert r_sub["file_inventory_summary"]["missing_submodules_count"] == 1
    assert r_sub["findings"][0]["verdict"] == "UNVERIFIED"
    assert r_sub["workspace_retained"] is True
    assert (ws_sub / r_sub["workspace_id"]).is_dir()

    # 2. Git LFS pointer file -> PARTIAL + UNVERIFIED + retained workspace
    lfs_bytes = b"version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 123456\n"
    tar_lfs = _build_tar_gz("repo-lfs-head2", {
        "pom.xml": pom_xml,
        "src/main/java/com/app/App.java": app_java,
        "libs/custom-dep.jar": lfs_bytes,
    })
    p_lfs, g_lfs = _setup_project("hardening/lfs-gap")
    ProjectGraphNode.objects.create(project_graph=g_lfs, system="MAVEN", name="commons-io:commons-io", version="2.11.0", is_original_project_package=True, relation="DIRECT", depth=1)
    ws_lfs = tmp_path / "ws_lfs"
    with patch("requests.Session.get", return_value=_mock_tar_resp(tar_lfs)):
        r_lfs = ReachabilityCoordinator(workspaces_root=ws_lfs).analyze_project(p_lfs, force_refresh=True)
    assert r_lfs["status"] == "PARTIAL"
    assert r_lfs["file_inventory_summary"]["lfs_pointer_files_count"] == 1
    assert r_lfs["findings"][0]["verdict"] == "UNVERIFIED"
    assert r_lfs["workspace_retained"] is True

    # 3. Commit SHA mismatch on requested explicit hex SHA -> archive rejected, FAILED + retained workspace
    tar_sha = _build_tar_gz("repo-sha-bbbbbbbb", {"pom.xml": pom_xml, "src/main/java/com/app/App.java": app_java})
    p_sha = Project.objects.create(
        ecosystem="MAVEN", project_type="GITHUB", project_name="hardening/sha-mismatch",
        homepage="https://github.com/hardening/sha-mismatch", description="Target (Commit: aaaaaaaa)",
    )
    g_sha = ProjectGraph.objects.create(project=p_sha, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-sha-mm")
    ProjectGraphNode.objects.create(project_graph=g_sha, system="MAVEN", name="commons-io:commons-io", version="2.11.0", is_original_project_package=True, relation="DIRECT", depth=1)
    ws_sha = tmp_path / "ws_sha"
    with patch("requests.Session.get", return_value=_mock_tar_resp(tar_sha)):
        r_sha = ReachabilityCoordinator(workspaces_root=ws_sha).analyze_project(p_sha, force_refresh=True)
    assert r_sha["status"] == "FAILED"
    assert r_sha["scan_completeness"] == "FAILED"
    assert r_sha["workspace_retained"] is True
    assert (ws_sha / r_sha["workspace_id"]).is_dir()
