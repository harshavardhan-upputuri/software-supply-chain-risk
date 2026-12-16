"""Maven Layer 2 tests covering Priority 0, Priority 1, and Priority 2 capabilities."""

import io
import os
import sys
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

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
from apps.reachability_analysis.services.github_client import GitHubClient
from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
from apps.reachability_analysis.services.maven_package_resolver import MavenPackageResolver
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator


def _create_vuln(pkg: str, ver: str, cve_id: str, raw_data=None):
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
    VulnerabilityFinding.objects.create(
        cache=cache,
        vulnerability_id=cve_id,
        summary="Test vuln",
        raw_data=raw_data or {},
    )


def _mock_gh(files_map: dict, tree_truncated: bool = False):
    paths = list(files_map.keys())
    gh = GitHubClient()
    filtered = gh.filter_source_files(paths, ecosystem="MAVEN")

    mock_gh = MagicMock(spec=GitHubClient)
    mock_gh.download_and_extract_tarball.return_value = (None, "Use fallback API tree in test")
    mock_gh.get_repo_tree.return_value = (paths, None)
    mock_gh.last_tree_truncated = tree_truncated
    mock_gh.filter_source_files.return_value = filtered
    mock_gh.get_file_content.side_effect = lambda o, r, p, branch="HEAD": files_map.get(p)
    return mock_gh


def test_p0_github_client_package_safe_paths_and_resource_collection():
    """Verify production `src/main/java/**/test/**` is preserved while `src/test/**` is ignored and configs retained."""
    gh = GitHubClient()
    paths = [
        "pom.xml",
        "module-a/pom.xml",
        "src/main/java/com/acme/test/ProdHelper.java",
        "module-a/src/main/java/com/acme/mock/ProdAdapter.java",
        "src/test/java/com/acme/ProdHelperTest.java",
        "module-a/src/test/java/com/acme/ProdAdapterTest.java",
        "src/main/resources/application.properties",
        "src/main/resources/application.yml",
        "src/main/resources/logback-spring.xml",
        "src/main/resources/META-INF/services/java.sql.Driver",
        "src/test/resources/application-test.properties",
    ]
    res = gh.filter_source_files(paths, ecosystem="MAVEN")
    assert "src/main/java/com/acme/test/ProdHelper.java" in res["source_files"]
    assert "module-a/src/main/java/com/acme/mock/ProdAdapter.java" in res["source_files"]
    assert "src/test/java/com/acme/ProdHelperTest.java" not in res["source_files"]
    assert "module-a/src/test/java/com/acme/ProdAdapterTest.java" not in res["source_files"]
    assert "src/main/resources/application.properties" in res["resource_files"]
    assert "src/main/resources/application.yml" in res["resource_files"]
    assert "src/main/resources/logback-spring.xml" in res["resource_files"]
    assert "src/main/resources/META-INF/services/java.sql.Driver" in res["resource_files"]
    assert "src/test/resources/application-test.properties" not in res["resource_files"]


def test_p0_jar_class_entries_primary_evidence_over_export_package(tmp_path):
    """JAR `.class` entries must drive primary package resolution; `Export-Package` alone is supplementary."""
    repo_dir = tmp_path / "m2"
    jar_path = repo_dir / "com" / "acme" / "acme-lib" / "1.2.3" / "acme-lib-1.2.3.jar"
    jar_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(jar_path, "w") as zf:
        # Exported package + non-exported internal package + multi-release class
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nExport-Package: com.acme.api;version=\"1.2.3\"\n")
        zf.writestr("com/acme/api/PublicClient.class", b"\xca\xfe\xba\xbe")
        zf.writestr("com/acme/internal/hidden/InternalCodec.class", b"\xca\xfe\xba\xbe")
        zf.writestr("META-INF/versions/17/com/acme/jdk17/ModernUtil.class", b"\xca\xfe\xba\xbe")
        zf.writestr("META-INF/services/com.acme.spi.Codec", "com.acme.internal.hidden.InternalCodec\n")

    resolver = MavenPackageResolver(local_repo_dirs=[repo_dir])
    mapping = resolver.resolve_package("com.acme:acme-lib", resolved_version="1.2.3")
    assert mapping.is_mapping_verified is True
    assert mapping.is_heuristic_only is False
    assert "JAR_CLASS_ENTRIES" in mapping.mapping_sources
    assert "MANIFEST_EXPORT_PACKAGE" in mapping.mapping_sources
    assert "com.acme.api" in mapping.exact_packages
    assert "com.acme.internal.hidden" in mapping.exact_packages
    assert "com.acme.jdk17" in mapping.exact_packages
    assert "com.acme.spi.Codec" in mapping.jar_spi_services

    # Unlisted internal JAR package STILL detects import accurately
    res = Layer2ImportAnalyzer.scan_imports(
        "com.acme:acme-lib",
        {"src/main/java/App.java": "package app;\nimport com.acme.internal.hidden.InternalCodec;\nclass App {}\n"},
        ecosystem="MAVEN",
        resolved_version="1.2.3",
        local_repo_dirs=[repo_dir],
    )
    assert res["status"] == "IMPORTED"
    assert res["is_imported"] is True
    assert "InternalCodec" in res["imported_classes"]


def test_p0_boundary_matching_and_osv_imports_and_heuristic_never_unreachable():
    """Verify strict dot-boundary matching, OSV imports resolution, and heuristic/incomplete refusal of NOT_IMPORTED/UNREACHABLE."""
    # 1. Sibling package name with shared prefix must NOT false-match (boundary check)
    res_boundary = Layer2ImportAnalyzer.scan_imports(
        "commons-io:commons-io",
        {"src/main/java/App.java": "package app;\nimport org.apache.commons.ioutils.Helper;\nclass App {}\n"},
        ecosystem="MAVEN",
    )
    assert res_boundary["status"] == "NOT_IMPORTED"
    assert res_boundary["is_imported"] is False

    # 2. OSV ecosystem_specific.imports provides verified mapping even for obscure artifact
    raw_osv = {
        "affected": [
            {"ecosystem_specific": {"imports": [{"path": "org.obscure.engine.Parser"}]}}
        ]
    }
    res_osv_hit = Layer2ImportAnalyzer.scan_imports(
        "org.mystery:odd-artifact-name",
        {"src/main/java/App.java": "package app;\nimport org.obscure.engine.Parser;\nclass App {}\n"},
        ecosystem="MAVEN",
        raw_data=raw_osv,
    )
    assert res_osv_hit["status"] == "IMPORTED"
    assert res_osv_hit["is_mapping_verified"] is True

    # 3. Unknown artifact with only heuristic prefixes MUST NOT return NOT_IMPORTED (Constraint 8)
    res_heur = Layer2ImportAnalyzer.scan_imports(
        "com.unknown.vendor:exotic-sdk",
        {"src/main/java/App.java": "package app;\npublic class App {}\n"},
        ecosystem="MAVEN",
    )
    assert res_heur["status"] == "UNVERIFIED"
    assert res_heur["is_imported"] is False
    assert res_heur["is_heuristic_only"] is True
    assert res_heur["is_import_absence_proven"] is False

    # 4. Incomplete source scan MUST NOT return NOT_IMPORTED for Maven (Constraint 8)
    res_inc = Layer2ImportAnalyzer.scan_imports(
        "com.google.guava:guava",
        {"src/main/java/App.java": "package app;\npublic class App {}\n"},
        ecosystem="MAVEN",
        scan_complete=False,
        scan_gaps=["Truncated tree"],
    )
    assert res_inc["status"] == "UNVERIFIED"
    assert res_inc["is_import_absence_proven"] is False

    # 5. End-to-end Coordinator: heuristic-only direct compile dependency NEVER becomes UNREACHABLE (Constraint 9)
    Project.objects.filter(ecosystem="MAVEN", project_name="l2-p0/heur-guard").delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="l2-p0/heur-guard",
        homepage="https://github.com/l2-p0/heur-guard",
    )
    graph = ProjectGraph.objects.create(project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-l2-p0")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="com.unknown.vendor:exotic-sdk", version="1.0.0-p0",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_vuln("com.unknown.vendor:exotic-sdk", "1.0.0-p0", "CVE-L2-HEUR-1")

    pom = """<project><dependencies>
      <dependency><groupId>com.unknown.vendor</groupId><artifactId>exotic-sdk</artifactId><version>1.0.0-p0</version></dependency>
    </dependencies></project>"""
    rep = ReachabilityCoordinator(
        github_client=_mock_gh({
            "pom.xml": pom,
            "src/main/java/com/app/test/ProdMain.java": "package com.app.test;\npublic class ProdMain { public static void main(String[] a) {} }\n",
        })
    ).analyze_project(proj, force_refresh=True)

    assert rep["unreachable_cves"] == 0
    assert rep["unverified_cves"] == 1
    assert rep["findings"][0]["layer2_import"] == "UNVERIFIED"
    assert rep["findings"][0]["verdict"] == "UNVERIFIED"


def test_p1_tree_sitter_comments_strings_text_blocks_and_modern_java():
    """Comments, string literals, and Java 15+ text blocks must NEVER trigger false imports; modern Java 17/21 syntax parses cleanly."""
    code = '''
package com.demo;

/*
 * Block-commented out imports must be ignored:
import org.yaml.snakeyaml.Yaml;
import com.google.common.collect.ImmutableList;
*/
public record ModernApp(String name) {
    private static final String SAMPLE = """
        import org.yaml.snakeyaml.Yaml;
        new org.yaml.snakeyaml.Yaml().load("a: b");
        """;

    public void run() {
        var msg = "org.yaml.snakeyaml.Yaml should not match inside a string";
        var x = switch (name) {
            case "a" -> msg;
            default -> SAMPLE;
        };
    }
}
'''
    res = Layer2ImportAnalyzer.scan_imports(
        "org.yaml:snakeyaml",
        {"src/main/java/com/demo/ModernApp.java": code},
        ecosystem="MAVEN",
    )
    assert res["status"] == "NOT_IMPORTED"
    assert res["is_imported"] is False
    assert res["is_parse_complete"] is True
    assert res["parse_failed_files"] == []
    assert res["metadata"]["parser_backends"] == ["tree_sitter_java"]


def test_p1_wildcard_static_multiline_fqn_annotations_generics_and_same_package(tmp_path):
    """Cover wildcard/static/multiline imports, non-short-circuited FQN calls, annotations/generics/method refs, and same-package calls."""
    # 1. Mixed explicit + FQN call in same file (must capture BOTH!), wildcard, static, multiline, annotation, method ref
    java_mixed = """
package com.demo;
/* inline comment */ import
    org.apache.commons.io.FilenameUtils;
import static org.apache.commons.io.FileUtils.*;

public class FileOps {
    public String check(String p) throws org.apache.commons.io.IOExceptionWithCause {
        var base = FilenameUtils.getName(p);
        org.apache.commons.io.FileUtils.touch(new java.io.File(base));
        return base;
    }
}
"""
    res_io = Layer2ImportAnalyzer.scan_imports(
        "commons-io:commons-io",
        {"src/main/java/com/demo/FileOps.java": java_mixed},
        ecosystem="MAVEN",
    )
    assert res_io["status"] == "IMPORTED"
    assert "FilenameUtils" in res_io["imported_classes"]
    assert "FileUtils" in res_io["imported_classes"]
    assert len(res_io["metadata"]["fqn_references"]) >= 1

    # 2. Wildcard + generic + method reference + FQN annotation
    java_wild = """
package com.demo;
import org.yaml.snakeyaml.*;

@org.yaml.snakeyaml.DummyAnno
public class YamlUser {
    public java.util.List<org.yaml.snakeyaml.nodes.Node> items() {
        java.util.function.Supplier<org.yaml.snakeyaml.Yaml> s = org.yaml.snakeyaml.Yaml::new;
        return null;
    }
}
"""
    res_yaml = Layer2ImportAnalyzer.scan_imports(
        "org.yaml:snakeyaml",
        {"src/main/java/com/demo/YamlUser.java": java_wild},
        ecosystem="MAVEN",
    )
    assert res_yaml["status"] == "IMPORTED"
    kinds = {loc["reference_kind"] for loc in res_yaml["import_locations"]}
    assert "WILDCARD_IMPORT" in kinds
    assert "FQN_REFERENCE" in kinds

    # 3. Same-package references via JAR `.class` inventory without any import/FQN
    repo_dir = tmp_path / "m2"
    jar_path = repo_dir / "com" / "acme" / "split-helper" / "2.0.0" / "split-helper-2.0.0.jar"
    jar_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr("com/acme/shared/ExternalCodec.class", b"\xca\xfe\xba\xbe")

    java_same_pkg = """
package com.acme.shared;

public class AppService {
    public void handle() {
        new LocalProjectHelper().ping();
        ExternalCodec.decode();
    }
}
"""
    java_local_only = """
package com.acme.shared;
public class LocalProjectHelper { public void ping() {} }
"""
    # Using LocalProjectHelper alone does NOT match ExternalCodec
    res_local_only = Layer2ImportAnalyzer.scan_imports(
        "com.acme:split-helper",
        {
            "src/main/java/com/acme/shared/LocalProjectHelper.java": java_local_only,
            "src/main/java/com/acme/shared/OnlyLocal.java": "package com.acme.shared;\npublic class OnlyLocal { void ok() { new LocalProjectHelper().ping(); } }\n",
        },
        ecosystem="MAVEN",
        resolved_version="2.0.0",
        local_repo_dirs=[repo_dir],
    )
    assert res_local_only["status"] == "NOT_IMPORTED"

    # Calling ExternalCodec inside same package DOES match cleanly
    res_same_hit = Layer2ImportAnalyzer.scan_imports(
        "com.acme:split-helper",
        {
            "src/main/java/com/acme/shared/LocalProjectHelper.java": java_local_only,
            "src/main/java/com/acme/shared/AppService.java": java_same_pkg,
        },
        ecosystem="MAVEN",
        resolved_version="2.0.0",
        local_repo_dirs=[repo_dir],
    )
    assert res_same_hit["status"] == "IMPORTED"
    assert "ExternalCodec" in res_same_hit["imported_classes"]
    assert res_same_hit["metadata"]["same_package_references"]


def test_p1_parser_error_and_fallback_never_claim_complete_not_imported():
    """Syntax parse failures and fallback parser mode must mark `is_parse_complete=False` and block `NOT_IMPORTED`."""
    broken_java = "package com.broken; public class Bad { void brokenMethod( { "
    res_err = Layer2ImportAnalyzer.scan_imports(
        "com.google.guava:guava",
        {"src/main/java/com/broken/Bad.java": broken_java},
        ecosystem="MAVEN",
    )
    assert res_err["status"] == "UNVERIFIED"
    assert res_err["is_parse_complete"] is False
    assert res_err["is_import_absence_proven"] is False
    assert "src/main/java/com/broken/Bad.java" in res_err["parse_failed_files"]

    # Simulate Tree-sitter unavailable -> lexical_fallback must NEVER silently claim NOT_IMPORTED
    with patch(
        "apps.reachability_analysis.services.java_source_parser.get_tree_sitter_java_parser",
        return_value=(None, "simulated unavailable"),
    ):
        res_fb = Layer2ImportAnalyzer.scan_imports(
            "com.google.guava:guava",
            {"src/main/java/com/ok/Clean.java": "package com.ok; public class Clean {}\n"},
            ecosystem="MAVEN",
        )
    assert res_fb["status"] == "UNVERIFIED"
    assert res_fb["is_parse_complete"] is False
    assert res_fb["is_import_absence_proven"] is False
    assert "src/main/java/com/ok/Clean.java" in res_fb["fallback_parsed_files"]


def test_p2_spi_config_reflection_and_no_false_unreachable_in_coordinator(tmp_path):
    """Cover literal vs dynamic reflection, META-INF/services, config/JDBC usage, and JAR SPI matching."""
    repo_dir = tmp_path / "m2"
    pg_jar = repo_dir / "org" / "postgresql" / "postgresql" / "42.6.0" / "postgresql-42.6.0.jar"
    pg_jar.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(pg_jar, "w") as zf:
        zf.writestr("org/postgresql/Driver.class", b"\xca\xfe\xba\xbe")
        zf.writestr("META-INF/services/java.sql.Driver", "org.postgresql.Driver\n")

    # 1. Explicit Class.forName literal resolves positively as REFLECTION_LITERAL + dynamic category
    res_lit = Layer2ImportAnalyzer.scan_imports(
        "org.postgresql:postgresql",
        {
            "src/main/java/db/Loader.java": """
package db;
public class Loader {
    public void init() throws Exception {
        Class.forName("org.postgresql.Driver");
    }
}
"""
        },
        ecosystem="MAVEN",
        resolved_version="42.6.0",
        local_repo_dirs=[repo_dir],
    )
    assert res_lit["status"] == "IMPORTED"
    assert any(loc["reference_kind"] == "REFLECTION_LITERAL" for loc in res_lit["import_locations"])
    assert res_lit["metadata"]["dynamic_loading_references"]

    # 2. Unresolved dynamic classloading without matching literal blocks NOT_IMPORTED
    res_dyn = Layer2ImportAnalyzer.scan_imports(
        "org.postgresql:postgresql",
        {
            "src/main/java/db/DynLoader.java": """
package db;
public class DynLoader {
    public void load(String clsName) throws Exception {
        Class.forName(clsName);
    }
}
"""
        },
        ecosystem="MAVEN",
        resolved_version="42.6.0",
        local_repo_dirs=[repo_dir],
    )
    assert res_dyn["status"] == "UNVERIFIED"
    assert res_dyn["is_import_absence_proven"] is False
    assert res_dyn["dynamic_loading_files"] == ["src/main/java/db/DynLoader.java"]

    # 3. ServiceLoader.load(Driver.class) matched via JAR META-INF/services/java.sql.Driver
    res_sl = Layer2ImportAnalyzer.scan_imports(
        "org.postgresql:postgresql",
        {
            "src/main/java/db/SpiInit.java": """
package db;
import java.sql.Driver;
import java.util.ServiceLoader;
public class SpiInit {
    public void load() {
        ServiceLoader.load(Driver.class);
    }
}
"""
        },
        ecosystem="MAVEN",
        resolved_version="42.6.0",
        local_repo_dirs=[repo_dir],
    )
    assert res_sl["status"] == "UNVERIFIED"
    assert any(r["category"] == "JAR_SPI_SERVICELOADER" for r in res_sl["spi_and_config_references"])

    # 4. End-to-end Coordinator: compile-scoped postgresql used ONLY via application.properties -> must stay UNVERIFIED
    Project.objects.filter(ecosystem="MAVEN", project_name="l2-p2/config-spi").delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="l2-p2/config-spi",
        homepage="https://github.com/l2-p2/config-spi",
    )
    graph = ProjectGraph.objects.create(project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-l2-cfg")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="org.postgresql:postgresql", version="42.6.0-p2",
        is_original_project_package=True, relation="DIRECT", depth=1,
    )
    _create_vuln("org.postgresql:postgresql", "42.6.0-p2", "CVE-L2-PG-CFG", {"symbol": "Driver.connect"})

    pom_pg = """<project><dependencies>
      <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.6.0-p2</version></dependency>
    </dependencies></project>"""
    rep = ReachabilityCoordinator(
        github_client=_mock_gh({
            "pom.xml": pom_pg,
            "src/main/java/com/app/App.java": "package com.app;\npublic class App { public static void main(String[] a) {} }\n",
            "src/main/resources/application.properties": "spring.datasource.url=jdbc:postgresql://db:5432/prod\nspring.datasource.driver-class-name=org.postgresql.Driver\n",
        })
    ).analyze_project(proj, force_refresh=True)

    assert rep["unreachable_cves"] == 0
    assert rep["unverified_cves"] == 1
    f = rep["findings"][0]
    assert f["layer2_import"] == "UNVERIFIED"
    assert f["verdict"] == "UNVERIFIED"
    assert f["layer2_metadata"]["spi_and_config_references"]
    assert f["layer2_metadata"]["direct_application_references"] == []


def test_p2_explicit_shade_relocation_only_and_no_pattern_guessing():
    """Detect explicit maven-shade-plugin relocations; NEVER guess relocations from `.shaded.` naming alone."""
    java_relocated = """
package com.myapp;
import com.myapp.shaded.io.FileUtils;
public class Runner {
    public void clean() {}
}
"""
    pom_no_shade = """<project><dependencies>
      <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.15.1</version></dependency>
    </dependencies></project>"""
    # Without explicit <relocation>, `.shaded.` naming alone MUST NOT infer relocation
    res_no_rule = Layer2ImportAnalyzer.scan_imports(
        "commons-io:commons-io",
        {"src/main/java/com/myapp/Runner.java": java_relocated},
        ecosystem="MAVEN",
        manifests={"pom.xml": pom_no_shade},
    )
    assert res_no_rule["status"] == "NOT_IMPORTED"
    assert res_no_rule["shaded_relocation_references"] == []

    pom_with_shade = """<project>
      <dependencies>
        <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.15.1</version></dependency>
      </dependencies>
      <build><plugins>
        <plugin>
          <groupId>org.apache.maven.plugins</groupId>
          <artifactId>maven-shade-plugin</artifactId>
          <version>3.5.1</version>
          <configuration>
            <relocations>
              <relocation>
                <pattern>org.apache.commons.io</pattern>
                <shadedPattern>com.myapp.shaded.io</shadedPattern>
              </relocation>
            </relocations>
          </configuration>
        </plugin>
      </plugins></build>
    </project>"""
    res_shaded = Layer2ImportAnalyzer.scan_imports(
        "commons-io:commons-io",
        {"src/main/java/com/myapp/Runner.java": java_relocated},
        ecosystem="MAVEN",
        manifests={"pom.xml": pom_with_shade},
    )
    assert res_shaded["status"] == "IMPORTED"
    assert res_shaded["shaded_relocation_references"]
    assert res_shaded["shaded_relocation_references"][0]["reference_kind"] == "SHADED_RELOCATED_IMPORT"
    assert res_shaded["metadata"]["explicit_relocations"]


def test_p2_transitive_ancestors_multimodule_and_db_layer2_metadata():
    """Verify distinct transitive ancestor evidence, multi-module summary, and additive DB `layer2_metadata` persistence."""
    from apps.reachability_analysis.models import CVEReachabilityFinding

    Project.objects.filter(ecosystem="MAVEN", project_name="l2-p2/mm-metadata").delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name="l2-p2/mm-metadata",
        homepage="https://github.com/l2-p2/mm-metadata",
    )
    graph = ProjectGraph.objects.create(project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="fp-l2-mm")
    ProjectGraphNode.objects.create(
        project_graph=graph, system="MAVEN", name="commons-logging:commons-logging", version="1.2",
        is_original_project_package=False, relation="INDIRECT", depth=2,
    )
    _create_vuln("commons-logging:commons-logging", "1.2", "CVE-L2-TRANS-REL", {"symbol": "LogFactory.getLog"})

    parent_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.mm</groupId><artifactId>mm-parent</artifactId><version>1.0.0</version><packaging>pom</packaging>
      <modules><module>helper</module><module>app</module></modules>
    </project>"""
    helper_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent><groupId>com.mm</groupId><artifactId>mm-parent</artifactId><version>1.0.0</version></parent>
      <artifactId>helper</artifactId>
      <dependencies>
        <dependency><groupId>commons-beanutils</groupId><artifactId>commons-beanutils</artifactId><version>1.9.4</version></dependency>
      </dependencies>
    </project>"""
    app_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <parent><groupId>com.mm</groupId><artifactId>mm-parent</artifactId><version>1.0.0</version></parent>
      <artifactId>app</artifactId>
      <dependencies>
        <dependency><groupId>com.mm</groupId><artifactId>helper</artifactId><version>1.0.0</version></dependency>
      </dependencies>
    </project>"""

    files_map = {
        "pom.xml": parent_pom,
        "helper/pom.xml": helper_pom,
        "app/pom.xml": app_pom,
        "helper/src/main/java/com/mm/HelperUtil.java": (
            "package com.mm;\n"
            "import org.apache.commons.beanutils.BeanUtils;\n"
            "public class HelperUtil { public void copy(Object a, Object b) throws Exception { BeanUtils.copyProperties(a, b); } }\n"
        ),
        "app/src/main/java/com/mm/AppMain.java": (
            "package com.mm;\npublic class AppMain { public static void main(String[] a) {} }\n"
        ),
    }
    rep = ReachabilityCoordinator(github_client=_mock_gh(files_map)).analyze_project(proj, force_refresh=True)
    assert rep["unverified_cves"] == 1
    f = rep["findings"][0]
    assert f["layer2_import"] == "NOT_IMPORTED"
    assert f["verdict"] == "UNVERIFIED"

    l2m = f["layer2_metadata"]
    assert l2m["direct_application_references"] == []
    trans_rel = l2m["transitive_dependency_relationships"]
    assert trans_rel["is_transitive"] is True
    assert "commons-beanutils:commons-beanutils" in trans_rel["direct_ancestors"]
    assert any(a["coordinate"] == "commons-beanutils:commons-beanutils" for a in trans_rel["imported_direct_ancestors"])
    assert len(l2m["module_import_summary"]) == 3

    db_row = CVEReachabilityFinding.objects.get(report_id=rep["report_id"], cve_id="CVE-L2-TRANS-REL")
    assert db_row.layer2_metadata["transitive_dependency_relationships"]["is_transitive"] is True


def test_p2_real_m2_cached_jars_authoritative_resolution():
    """Validate against real locally cached ~/.m2 JARs when present."""
    m2_root = Path.home() / ".m2" / "repository"
    hc_jar = m2_root / "org" / "apache" / "httpcomponents" / "httpclient" / "4.5.14" / "httpclient-4.5.14.jar"
    if not hc_jar.is_file():
        return

    res = Layer2ImportAnalyzer.scan_imports(
        "org.apache.httpcomponents:httpclient",
        {
            "src/main/java/net/Client.java": (
                "package net;\n"
                "import org.apache.http.impl.client.HttpClients;\n"
                "public class Client { public void fetch() { HttpClients.createDefault(); } }\n"
            )
        },
        ecosystem="MAVEN",
        resolved_version="4.5.14",
    )
    assert res["status"] == "IMPORTED"
    assert "JAR_CLASS_ENTRIES" in res["mapping_sources"]
    assert res["metadata"]["jar_exact_packages_count"] > 0


