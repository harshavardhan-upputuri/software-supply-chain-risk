"""Unit tests for Maven (Java) reachability analysis."""

from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
from apps.reachability_analysis.services.layer3_callgraph_matcher import Layer3CallGraphMatcher


def test_maven_layer1_scope_filter():
    pom_xml = """<project>
        <dependencies>
            <dependency>
                <groupId>junit</groupId>
                <artifactId>junit</artifactId>
                <version>4.13.2</version>
                <scope>test</scope>
            </dependency>
            <dependency>
                <groupId>org.yaml</groupId>
                <artifactId>snakeyaml</artifactId>
                <version>1.30</version>
            </dependency>
        </dependencies>
    </project>"""

    manifests = {"pom.xml": pom_xml}

    # junit -> test scope (unreachable in production)
    res_test = Layer1ScopeFilter.evaluate_scope("junit:junit", manifests=manifests, ecosystem="MAVEN")
    assert res_test["status"] == "TEST_ONLY"
    assert res_test["is_production"] is False

    # snakeyaml -> runtime
    res_run = Layer1ScopeFilter.evaluate_scope("org.yaml:snakeyaml", manifests=manifests, ecosystem="MAVEN")
    assert res_run["status"] == "RUNTIME"
    assert res_run["is_production"] is True


def test_maven_layer2_import_analyzer():
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;
import org.yaml.snakeyaml.Yaml;
import java.util.Map;

public class App {
    public static void main(String[] args) {
        Yaml yaml = new Yaml();
    }
}
""",
    }

    # snakeyaml is imported
    res = Layer2ImportAnalyzer.scan_imports("org.yaml:snakeyaml", source_files, ecosystem="MAVEN")
    assert res["status"] == "IMPORTED"
    assert res["is_imported"] is True
    assert res["import_locations"][0]["file"] == "src/main/java/com/app/App.java"

    # guava is not imported
    res2 = Layer2ImportAnalyzer.scan_imports("com.google.guava:guava", source_files, ecosystem="MAVEN")
    assert res2["status"] == "NOT_IMPORTED"
    assert res2["is_imported"] is False


def test_maven_layer3_callgraph_matcher():
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;
import org.yaml.snakeyaml.Yaml;

public class App {
    public void parse(String input) {
        Yaml yaml = new Yaml();
        yaml.load(input);
    }
}
""",
    }

    # 'load' is called
    res = Layer3CallGraphMatcher.match_call(
        package_name="org.yaml:snakeyaml",
        vulnerable_symbol="load",
        source_files=source_files,
        ecosystem="MAVEN",
    )
    assert res["status"] == "CALLED"
    assert res["is_called"] is True
    assert res["call_locations"][0]["line"] == 8

    # 'createTempDir' is NOT called
    res2 = Layer3CallGraphMatcher.match_call(
        package_name="com.google.guava:guava",
        vulnerable_symbol="createTempDir",
        source_files=source_files,
        ecosystem="MAVEN",
    )
    assert res2["status"] == "NOT_CALLED"
    assert res2["is_called"] is False
