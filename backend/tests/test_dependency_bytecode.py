from pathlib import Path
import subprocess
import zipfile

import pytest
from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder
from apps.reachability_analysis.services.dependency_bytecode import DependencyGraph, java_tool
from apps.reachability_analysis.services.maven_package_resolver import MavenPackageResolver


APP = {"src/main/java/demo/App.java": """
package demo;
import middle.Facade;
public class App {
    public static void main(String[] args) { new Facade().start(); }
}
"""}


@pytest.fixture(scope="module")
def jars(tmp_path_factory):
    root = tmp_path_factory.mktemp("jars")
    javac = java_tool("javac")
    if not javac:
        pytest.skip("JDK 24+ required")
    source = {
        "Sink": "package leaf; public class Sink { public static void check(String s) {} public static void check(int i) {} }",
        "Worker": "package middle; public interface Worker { void process(); }",
        "Impl": 'package middle; public class Impl implements Worker { public void process(){ bridge(); } static void bridge(){ leaf.Sink.check("ok"); } }',
        "Facade": "package middle; public class Facade { public void start() { Worker w = new Impl(); w.process(); } }",
    }
    for name, body in source.items():
        (root / (name + ".java")).write_text(body)
    subprocess.run([javac, "-proc:none", "-d", ".", *[n+".java" for n in source]],
                   cwd=root, check=True, timeout=40)
    mappings = {}
    resolver = MavenPackageResolver(local_repo_dirs=[root])
    for name in ("leaf", "middle"):
        jar = root / "demo" / name / "1" / (name+"-1.jar")
        jar.parent.mkdir(parents=True)
        with zipfile.ZipFile(jar, "w") as z:
            for file in (root / name).glob("*.class"):
                z.write(file, file.relative_to(root).as_posix())
        ga = "demo:" + name
        mappings[ga] = resolver.resolve_package(package_name=ga, resolved_version="1")
    return mappings


def test_compiled_paths(jars):
    graph = DependencyGraph.build(APP, jars, CallGraphBuilder.build(APP, ecosystem="MAVEN"))
    assert graph.status == "INDEXED", graph.gaps
    def targets(s):
        return graph.targets("demo:leaf", [s])
    path = graph.path(targets("leaf.Sink.check(java.lang.String)"))
    assert [h["function"].split("(")[0] for h in path] == ["main", "start", "process", "bridge", "check"]
    assert path[2]["opcode"] == "INVOKEINTERFACE"
    assert graph.path(graph.targets("demo:middle", ["middle.Facade.<init>()"]))
    for a, b in zip(path, path[1:]):
        assert b["node_id"] in graph.edges[a["node_id"]]
    assert not targets("leaf.Sink.check")
    assert not targets("wrong.Sink.check(int)")
    assert not targets("leaf.Sink")
    assert not graph.path(targets("leaf.Sink.check(int)"))
    assert graph.excludes(targets("leaf.Sink.check(int)"), jars)
    assert not graph.excludes(targets("leaf.Sink.check(int)"), [*jars, "missing:lib"])
    graph.gaps.add("unresolved dispatch")
    assert not graph.excludes(targets("leaf.Sink.check(int)"), jars)
    assert not graph.path(set())
    print(" -> ".join(h["node_id"] for h in path))


def test_patch_and_structured_signatures():
    from apps.reachability_analysis.services.vulnerability_sink_extractor import VulnerabilitySinkExtractor as Extract
    patch = """--- a/src/main/java/leaf/Sink.java
+++ b/src/main/java/leaf/Sink.java
@@ -3,2 +3,2 @@ public static void check(String input) {
-    oldCall();
+    newCall();
"""
    assert Extract.extract_sinks("fixture", raw_data={"patch_diff": patch}).qualified_symbols == ["leaf.Sink.check(String)"]
    raw = {"affected": [{"ecosystem_specific": {"imports": [
        {"path": "leaf.Sink", "symbols": ["check(java.lang.String)"]}]}}]}
    assert Extract.extract_sinks("fixture", raw_data=raw).qualified_symbols == ["leaf.Sink.check(java.lang.String)"]
    advisory = "The affected method is `leaf.Sink.check(java.lang.String)`."
    assert Extract.extract_sinks("fixture", advisory_details=advisory).qualified_symbols == ["leaf.Sink.check(java.lang.String)"]


def test_imports_follow_class_ownership_in_split_packages(tmp_path):
    from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
    from apps.reachability_analysis.services.maven_package_resolver import ClassOwnershipRegistry
    resolver = MavenPackageResolver(local_repo_dirs=[tmp_path])
    artifacts = {}
    for name, cls in [("first", "One"), ("second", "Two")]:
        path = tmp_path / "fixture" / name / "1" / (name+"-1.jar")
        path.parent.mkdir(parents=True)
        with zipfile.ZipFile(path, "w") as z:
            for symbol in [cls, "Both"]:
                z.writestr("shared/api/" + symbol + ".class", b"index")
        artifacts["fixture:"+name] = resolver.resolve_package("fixture:"+name, resolved_version="1")
    registry = ClassOwnershipRegistry(project_classes_by_pkg={}, dependency_mappings=artifacts)
    def scan(ref):
        return Layer2ImportAnalyzer.scan_imports("fixture:first", {"src/main/java/App.java": ref},
            ecosystem="MAVEN", resolved_version="1", package_resolver=resolver, class_ownership_registry=registry)
    assert scan("import shared.api.One; class App extends One {}")["is_imported"]
    assert not scan("import shared.api.Two; class App extends Two {}")["is_imported"]
    assert scan("@shared.api.Both class App {}")["status"] == "UNVERIFIED"


def test_multiple_module_partial_resolution_cannot_exclude():
    from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
    poms = {"a/pom.xml": """<project><dependencies><dependency><groupId>x</groupId>
    <artifactId>y</artifactId><version>1</version><scope>test</scope></dependency></dependencies></project>""",
            "b/pom.xml": "<project><artifactId>b</artifactId></project>"}
    result = Layer1ScopeFilter.analyze_maven_project(poms, allow_maven_cli=False)
    assert result.resolution_completeness == "PARTIAL"
    assert result.classify_package("x:y")["status"] == "UNVERIFIED"


def test_coordinator_indirect_no_import(jars, tmp_path, monkeypatch):
    from tests.test_verdict_integrity import Project, ProjectGraph, ProjectGraphNode, _build_mock_gh, _create_isolated_vuln
    from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
    from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
    root = Path(jars["demo:middle"].jar_path).parents[3]
    def pom(name, child):
        deps = (f"<dependencies><dependency><groupId>demo</groupId><artifactId>{child}</artifactId>"
                "<version>1</version></dependency></dependencies>") if child else ""
        return ("<project><modelVersion>4.0.0</modelVersion><groupId>demo</groupId>"
                f"<artifactId>{name}</artifactId><version>1</version>{deps}</project>")
    for name, child in [("middle", "leaf"), ("leaf", "")]:
        Path(jars["demo:"+name].jar_path).with_suffix(".pom").write_text(pom(name, child))
    project = Project.objects.create(ecosystem="MAVEN", project_name="fixture/edges",
                                     homepage="https://github.com/fixture/edges")
    graph = ProjectGraph.objects.create(project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="edges")
    for name, sym in [("middle", "middle.Facade.start()"), ("leaf", "leaf.Sink.check(String)")]:
        ProjectGraphNode.objects.create(project_graph=graph, system="MAVEN", name="demo:"+name,
            version="1", relation="DIRECT" if name == "middle" else "INDIRECT", depth=1 if name == "middle" else 2)
        _create_isolated_vuln("MAVEN", "demo:"+name, "1", "CVE-FIXTURE", sym, {"symbol": sym})
    coord = ReachabilityCoordinator(github_client=_build_mock_gh(dict(APP, **{"pom.xml": pom("app", "middle")})),
                                    workspaces_root=tmp_path)
    monkeypatch.setattr(coord, "_discover_maven_repo_dirs", lambda *args: [root])
    analyze = Layer1ScopeFilter.analyze_maven_project
    monkeypatch.setattr(Layer1ScopeFilter, "analyze_maven_project",
                        lambda manifests: analyze(manifests, local_repo_dirs=[root], allow_maven_cli=False))
    result = coord.analyze_project(project, force_refresh=True)
    print(coord.stage_starts)
    by_pkg = {f["package_name"]: f for f in result["findings"]}
    leaf = by_pkg["demo:leaf"]
    assert leaf["layer1_metadata"]["resolution_completeness"] == "PARTIAL"
    assert leaf["layer2_import"] != "IMPORTED"
    assert leaf["verdict"] == "REACHABLE", (leaf["evidence"], result["layer_status_metadata"]["layer3"])
    assert len(leaf["call_chain"]) == 5
    assert by_pkg["demo:middle"]["verdict"] == "REACHABLE"
    assert result["reachable_cves"] == 2
    print(leaf["call_chain_string"])
