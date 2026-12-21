import hashlib
from pathlib import Path
import subprocess
import zipfile

import pytest
from types import SimpleNamespace
from apps.reachability_analysis.services.reactor_bytecode import ReactorGraph
from apps.reachability_analysis.services.maven_source_classifier import MavenSourceClassifier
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
    subprocess.run([javac, "-proc:none", "--release", "17", "-d", ".", *[n+".java" for n in source]],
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


def test_runtime_jar_views(tmp_path):
    javac = java_tool("javac")
    if not javac:
        pytest.skip("JDK 24+ required")
    app = {"Main.java": "public class Main { public static void main(String[] a){ lib.Api.run(); } }"}
    source = CallGraphBuilder.build(app, ecosystem="MAVEN")
    variants = {}
    for feature in (8, 11, 17):
        java = tmp_path / "Api.java"
        java.write_text(f"""package lib;
            public class Api {{
              public static void run() {{ select{feature}("x"); }}
              public static void select{feature}(String arg) {{}}
              public static void select{feature}(int arg) {{}}
            }}""")
        subprocess.run([javac, "-proc:none", "--release", str(feature), "-d", str(tmp_path),
                        str(java)], check=True, timeout=60)
        variants[feature] = (tmp_path / "lib/Api.class").read_bytes()
    for multi, target, expected in [(False, 17, 8), (True, 8, 8), (True, 15, 11), (True, 17, 17)]:
        path = tmp_path / "lib.jar"
        with zipfile.ZipFile(path, "w") as archive:
            if multi:
                archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n")
            for version in (17, 8, 11):
                prefix = "" if version == 8 else f"META-INF/versions/{version}/"
                archive.writestr(prefix + "lib/Api.class", variants[version])
        mapping = SimpleNamespace(jar_path=path, jar_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        graph = DependencyGraph.build(app, {"g:lib": mapping}, source, java_target=target)
        assert graph.status == "INDEXED", graph.gaps
        assert not graph.duplicate_classes
        assert graph.owners["lib/Api"] == "g:lib"
        assert not graph.targets("g:lib", [f"lib.Api.select{expected}"])
        method = f"lib/Api#select{expected}(Ljava/lang/String;)V"
        assert graph.path({method})[-1]["declared_target"] == method
        assert not graph.path({f"lib/Api#select{expected}(I)V"})
        assert not any(f"#select{other}(" in m for other in variants if other != expected for m in graph.methods)


def test_compiled_reactor_preserves_transitive_descriptor(jars, tmp_path):
    root = Path(jars["demo:leaf"].jar_path).parents[3]
    source = tmp_path / "App.java"
    source.write_text(next(iter(APP.values())))
    subprocess.run([java_tool("javac"), "-proc:none", "--release", "17", "-classpath", str(jars["demo:middle"].jar_path),
                    "-d", str(tmp_path), str(source)], check=True, timeout=60)
    nodes = [dict(group_id="demo", artifact_id=name, version="1", scope=scope, dep_type="jar")
             for name, scope in [("middle", "compile"), ("leaf", "runtime")]]
    resolution = SimpleNamespace(modules=[dict(source_pom="pom.xml", module="demo:app:1", java_target=17)],
                                 module_trees={"pom.xml": dict(nodes=nodes)})
    messages = []
    graph = ReactorGraph.build({}, resolution, MavenPackageResolver(local_repo_dirs=[root]),
                               CallGraphBuilder.build(APP, ecosystem="MAVEN"),
                               compiled_dirs={"pom.xml": tmp_path}, progress=messages.append)
    path = graph.path(graph.targets("demo:leaf", ["leaf.Sink.check(java.lang.String)"], "1"))
    assert [h["artifact"] for h in path] == ["demo:app", "demo:middle", "demo:middle",
                                             "demo:middle", "demo:leaf"], graph.gaps
    assert path[-1]["node_id"] == "leaf/Sink#check(Ljava/lang/String;)V"
    assert not graph.targets("demo:leaf", ["leaf.Sink.check"], "1")
    assert graph.coverage["pom.xml"]["external_edges"] > 0
    assert not graph.excludes(set(), set())
    assert messages[-1].startswith("Linked pom.xml")


def test_reactor_transitive_path_and_isolation(jars):
    sources = {
        "app/src/main/java/App.java": "public class App { public static void main(String[] a){ lib.Api.go(); } }",
        "lib/src/main/java/Api.java": "package lib; public class Api { public static void go(){ new middle.Facade().start(); } }",
        "other/src/main/java/App.java": "public class App { public static void main(String[] a){ lib.Api.go(); } }",
    }
    def dep(name, scope="compile"):
        return dict(group_id="demo", artifact_id=name, version="1", scope=scope, dep_type="jar")
    trees = {
        "app/pom.xml": dict(nodes=[dep("lib"), dep("middle"), dep("leaf", "runtime")]),
        "lib/pom.xml": dict(nodes=[dep("middle"), dep("leaf")]),
        "other/pom.xml": dict(nodes=[dep("lib", "test")]),
    }
    modules = [dict(source_pom=p, module="demo:" + p.split("/")[0] + ":1", packaging="jar") for p in trees]
    resolver = MavenPackageResolver(local_repo_dirs=[Path(jars["demo:leaf"].jar_path).parents[3]],
                                    allow_maven_download=False)
    graph = ReactorGraph.build(sources, SimpleNamespace(modules=modules, module_trees=trees),
                               resolver, CallGraphBuilder.build(sources, ecosystem="MAVEN"))
    symbol = ["leaf.Sink.check(java.lang.String)"]
    path = graph.path(graph.targets("demo:leaf", symbol, "1"))
    assert [h["artifact"] for h in path] == ["demo:app", "demo:lib", "demo:middle",
                                            "demo:middle", "demo:middle", "demo:leaf"], (graph.coverage, graph.gaps)
    assert all(h["module_pom"] == "app/pom.xml" and h["version"] == "1" for h in path)
    assert not graph.targets("demo:leaf", symbol, "2")
    assert "other/pom.xml" not in graph.graphs
    assert not graph.excludes(set(), set())


def test_generated_profile_root():
    directory = "src/main/thrift-gen-java"
    pom = f"""<project><profiles><profile><activation><file><exists>{directory}</exists></file></activation>
        <build><plugins><plugin><artifactId>build-helper-maven-plugin</artifactId><executions>
        <execution><phase>generate-sources</phase><goals><goal>add-source</goal></goals>
        <configuration><sources><source>{directory}</source></sources></configuration>
        </execution></executions></plugin></plugins></build></profile></profiles></project>"""
    files = [directory + "/Message.java", "src/test/java/Test.java"]
    result = MavenSourceClassifier.classify_repository_files(all_files=files, pom_manifests={"pom.xml": pom})
    assert result["generated_java_files"] == files[:1]
    assert result["production_java_files"] == files[:1]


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
    assert {"sinks", "scope", "import_loop", "dependency_bytecode", "verdicts",
            "persistence", "cleanup"} <= coord.stage_seconds.keys()
    assert all(seconds >= 0 for seconds in coord.stage_seconds.values())
    by_pkg = {f["package_name"]: f for f in result["findings"]}
    leaf = by_pkg["demo:leaf"]
    assert leaf["layer1_metadata"]["resolution_completeness"] == "PARTIAL"
    assert leaf["layer2_import"] != "IMPORTED"
    assert leaf["verdict"] == "REACHABLE", (leaf["evidence"], result["layer_status_metadata"]["layer3"])
    assert len(leaf["call_chain"]) == 5
    assert by_pkg["demo:middle"]["verdict"] == "REACHABLE"
    assert result["reachable_cves"] == 2
    print(leaf["call_chain_string"])


def test_unrelated_duplicate_class_does_not_invalidate_verified_finding(jars, tmp_path):
    from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder
    from apps.reachability_analysis.services.dependency_bytecode import DependencyGraph
    from apps.reachability_analysis.services.maven_package_resolver import MavenPackageMapping

    javac = java_tool("javac")
    src = tmp_path / "dup_src"
    out = tmp_path / "dup_out"
    (src / "dup").mkdir(parents=True)
    out.mkdir()
    (src / "dup" / "Shared.java").write_text("package dup; public class Shared { public static void go() {} }", encoding="utf-8")
    subprocess.run([javac, "-proc:none", "-d", str(out), str(src / "dup" / "Shared.java")], check=True)

    extra = {}
    for aid in ("one", "two"):
        jar_path = tmp_path / f"dup-{aid}-1.jar"
        with zipfile.ZipFile(jar_path, "w") as zf:
            zf.write(out / "dup" / "Shared.class", "dup/Shared.class")
        digest = hashlib.sha256(jar_path.read_bytes()).hexdigest()
        extra[f"dup:{aid}"] = MavenPackageMapping(
            package_name=f"dup:{aid}", group_id="dup", artifact_id=aid, resolved_version="1",
            jar_path=str(jar_path), jar_sha256=digest,
        )

    all_mappings = dict(jars, **extra)
    source_graph = CallGraphBuilder.build(APP, ecosystem="MAVEN")
    compiled = DependencyGraph.build(APP, all_mappings, source_graph)

    assert compiled.status == "INDEXED"
    assert "dup/Shared" in compiled.duplicate_classes
    assert compiled.has_duplicate_for("dup:one")
    assert not compiled.has_duplicate_for("demo:leaf")

    leaf_targets = compiled.targets("demo:leaf", ["leaf.Sink.check(String)"])
    assert len(leaf_targets) == 1
    assert len(compiled.path(leaf_targets)) == 5

    # Duplicated class stays conservative: no target/path and no closed-world exclusion
    assert compiled.targets("dup:one", ["dup.Shared.go()"]) == set()
    assert not compiled.excludes({"leaf/Sink#check(Ljava/lang/String;)V"}, set(all_mappings))


def test_coordinator_unrelated_duplicate_class_preserves_verified_finding(jars, tmp_path, monkeypatch):
    from tests.test_verdict_integrity import Project, ProjectGraph, ProjectGraphNode, _build_mock_gh, _create_isolated_vuln
    from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
    from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter

    root = Path(jars["demo:middle"].jar_path).parents[3]
    javac = java_tool("javac")
    src = tmp_path / "dup_coord_src"
    out = tmp_path / "dup_coord_out"
    (src / "dup").mkdir(parents=True)
    out.mkdir()
    (src / "dup" / "Shared.java").write_text("package dup; public class Shared { public static void go() {} }", encoding="utf-8")
    subprocess.run([javac, "-proc:none", "-d", str(out), str(src / "dup" / "Shared.java")], check=True)

    def pom(gid, aid, deps_list):
        deps = "".join(
            f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>1</version></dependency>"
            for g, a in deps_list
        )
        deps_block = f"<dependencies>{deps}</dependencies>" if deps else ""
        return ("<project><modelVersion>4.0.0</modelVersion>"
                f"<groupId>{gid}</groupId><artifactId>{aid}</artifactId><version>1</version>{deps_block}</project>")

    Path(jars["demo:middle"].jar_path).with_suffix(".pom").write_text(pom("demo", "middle", [("demo", "leaf")]))
    Path(jars["demo:leaf"].jar_path).with_suffix(".pom").write_text(pom("demo", "leaf", []))
    for aid in ("one", "two"):
        pkg_dir = root / "dup" / aid / "1"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(pkg_dir / f"{aid}-1.jar", "w") as zf:
            zf.write(out / "dup" / "Shared.class", "dup/Shared.class")
        (pkg_dir / f"{aid}-1.pom").write_text(pom("dup", aid, []))

    project = Project.objects.create(ecosystem="MAVEN", project_name="fixture/dup-local",
                                     homepage="https://github.com/fixture/dup-local")
    graph = ProjectGraph.objects.create(project=project, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint="dup-local")
    for ga, sym, rel, depth in [
        ("demo:middle", "middle.Facade.start()", "DIRECT", 1),
        ("demo:leaf", "leaf.Sink.check(String)", "INDIRECT", 2),
        ("dup:one", "dup.Shared.go()", "DIRECT", 1),
    ]:
        ProjectGraphNode.objects.create(project_graph=graph, system="MAVEN", name=ga, version="1", relation=rel, depth=depth)
        _create_isolated_vuln("MAVEN", ga, "1", f"CVE-{ga.replace(':', '-')}", sym, {"symbol": sym})

    app_pom = pom("demo", "app", [("demo", "middle"), ("dup", "one"), ("dup", "two")])
    coord = ReachabilityCoordinator(github_client=_build_mock_gh(dict(APP, **{"pom.xml": app_pom})),
                                    workspaces_root=tmp_path)
    monkeypatch.setattr(coord, "_discover_maven_repo_dirs", lambda *args: [root])
    analyze = Layer1ScopeFilter.analyze_maven_project
    monkeypatch.setattr(Layer1ScopeFilter, "analyze_maven_project",
                        lambda manifests: analyze(manifests, local_repo_dirs=[root], allow_maven_cli=False))

    result = coord.analyze_project(project, force_refresh=True)
    by_pkg = {f["package_name"]: f for f in result["findings"]}
    assert by_pkg["demo:leaf"]["verdict"] == "REACHABLE"
    assert len(by_pkg["demo:leaf"]["call_chain"]) == 5
    assert by_pkg["dup:one"]["verdict"] == "UNVERIFIED"
    assert by_pkg["dup:one"]["evidence"] == "Ambiguous class ownership."
