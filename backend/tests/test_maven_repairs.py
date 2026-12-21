"""Run with check_maven_repairs.py (isolated SQLite, no live services)."""
from types import SimpleNamespace
from threading import Barrier, get_ident
from unittest.mock import patch
from django.db import connection
from django.test.utils import CaptureQueriesContext
from apps.dependency_graph.models import PackageVulnerabilityCache as Cache
from apps.dependency_graph.services.osv_client import OSVDevClient, OSVDevAPIError
from apps.reachability_analysis.services.dependency_bytecode import DependencyGraph
from apps.reachability_analysis.services.maven_lookup import statuses
from apps.reachability_analysis.services.maven_package_resolver import MavenPackageResolver
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.vulnerability_sink_extractor import VulnerabilitySinkExtractor


def test_parallel_misses_and_warm_lookup():
    keys = [('repair:lib',str(i)) for i in range(4)]
    barrier = Barrier(4, timeout=5)
    threads = set()
    def lookup(self, **kw):
        threads.add(get_ident())
        barrier.wait()
        return [{"id": "TEST-REPAIR-1"}] if kw["version"] == '2' else []
    with patch.object(OSVDevClient,'query_vulnerabilities',lookup):
        result, errors, count = statuses(keys, True)
    assert len(threads) == 4 and not errors and count == 4
    assert result[keys[2]] == Cache.STATUS_VULNERABLE
    assert result[keys[1]] == Cache.STATUS_NO_KNOWN_VULNERABILITY
    with CaptureQueriesContext(connection) as sql:
        assert statuses(keys, True) == (result,set(),0)
    assert len(sql) == 1


def test_failed_and_malformed_lookups_are_gaps():
    keys = [('repair:offline','1'), ('repair:invalid','1')]
    with patch.object(OSVDevClient,'query_vulnerabilities',side_effect=[OSVDevAPIError('offline'),[{}]]):
        result, errors, _ = statuses(keys, True)
    assert errors == set(keys)
    assert set(result.values()) == {Cache.STATUS_ERROR}


def test_large_batches_exact_keys():
    with CaptureQueriesContext(connection) as sql:
        result, _, count = statuses([('repair:missing',str(i)) for i in range(451)], False)
    assert not result and not count and len(sql) == 4


def test_case_sensitive_cache(tmp_path):
    r = MavenPackageResolver(local_repo_dirs=[tmp_path], allow_maven_download=False)
    assert r.resolve_package('demo:Lib','1').artifact_id == 'Lib'
    assert r.resolve_package('demo:lib','1').artifact_id == 'lib'


def test_structured_transitive_path_duplicate_simple_name_and_overloads():
    raw = {"affected":[{"ecosystem_specific":{"imports":[
        {"path":"demo.leaf","symbols":["Sink.check(String)"]}]}}]}
    symbols = VulnerabilitySinkExtractor.extract_sinks("TEST",raw_data=raw).qualified_symbols
    graph = DependencyGraph()
    main = 'App#main([Ljava/lang/String;)V'
    middle = 'mid/A#run()V'
    target = 'demo/leaf/Sink#check(Ljava/lang/String;)V'
    records = []
    for origin, method in [('app',main),('0',middle),('1',target),('1','other/Sink#check(I)V')]:
        records.extend([f'C\t{method.split("#")[0]}\t{origin}\tjava/lang/Object\t\t1',f'M\t{method}\t9'])
    records.extend(['M\tdemo/leaf/Sink#check(I)V\t9',f'E\t{main}\tINVOKESTATIC\t{middle}',
                    f'E\t{middle}\tINVOKESTATIC\t{target}'])
    graph._link('\n'.join(records), ['demo:mid','demo:leaf'], SimpleNamespace(entry_points=[]))
    assert not graph.targets('demo:leaf',['Sink.check(String)'])
    assert not graph.targets('demo:leaf',['demo.leaf.Sink.check'])
    assert not graph.targets('demo:leaf',['demo.leaf.Sink.check(Ljava/lang/String;)'])
    assert not graph.targets('demo:leaf',['demo.leaf.Sink.check(Ljava/lang/String;)I'])
    path = graph.path(graph.targets('demo:leaf',symbols))
    assert [step['node_id'] for step in path] == [main,middle,target]


def test_repeated_unresolved_calls_preserve_each_gap():
    graph = DependencyGraph()
    graph._link('C\tA\tapp\t\t\t1\nM\tA#a()V\t9\nM\tA#b()V\t9\n'
                'E\tA#a()V\tINVOKESTATIC\tX#f()V\nE\tA#b()V\tINVOKESTATIC\tX#f()V',
                [], SimpleNamespace(entry_points=[]))
    assert graph.gaps == {'A#a()V','A#b()V'}


def test_no_sink_skips_trusted_build_and_persists_reason(tmp_path):
    from tests.test_verdict_integrity import (Project,ProjectGraph,ProjectGraphNode,
        _build_mock_gh, _create_isolated_vuln)
    from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
    project = Project.objects.create(ecosystem="MAVEN",project_name="fixture/nosinks",
                                     homepage="https://github.com/fixture/nosinks")
    graph = ProjectGraph.objects.create(project=project,status=ProjectGraph.STATUS_COMPLETE,
                                        input_fingerprint="nosinks")
    ProjectGraphNode.objects.create(project_graph=graph,system="MAVEN",name="repair:none",
                                   version="1",relation="DIRECT",depth=1)
    _create_isolated_vuln("MAVEN","repair:none","1","TEST-NONE","",{})
    pom = '<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>demo</artifactId><version>1</version>'
    files = {'pom.xml':pom+'<packaging>pom</packaging><modules><module>app</module></modules></project>',
             'app/pom.xml':pom.replace('demo','child')+'<dependencies><dependency><groupId>repair</groupId><artifactId>none</artifactId><version>1</version></dependency></dependencies></project>',
             'app/src/main/java/App.java':'public class App { public static void main(String[] a) {} }'}
    coord = ReachabilityCoordinator(github_client=_build_mock_gh(files),workspaces_root=tmp_path)
    resolver = Layer1ScopeFilter.analyze_maven_project
    with patch.object(Layer1ScopeFilter,"analyze_maven_project",lambda manifests: resolver(manifests,allow_maven_cli=False)), patch.object(coord,"_verified_bytecode",side_effect=AssertionError("unexpected build")):
        report = coord.analyze_project(project,force_refresh=True,trusted_maven_build=True)
    assert report['unverified_cves'] == 1 and report['unreachable_cves'] == 0
    assert report['layer_status_metadata']['layer3']['bytecode_status'] == 'NO_SINK_SYMBOLS'
    assert report['layer_status_metadata']['layer4']['unverified_reasons'] == {'NO_SINK_SYMBOLS':1}
    assert {'scope','sinks','cleanup','persistence'} <= coord.stage_seconds.keys()


def test_repeated_failed_artifact_lookup_is_scoped_to_resolver(tmp_path):
    def new():
        return MavenPackageResolver(local_repo_dirs=[tmp_path],allow_maven_download=True)
    with patch.object(MavenPackageResolver,'_try_maven_resolve_uncached_jar',
                      return_value=(None,'timeout')) as download:
        resolver = new()
        for r in [resolver, resolver, new()]:
            mapping = r.resolve_package('org.test:lib','2',raw_data={'id':'TEST'})
            assert mapping.artifact_resolution_status == 'DOWNLOAD_FAILED'
        assert download.call_count == 2
