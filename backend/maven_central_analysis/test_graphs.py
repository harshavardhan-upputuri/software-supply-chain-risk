"""Offline Phase 1 checks using the original graph builder and vulnerability service."""
from unittest.mock import patch

from django.test import TestCase

from apps.dependency_graph.services.deps_dev_client import DepsDevClient
from apps.dependency_graph.services.osv_client import OSVDevClient
from . import graphs


class GraphTests(TestCase):
    def test_branch_depth_and_cache_separation(self):
        root = "demo:app:1"
        nodes = {"demo:lib:1": dict(depth=1, scope="compile", optional=False),
                 "demo:leaf:2": dict(depth=2, scope="compile", optional=True),
                 "demo:tests:1": dict(depth=1, scope="test", optional=False)}
        remote = dict(success=True, status="COMPLETE", status_code=200, error_message="",
                      response_time_ms=1, edges=[dict(fromNode=0, toNode=1)],
                      nodes=[dict(versionKey=dict(system="MAVEN", name=name, version="1"))
                             for name in ("demo:app", "demo:lib")])
        with patch.object(DepsDevClient, "fetch_dependencies", return_value=remote) as fetch:
            original = graphs.build(root)
            maven = graphs.build(root, graphs.ResolvedTree(root, nodes))
            self.assertEqual(graphs.build(root)["depths"], original["depths"])
            fetch.assert_called_once()
        self.assertEqual(original["depths"], {"demo:lib:1": 1})
        self.assertEqual(maven["edges"], [(root, "demo:lib:1"), (root, "demo:tests:1"),
                                         ("demo:lib:1", "demo:leaf:2")])
        diff = graphs.compare(original, maven, nodes)
        self.assertTrue(diff["only_maven"]["demo:leaf:2"]["optional"])
        self.assertEqual(diff["only_maven"]["demo:tests:1"]["scope"], "test")

        def query(ecosystem, package_name, version):
            return [dict(id="example", aliases=["CVE-example"], affected=[
                dict(package=dict(ecosystem="Maven", name=package_name), versions=["2"])])]

        with patch.object(OSVDevClient, "query_vulnerabilities", side_effect=query):
            checks = graphs.scan(maven)
        self.assertEqual(set(checks), set(nodes))
        self.assertEqual(maven["affected_pairs"], [("demo:leaf:2", "CVE-example")])
        self.assertEqual(maven["affected_transitive"], 1)

    def test_unavailable_graph_is_not_empty_comparison(self):
        self.assertEqual(graphs.compare({"status": "FAILED", "warnings": ["offline"]}, {}, {})["status"],
                         "UNVERIFIED")

    def test_missing_parent_is_rejected(self):
        with self.assertRaises(ValueError):
            graphs.ResolvedTree("demo:app:1", {"demo:leaf:1": {"depth": 2}})

