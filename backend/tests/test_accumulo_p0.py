"""Opt-in replay checks. Only cached Accumulo data, no database or network."""
from pathlib import Path
from types import SimpleNamespace
import json
import pytest

from apps.reachability_analysis.services.maven_verification import (
    evidence_gap, reconcile_findings, selected_dependencies, verified_graph,
)
from apps.reachability_analysis.services.maven_build_provider import MavenBuildError
from apps.reachability_analysis.services.workspace_manager import RepositoryWorkspaceManager

ROOT = Path(__file__).resolve().parents[1] / ".validation-cache" / "p0"


@pytest.fixture
def replay():
    if not (ROOT / "findings.json").is_file():
        pytest.skip("Requires isolated Accumulo 6b87d2a validation data")
    modules, trees, profiles = json.loads((ROOT / "resolution.json").read_text())
    items, missing = json.loads((ROOT / "findings.json").read_text())
    return SimpleNamespace(modules=modules, module_trees=trees, active_profiles=profiles), items, missing


def test_accumulo_version_isolation(replay):
    resolution, items, _ = replay
    selected = selected_dependencies(resolution)
    ga = "com.fasterxml.jackson.core:jackson-databind"
    assert (ga, "2.18.3") in selected
    assert (ga, "2.15.2") not in selected
    assert ("log4j:log4j", "1.2.17") not in selected
    assert ("org.apache.httpcomponents.client5:httpclient5", "5.2.1") not in selected
    baseline = [x for x in items if x["maven_origin"] != "MAVEN_ONLY"]
    resolved = [x for x in items if x["maven_origin"] != "GRAPH_ONLY"]
    merged = reconcile_findings(baseline, selected, resolved)
    assert len(baseline) == 91 and len(merged) == 93
    assert sum(x["maven_origin"] == "GRAPH_AND_MAVEN" for x in merged) == 33
    assert {x["package_name"] for x in merged if x["maven_origin"] == "MAVEN_ONLY"} == {
        "org.apache.kerby:kerb-server", "org.apache.kerby:kerby-asn1"}
    assert all(not x["consumers"] for x in merged if x["maven_origin"] == "GRAPH_ONLY")


def test_accumulo_sink_safeguards(replay):
    _, items, _ = replay
    netty = next(x for x in items if x["cve_id"] == "GHSA-3qp7-7mw8-wx86")
    graph = SimpleNamespace(graphs={"test/pom.xml": object()})
    assert "version differs" in evidence_gap(netty, graph, {1}, [1], {"version_matches_resolved": False})
    assert "not confirmed" in evidence_gap(netty, graph, {1}, [1], {})
    assert "unknown" in evidence_gap(dict(netty, sink_source=None), graph, {1}, [1], {})
    assert not evidence_gap(dict(netty, sink_source="OSV_SYMBOLS"), graph, {1}, [1], {})
    assert "without a verified" in evidence_gap(netty, graph, {1}, [], {})
    assert "No unique" in evidence_gap(netty, graph, set(), [], {})
    assert "No vulnerability" in evidence_gap(dict(netty, symbols=[]), graph, set(), [], {})


def test_accumulo_rejects_other_commit(replay):
    from apps.reachability_analysis.services.maven_build_provider import PINNED_MAVEN_IMAGE
    resolution, _, _ = replay
    outputs = SimpleNamespace(status="OUTPUTS_VALIDATED", gaps=[], image_digest=PINNED_MAVEN_IMAGE,
                              commit_sha="43c9768f10bc65d175a57506f0b007e819751d41")
    snapshot = SimpleNamespace(commit_sha="6b87d2a610adb9112be4d32f003bab541601a373")
    with pytest.raises(MavenBuildError, match="provenance"):
        verified_graph(snapshot, resolution, None, (outputs, None, None), None, [])


def test_accumulo_preserves_failure_on_checkpoint(tmp_path):
    manager = RepositoryWorkspaceManager(workspaces_root=tmp_path)
    state = {"layer_statuses": {"layer3": {"first_failure": {"pom": "start/pom.xml"}}}}
    manager.mark_layer_status(tmp_path, state, "layer3", "PARTIAL")
    assert state["layer_statuses"]["layer3"]["first_failure"]["pom"] == "start/pom.xml"
    manager.mark_layer_status(tmp_path, state, "layer3", "RUNNING")
    assert "first_failure" not in state["layer_statuses"]["layer3"]

