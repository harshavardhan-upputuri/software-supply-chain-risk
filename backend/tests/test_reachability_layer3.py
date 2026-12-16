"""Tests for Layer 3 Call Graph Matcher."""

from apps.reachability_analysis.services.layer3_callgraph_matcher import Layer3CallGraphMatcher


def test_vulnerable_method_called():
    source_files = {
        "app/parser.py": "import yaml\n\ndef load_config(raw):\n    return yaml.load(raw, Loader=yaml.Loader)",
    }

    # CVE-2020-14343 in PyYAML targets 'load'
    res = Layer3CallGraphMatcher.match_call(
        package_name="pyyaml",
        vulnerable_symbol="load",
        source_files=source_files,
    )
    assert res["status"] == "CALLED"
    assert res["is_called"] is True
    assert len(res["call_locations"]) == 1
    assert res["call_locations"][0]["file"] == "app/parser.py"
    assert "load" in res["evidence"]


def test_vulnerable_method_not_called():
    source_files = {
        "app/parser.py": "import yaml\n\ndef dump_config(data):\n    return yaml.dump(data)",
    }

    # Project imports yaml, but only calls 'dump', NOT 'load' (the vulnerable symbol)
    res = Layer3CallGraphMatcher.match_call(
        package_name="pyyaml",
        vulnerable_symbol="load",
        source_files=source_files,
    )
    assert res["status"] == "NOT_CALLED"
    assert res["is_called"] is False
    assert len(res["call_locations"]) == 0
    assert "never invoked" in res["evidence"]
