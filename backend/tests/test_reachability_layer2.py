"""Tests for Layer 2 Import Analyzer."""

from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer


def test_import_detection_direct():
    source_files = {
        "app/main.py": "import requests\n\ndef fetch():\n    return requests.get('https://example.com')",
        "app/helper.py": "def calc(x):\n    return x * 2",
    }

    res = Layer2ImportAnalyzer.scan_imports("requests", source_files)
    assert res["status"] == "IMPORTED"
    assert res["is_imported"] is True
    assert len(res["import_locations"]) == 1
    assert res["import_locations"][0]["file"] == "app/main.py"
    assert res["import_locations"][0]["line"] == 1


def test_import_detection_from():
    source_files = {
        "app/parser.py": "from yaml import load, FullLoader\n\ndef parse(data):\n    return load(data, Loader=FullLoader)",
    }

    # PyPI package pyyaml imports as 'yaml'
    res = Layer2ImportAnalyzer.scan_imports("pyyaml", source_files)
    assert res["status"] == "IMPORTED"
    assert res["is_imported"] is True
    assert res["import_locations"][0]["file"] == "app/parser.py"


def test_unimported_transitive_library():
    source_files = {
        "app/main.py": "import flask\n\napp = flask.Flask(__name__)",
    }

    # urllib3 might be a transitive dep of requests, but not imported in our app
    res = Layer2ImportAnalyzer.scan_imports("urllib3", source_files)
    assert res["status"] == "NOT_IMPORTED"
    assert res["is_imported"] is False
    assert len(res["import_locations"]) == 0
    assert "never imported" in res["evidence"]


def test_empty_source_files_returns_unverified():
    res = Layer2ImportAnalyzer.scan_imports("requests", source_files={})
    assert res["status"] == "UNVERIFIED"
    assert res["is_imported"] is False


def test_dynamic_loading_flagged():
    source_files = {
        "app/loader.py": "import importlib\n\ndef load_plugin(name):\n    return importlib.import_module(name)\n",
    }
    res = Layer2ImportAnalyzer.scan_imports("pyyaml", source_files)
    assert res["status"] == "NOT_IMPORTED"
    assert "app/loader.py" in res["dynamic_loading_files"]
