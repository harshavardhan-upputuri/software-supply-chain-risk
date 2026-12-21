"""Targeted Maven process, cache policy and reactor coverage checks."""

import os
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import pytest

from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter
from apps.reachability_analysis.services.maven_resolver import MavenDependencyResolver
from apps.reachability_analysis.services.maven_source_classifier import (
    MavenSourceClassifier, _windows_maven_path,
)


def test_windows_paths():
    assert _windows_maven_path(r"\\?\C:\work dir\core") == r"C:\work dir\core"
    assert _windows_maven_path(r"\\?\UNC\host\share\core") == r"\\host\share\core"
    assert _windows_maven_path(r"C:\work dir") == r"C:\work dir"


@pytest.mark.skipif(os.name != "nt" or not shutil.which("mvn"), reason="Windows Maven integration")
def test_windows_maven_evaluates_extended_module_path(tmp_path):
    project = tmp_path / "module with spaces"
    project.mkdir()
    pom = """<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId>
    <artifactId>roots</artifactId><version>1</version>
    <build><sourceDirectory>custom-src</sourceDirectory></build></project>"""
    (project / "pom.xml").write_text(pom)
    modules = MavenSourceClassifier.resolve_module_roots({"pom.xml": pom})
    modules[0].production_source_roots.clear()
    result = MavenSourceClassifier.discover_effective_source_roots(
        Path("\\\\?\\" + str(project)), modules, ambiguous_files=["custom-src/A.java"],
        run_generate_sources=False,
    )
    assert not result["errors"], result
    assert "custom-src" in modules[0].production_source_roots


def test_download_switch_requires_opt_in(monkeypatch):
    monkeypatch.delenv("REACHABILITY_ALLOW_MAVEN_DOWNLOAD", raising=False)
    with patch.object(MavenDependencyResolver, "resolve_project", autospec=True) as resolve:
        Layer1ScopeFilter.analyze_maven_project({})
        assert resolve.call_args.args[0].offline
        monkeypatch.setenv("REACHABILITY_ALLOW_MAVEN_DOWNLOAD", "1")
        Layer1ScopeFilter.analyze_maven_project({})
        assert not resolve.call_args.args[0].offline
        Layer1ScopeFilter.analyze_maven_project({}, offline=True)
        assert resolve.call_args.args[0].offline


def test_tree_requires_matching_module_version_and_dependencies():
    pom = ET.fromstring("""<project><groupId>fixture</groupId><artifactId>app</artifactId>
        <version>2</version><dependencies><dependency><groupId>lib</groupId>
        <artifactId>dep</artifactId><version>3</version></dependency></dependencies></project>""")
    models = {"app/pom.xml": pom}
    parsed = MavenDependencyResolver._parse_dependency_tree_text(
        "fixture:app:jar:2\n\\- lib:dep:jar:linux-x86_64:3:runtime")
    missing = MavenDependencyResolver._missing_tree_modules
    assert missing(models, parsed) == []
    assert parsed[0]["nodes"][0]["classifier"] == "linux-x86_64"
    assert missing(models, [dict(parsed[0], version="1")]) == ["app/pom.xml"]
    assert missing(models, [dict(parsed[0], nodes=[])]) == ["app/pom.xml"]
