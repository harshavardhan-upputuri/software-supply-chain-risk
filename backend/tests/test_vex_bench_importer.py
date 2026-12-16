"""Unit tests for VexBenchImporter."""

import os
import sys
from pathlib import Path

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

import pytest
from apps.dependency_graph.models import Project, ProjectGraph, PackageVulnerabilityCache
from apps.reachability_analysis.services.vex_bench_importer import VexBenchImporter


def test_load_raw_records():
    records = VexBenchImporter.load_raw_records()
    assert len(records) >= 45

    java_records = [r for r in records if r.get("metadata", {}).get("language") == "java"]
    py_records = [r for r in records if r.get("metadata", {}).get("language") == "python"]

    assert len(java_records) == 25
    assert len(py_records) == 20


def test_import_vex_bench_tasks(monkeypatch):
    monkeypatch.setattr(VexBenchImporter, "_resolve_package_from_osv",
                        lambda *args: ("fixture-package", "1", "fixture", {}))
    # Import 2 tasks
    imported = VexBenchImporter.import_tasks(limit=2, languages=("python",))
    assert len(imported) == 2

    # Check project created in DB
    p_name = imported[0]["project_name"]
    proj = Project.objects.filter(project_name=p_name).first()
    assert proj is not None
    assert proj.ecosystem == "PYPI"
    assert "VEX-Bench" in proj.description
    assert proj.is_benchmark and proj.source_type == "VEX_BENCH"

    # Check graph created
    graph = ProjectGraph.objects.filter(project=proj).first()
    assert graph is not None

    # Check vulnerability cache created
    cache = PackageVulnerabilityCache.objects.filter(ecosystem="PYPI").first()
    assert cache is not None


def test_maven_import_and_reimport_are_selectable(monkeypatch):
    monkeypatch.setattr(VexBenchImporter, "_resolve_package_from_osv",
                        lambda *args: ("org.example:demo", "1", "fixture", {}))
    task = next(t for t in VexBenchImporter.load_raw_records()
                if t["metadata"]["language"] == "java")
    pk = VexBenchImporter._import_single_task(task)["project_id"]
    selected = Project.objects.filter(pk=pk, is_benchmark=True, ecosystem="MAVEN")
    assert task["commit_sha"] in selected.get().description
    selected.update(is_benchmark=False, source_type="DATASET")
    assert VexBenchImporter._import_single_task(task)["project_id"] == pk
    assert selected.get().source_type == "VEX_BENCH"
    from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
    items = ReachabilityCoordinator()._get_project_cves(selected.get())
    assert len(items) == 1 and items[0]["package_version"] == ""
    assert items[0]["graph_relation"] == "UNKNOWN"


def test_maven_advisory_selection():
    records = [
        {"package": {"ecosystem": "PyPI", "name": "other"}},
        {"package": {"ecosystem": "Maven", "name": "org.example:demo"},
         "ranges": [{"events": [{"introduced": "1.1"}]}]},
    ]
    raw = {"affected": records}
    assert VexBenchImporter._maven_advisory(raw, "")[:2] == ("org.example:demo", "")
    records.append({"package": {"ecosystem": "Maven", "name": "org.example:second"}})
    with pytest.raises(ValueError, match="Expected one"):
        VexBenchImporter._maven_advisory(raw, "")
