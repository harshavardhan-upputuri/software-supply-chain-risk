import os
import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ.setdefault("USE_SQLITE", "1")
django.setup()

from apps.reachability_analysis.management.commands.run_vex_bench_maven import (
    _classify_outcome, _compute_metrics, _target,
)


def test_exact_target_only():
    finding = {"cve_id": "CVE-A", "verdict": "REACHABLE"}
    report = {"status": "PARTIAL", "findings": [finding]}
    assert _target(report, "cve-a") == finding
    assert not _target(report, "CVE-B")
    assert not _target(dict(report, status="FAILED"), "CVE-A")
    assert not _target(dict(report, findings=[finding, finding]), "CVE-A")
    assert not _target(dict(report, findings=[dict(finding, package_name="dependency-cve-a")]), "CVE-A")
    assert _classify_outcome("EXPLOITABLE", "ERROR") == "UNVERIFIED"


def test_selective_metrics():
    rows = [dict(report_status="PARTIAL", outcome="TP", our_verdict="REACHABLE"),
            dict(report_status="FAILED", outcome="UNVERIFIED", our_verdict="UNVERIFIED")]
    metrics = _compute_metrics(rows, 25)
    assert metrics["completed_tasks"] == 1
    assert metrics["tasks_without_rows"] == 23
    assert metrics["binary_coverage_pct"] == 4
    assert metrics["specificity_on_decided_pct"] is None
    assert _compute_metrics([], 25)["accuracy_pct"] is None


def test_diagnostic_and_resume_use_verified_evidence(tmp_path, monkeypatch):
    import json
    from django.core.management import call_command
    from apps.reachability_analysis.benchmark_audit_runner import run_benchmark_audit
    from apps.reachability_analysis.services.vex_bench_importer import VexBenchImporter
    from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator

    call_command("migrate", interactive=False, verbosity=0)
    task = dict(repo_url="https://github.com/fixtures/check", task_id="case",
                commit_sha="a"*40, cve_id="CVE-1234-0001", ground_truth="EXPLOITABLE",
                metadata={"language": "java"})
    source = tmp_path / "case.jsonl"
    source.write_text(json.dumps(task))
    monkeypatch.setattr(VexBenchImporter, "_resolve_package_from_osv",
                        lambda *args: ("fixture:check", "1", "fixture", {}))
    pk = VexBenchImporter._import_single_task(task)["project_id"]
    revisions = iter(["a"*40, "b"*40, "a"*40])
    calls = []
    def analyze(self, project, **kwargs):
        calls.append(project.id)
        return dict(status="COMPLETED", commit_sha=next(revisions),
                    findings=[dict(cve_id="other" if len(calls)==1 else task["cve_id"],
                                   verdict="REACHABLE")])
    monkeypatch.setattr(ReachabilityCoordinator, "analyze_project", analyze)
    _, summary = run_benchmark_audit([pk], [pk])
    assert summary["unverified"] == 1 and summary["fn"] == 0
    manifest = tmp_path / "frozen.json"
    manifest.write_text(json.dumps(dict(configuration="1"*64, dependencies="2"*64, advisories="3"*64)))
    for expected in (0, 1, 1):
        call_command("run_vex_bench_maven", jsonl=str(source), out=str(tmp_path), workers=1,
                     evidence_manifest=str(manifest))
        metrics = json.loads(next(tmp_path.glob("*metrics*.json")).read_text())
        assert metrics["confusion_matrix"]["tp"] == expected
    assert calls == [pk]*3


def test_resume_requires_frozen_inputs(tmp_path):
    import json
    from apps.reachability_analysis.management.commands.run_vex_bench_maven import _evidence_hash
    assert _evidence_hash(None) != _evidence_hash(None)
    path = tmp_path / "manifest.json"
    data = dict(configuration="1"*64, dependencies="2"*64, advisories="3"*64)
    path.write_text(json.dumps(data))
    original = _evidence_hash(path)
    for key in data:
        path.write_text(json.dumps({**data, key: "4"*64}))
        assert _evidence_hash(path) != original


def test_cve_id_alone_is_not_sink_evidence():
    from apps.reachability_analysis.services.vulnerability_sink_extractor import VulnerabilitySinkExtractor
    assert not VulnerabilitySinkExtractor.extract_sinks("CVE-2024-51504").primary_symbols


def test_snapshot_revision_and_resume_identity(tmp_path):
    from unittest.mock import Mock
    from apps.reachability_analysis.services.workspace_manager import RepositoryWorkspaceManager

    manager = RepositoryWorkspaceManager(tmp_path)
    client = Mock()
    def download(target_dir, **kwargs):
        from pathlib import Path
        (Path(target_dir) / "pom.xml").write_text("<project/>")
        return target_dir, None
    client.download_and_extract_tarball.side_effect = download
    client.last_tarball_stats = {}
    args = dict(project_id=1, owner="org", repo_name="demo", requested_ref="a"*40,
                ecosystem="MAVEN", github_client=client, cve_items=[{"symbols": ["A.parse"]}])
    missing, _ = manager.create_or_resume_workspace(**args)
    assert not missing.commit_sha and not missing.snapshot_complete
    client.last_tarball_stats = {"commit_sha": "a"*40}
    good, _ = manager.create_or_resume_workspace(**args)
    assert good.snapshot_complete
    args["resume_workspace_id"] = good.workspace_id
    resumed, _ = manager.create_or_resume_workspace(**args)
    assert resumed.workspace_id == good.workspace_id
    for change in (dict(project_id=2), dict(repo_name="other"), dict(requested_ref="b"*40),
                   dict(cve_items=[{"symbols": ["B.parse"]}])):
        fresh, _ = manager.create_or_resume_workspace(**{**args, **change})
        assert fresh.workspace_id != good.workspace_id
