"""Self-contained dataset runner checks with no reliance on historical datasets or reports."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import acquire, dataset, pipeline


def _make_pdfbox_fixture(app_name, evidence_file):
    direct = [f"org.fixture:direct-{i}:1.0.0" for i in range(6)]
    trans = [f"org.fixture:trans-{i}:1.0.0" for i in range(6)]
    all_deps = [*direct, *trans]
    runtime_order = [*direct[:3], *trans[:3]]
    graph = {g: {"depth": 1 if g in direct else 2, "scope": "compile"} for g in all_deps}

    # 3 runtime affected deps + 1 non-runtime affected dep (total 13 osv_pairs, 12 runtime_pairs).
    osv = {g: {"status": "NO_MATCH"} for g in all_deps}
    layer1 = {g: {"status": "TEST" if g in runtime_order[3:] else "RUNTIME"} for g in all_deps}
    layer1[trans[0]] = {"status": "RUNTIME"}
    layer1[trans[1]] = {"status": "RUNTIME"}
    layer1[trans[2]] = {"status": "RUNTIME"}
    for g in (*direct[:3], trans[3]):
        osv[g] = {"status": "AFFECTED"}
    layer1[trans[3]] = {"status": "TEST"}

    affected_pairs = []
    for i, g in enumerate(direct[:3]):
        for j in range(4):
            affected_pairs.append([g, f"CVE-2026-01{i}{j}"])
    affected_pairs.append([trans[3], "CVE-2026-0199"])

    layer2 = {g: {"status": "NOT_IMPORTED"} for g in all_deps}
    layer2[direct[0]] = {"status": "IMPORTED"}
    layer2[direct[1]] = {"status": "UNVERIFIED", "reason": "fixture gap"}
    layer2[direct[2]] = {"status": "UNVERIFIED", "reason": "fixture gap"}

    l3_deps = {
        g: {"status": "CHA_PATH" if g in direct[:3] else "UNVERIFIED", "method_count": 1, "witness": []}
        for g in runtime_order
    }
    phase5_pairs = [
        {"owner": g, "advisory": adv, "candidates": [], "missing": ["No mapping"], "ambiguous": [], "errors": []}
        for g, adv in affected_pairs if layer1[g]["status"] == "RUNTIME"
    ]
    report = {
        "application": app_name,
        "graph": graph,
        "osv": osv,
        "layer1": layer1,
        "layer2": layer2,
        "runtime_order": runtime_order,
        "affected_pairs": affected_pairs,
        "errors": {},
        "seconds": {"graph": 0.1, "osv": 0.2, "layer1": 0.05, "layer2": 0.1, "layer3": 0.5, "phase5": 0.3},
        "layer3": {"status": "UNVERIFIED", "policy": "cli", "reasons": ["fixture unresolved"], "dependencies": l3_deps},
        "phase5": {"application": app_name, "reachability": "UNVERIFIED", "reasons": ["fixture unresolved"],
                   "skipped": [[trans[3], "CVE-2026-0199", "TEST"]], "pairs": phase5_pairs},
    }
    return report, [evidence_file]


def _make_junit_fixture(app_name, evidence_file):
    dep = "org.fixture:junit-dep:1.0.0"
    report = {
        "application": app_name,
        "graph": {dep: {"depth": 1, "scope": "compile"}},
        "osv": {dep: {"status": "NO_MATCH"}},
        "layer1": {dep: {"status": "RUNTIME"}},
        "layer2": {dep: {"status": "IMPORTED"}},
        "runtime_order": [dep],
        "affected_pairs": [],
        "errors": {},
        "seconds": {"graph": 0.1, "osv": 0.1, "layer1": 0.01, "layer2": 0.05, "layer3": 0.2, "phase5": 0.01},
        "layer3": {"status": "COMPLETE", "policy": "cli", "reasons": [],
                   "dependencies": {dep: {"status": "CHA_PATH", "method_count": 1, "witness": []}}},
        "phase5": {"application": app_name, "reachability": "COMPLETE", "reasons": [], "skipped": [], "pairs": []},
    }
    return report, [evidence_file]


class DatasetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.out = base / "out"
        self.cache = base / "cache"
        self.root = base / "evidence"
        self.root.mkdir(parents=True)
        self.source = base / "fixture_releases.csv"
        self.source.write_text(
            "groupId,artifactId,version\n"
            "org.apache.pdfbox,pdfbox-tools,2.0.19\n"
            "org.junit.platform,junit-platform-console,1.10.2\n",
            encoding="utf8",
        )
        self.fixtures = {}
        for gav in dataset.coordinates(self.source):
            app_name = ":".join(gav)
            app_dir = (self.cache / "maven-central/applications").joinpath(*gav)
            app_dir.mkdir(parents=True)
            manifest = app_dir / "sha256.json"
            manifest.write_text(json.dumps({"fixture": hashlib.sha256(app_name.encode()).hexdigest()}), encoding="utf8")
            (app_dir / "acquisition.json").write_text(json.dumps({"application": app_name}), encoding="utf8")
            ev = self.root / f"{gav[1]}.json"
            ev.write_text(json.dumps({"application": app_name}), encoding="utf8")
            self.fixtures[app_name] = (
                _make_pdfbox_fixture(app_name, ev) if gav[0] == "org.apache.pdfbox"
                else _make_junit_fixture(app_name, ev)
            )
        self._cache_patch = patch.object(pipeline, "CACHE", self.cache)
        self._acquire_patch = patch.object(acquire, "acquire", return_value={"status": "cached", "downloaded": 0})
        self._cache_patch.start()
        self._acquire_patch.start()
        self.addCleanup(self._cache_patch.stop)
        self.addCleanup(self._acquire_patch.stop)

    def _replay_fixture(self, folder, root, name):
        return self.fixtures[name]

    def rows(self):
        with (self.out / "aggregate.csv").open(newline="", encoding="utf8") as stream:
            return list(csv.DictReader(stream))

    def test_interruption_resume_and_independent_counts(self):
        def interrupt(folder, root, name):
            if name.startswith("org.junit.platform:"):
                raise KeyboardInterrupt
            return self._replay_fixture(folder, root, name)

        with patch.object(pipeline, "run", side_effect=AssertionError("Unexpected live analysis")) as live:
            with patch.object(dataset, "replay", side_effect=interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    dataset.run(self.source, self.out, self.root)
            self.assertEqual(len(self.rows()), 1)
            with patch.object(dataset, "replay", side_effect=self._replay_fixture) as replay:
                self.assertEqual(dataset.run(self.source, self.out, self.root), 0)
                self.assertEqual(replay.call_count, 1)
                self.assertEqual(dataset.run(self.source, self.out, self.root), 0)
                self.assertEqual(replay.call_count, 1)
            live.assert_not_called()
        pdf, junit = self.rows()
        self.assertEqual([pdf[k] for k in ("direct", "transitive", "osv_pairs", "layer1_runtime",
                                          "layer2_imported", "layer3_cha_path", "layer2_unverified",
                                          "mapped_pairs", "unmapped_pairs")],
                         ["6", "6", "13", "3", "1", "3", "2", "0", "12"])
        self.assertEqual(pdf["layer3_status"], "UNVERIFIED")
        self.assertEqual(junit["layer3_status"], "COMPLETE")
        self.assertEqual(junit["mapping_coverage_pct"], "")
        self.assertEqual(junit["osv_pairs"], "0")

    def test_per_application_failure(self):
        def fail_first(folder, root, name):
            if name.startswith("org.apache.pdfbox:"):
                raise ValueError("simulated unavailable evidence")
            return self._replay_fixture(folder, root, name)

        with patch.object(dataset, "replay", side_effect=fail_first):
            self.assertEqual(dataset.run(self.source, self.out, self.root), 1)
        failed, second = self.rows()
        self.assertEqual(failed["status"], "failed")
        self.assertIn("simulated unavailable evidence", failed["error"])
        self.assertEqual(second["layer3_status"], "COMPLETE")

    def test_csv_compatibility(self):
        old = self.out / "legacy.csv"
        old.parent.mkdir(parents=True, exist_ok=True)
        old.write_text(self.source.read_text(encoding="utf8").replace("groupId,artifactId", "group_id,artifact_id"),
                       encoding="utf8")
        self.assertEqual(list(dataset.coordinates(self.source)), list(dataset.coordinates(old)))
