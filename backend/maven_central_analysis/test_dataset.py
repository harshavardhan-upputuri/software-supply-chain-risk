"""Self-contained dataset runner checks with no reliance on historical datasets or reports."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import acquire, dataset, pipeline, reporting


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


class CoverageAndReportingTests(unittest.TestCase):
    def test_layer3_coverage_separates_blocking_from_non_blocking_kinds(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            # 1 root + 1 dep + 1 PLATFORM + 1 IDENTICAL + 1 MISSING + 1 UNKNOWN = 6 unique methods
            rows = [
                ("r", "app", "r", ""),
                ("r", "dep", "m_dep", "r"),
                ("r", "PLATFORM", "m_plat", "r"),
                ("r", "IDENTICAL", "m_ident", "r"),
                ("r", "MISSING", "m_miss", "r"),
                ("r", "UNKNOWN", "m_unk", "r"),
            ]
            (work / "counts.tsv").write_text("1\t6\t5\t6\n", encoding="utf8")
            (work / "reachable.tsv").write_text(
                "".join("\t".join(row) + "\n" for row in rows), encoding="utf8"
            )
            result = pipeline.read_reachability(work, {"app": None, "dep": None}, "app", lambda: None)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["coverage"], {
                "total_methods": 6,
                "resolved_methods": 4,
                "unresolved_methods": 2,
                "unresolved_ratio": round(2 / 6, 6),
                "unresolved_by_kind": {"MISSING": 1, "UNKNOWN": 1},
            })
            self.assertEqual(result["dependencies"]["dep"]["status"], "CHA_PATH")

    def test_layer3_coverage_complete_with_identical_and_platform_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            rows = [
                ("r", "app", "r", ""),
                ("r", "PLATFORM", "m_plat", "r"),
                ("r", "IDENTICAL", "m_ident", "r"),
            ]
            (work / "counts.tsv").write_text("1\t3\t2\t3\n", encoding="utf8")
            (work / "reachable.tsv").write_text(
                "".join("\t".join(row) + "\n" for row in rows), encoding="utf8"
            )
            result = pipeline.read_reachability(work, {"app": None, "dep": None}, "app", lambda: None)
            self.assertEqual(result["status"], "COMPLETE")
            self.assertEqual(result["dependencies"]["dep"]["status"], "NO_PATH_OBSERVED")
            self.assertEqual(result["coverage"], {
                "total_methods": 3,
                "resolved_methods": 3,
                "unresolved_methods": 0,
                "unresolved_ratio": 0.0,
                "unresolved_by_kind": {},
            })

    def test_reporting_unverified_percentages_and_denominators(self):
        ev = Path("unused.json")
        pdf_report, _ = _make_pdfbox_fixture("org.apache.pdfbox:pdfbox-tools:2.0.19", ev)
        # Add 2 candidates (1 UNVERIFIED, 1 CHA_PATH) on first pair to verify candidate_unverified_pct.
        pdf_report["phase5"]["pairs"][0]["candidates"] = [
            {"reachability": "UNVERIFIED"},
            {"reachability": "CHA_PATH"},
        ]
        counts, _ = reporting.summarize(pdf_report)
        # affected=4 (1 l1_unverified=0), runtime=3 (l2_unverified=2, l3_unverified=0), candidates=2 (1 UNVERIFIED)
        self.assertEqual(counts["layer1_unverified_pct"], 0.0)
        self.assertEqual(counts["layer2_unverified_pct"], round(100 * 2 / 3, 2))
        self.assertEqual(counts["layer3_unverified_pct"], 0.0)
        self.assertEqual(counts["candidate_unverified_pct"], 50.0)

        junit_report, _ = _make_junit_fixture("org.junit.platform:junit-platform-console:1.10.2", ev)
        jcounts, _ = reporting.summarize(junit_report)
        # Zero denominators must return None (never 0.0 or ZeroDivisionError).
        self.assertIsNone(jcounts["layer1_unverified_pct"])
        self.assertIsNone(jcounts["layer2_unverified_pct"])
        self.assertIsNone(jcounts["layer3_unverified_pct"])
        self.assertIsNone(jcounts["candidate_unverified_pct"])


class PolicyAndMetadataTests(unittest.TestCase):
    def test_explicit_csv_policy_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            csv_path = base / "policies.csv"
            csv_path.write_text(
                "groupId,artifactId,version,policy\n"
                "org.example,app-a,1.0.0,\n"
                "org.example,app-b,2.0.0,framework\n"
                "org.example,app-c,3.0.0,library\n",
                encoding="utf8",
            )
            self.assertEqual(
                list(dataset.entries(csv_path)),
                [
                    (("org.example", "app-a", "1.0.0"), "cli"),
                    (("org.example", "app-b", "2.0.0"), "framework"),
                    (("org.example", "app-c", "3.0.0"), "library"),
                ],
            )
            bad_csv = base / "bad.csv"
            bad_csv.write_text(
                "groupId,artifactId,version,policy\norg.example,app-x,1.0.0,invalid\n",
                encoding="utf8",
            )
            with self.assertRaises(ValueError):
                list(dataset.entries(bad_csv))

    def test_policy_change_invalidates_resume_cache_and_records_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            out = base / "out"
            cache = base / "cache"
            gav = ("org.junit.platform", "junit-platform-console", "1.10.2")
            app_name = ":".join(gav)
            app_dir = (cache / "maven-central/applications").joinpath(*gav)
            app_dir.mkdir(parents=True)
            (app_dir / "sha256.json").write_text(json.dumps({"fixture": "abc"}), encoding="utf8")
            (app_dir / "acquisition.json").write_text(json.dumps({"application": app_name}), encoding="utf8")
            ev = base / "ev.json"
            ev.write_text("{}", encoding="utf8")

            csv_cli = base / "cli.csv"
            csv_cli.write_text(f"groupId,artifactId,version,policy\n{','.join(gav)},cli\n", encoding="utf8")
            csv_fw = base / "fw.csv"
            csv_fw.write_text(f"groupId,artifactId,version,policy\n{','.join(gav)},framework\n", encoding="utf8")

            def fake_live(g, key, meta, policy="cli"):
                rep, files = _make_junit_fixture(":".join(g), ev)
                rep["layer3"]["policy"] = policy
                return rep, files, False

            with (
                patch.object(pipeline, "CACHE", cache),
                patch.object(acquire, "acquire", return_value={"status": "cached", "downloaded": 0}),
                patch.object(dataset, "live", side_effect=fake_live) as live_mock,
            ):
                self.assertEqual(dataset.run(csv_cli, out), 0)
                self.assertEqual(live_mock.call_count, 1)
                # Same policy resumes cleanly.
                self.assertEqual(dataset.run(csv_cli, out), 0)
                self.assertEqual(live_mock.call_count, 1)
                # Changing policy invalidates resume and re-runs with the new policy.
                self.assertEqual(dataset.run(csv_fw, out), 0)
                self.assertEqual(live_mock.call_count, 2)
                self.assertEqual(live_mock.call_args.kwargs["policy"], "framework")

            ds = json.loads((out / "dataset.json").read_text(encoding="utf8"))
            self.assertIn("environment", ds)
            self.assertIn("cpu", ds["environment"])
            self.assertIn("ram_gb", ds["environment"])
            self.assertIn("jdk_version", ds["environment"])
            self.assertIn("maven_version", ds["environment"])
            self.assertEqual(ds["environment"]["budgets"], {
                "layer3_prep_seconds": pipeline.LAYER3_PREP_SECONDS,
                "layer3_seconds": pipeline.LAYER3_SECONDS,
            })
            res_path = out / ds["results"][0]["file"]
            res = json.loads(res_path.read_text(encoding="utf8"))
            self.assertEqual(res["metadata"]["policy"], "framework")
            self.assertEqual(res["metadata"]["environment"], ds["environment"])
