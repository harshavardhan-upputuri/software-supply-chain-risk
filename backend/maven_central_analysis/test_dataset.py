"""Phase 6 integration checks against the two existing offline evidence bundles."""
import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import dataset, pipeline


class DatasetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.source = pipeline.HERE.parents[1] / "data/maven_central/phase6.csv"
        self.root = pipeline.CACHE / "phase3/after"
        if not all((self.root / g / "result.json").exists() for g, _, _ in dataset.coordinates(self.source)):
            self.skipTest("Archived validation fixtures unavailable")

    def rows(self):
        with (self.out/"aggregate.csv").open(newline="", encoding="utf8") as stream:
            return list(csv.DictReader(stream))

    def test_interruption_resume_and_independent_counts(self):
        real = dataset.replay
        def interrupt(folder, root, name):
            if name.startswith("org.junit.platform:"):
                raise KeyboardInterrupt
            return real(folder, root, name)

        with patch.object(pipeline, "run", side_effect=AssertionError("Unexpected live analysis")) as live:
            with patch.object(dataset, "replay", side_effect=interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    dataset.run(self.source, self.out, self.root)
            self.assertEqual(len(self.rows()), 1)
            with patch.object(dataset, "replay", wraps=real) as replay:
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
        real = dataset.replay
        def fail_first(folder, root, name):
            if name.startswith("org.apache.pdfbox:"):
                raise ValueError("simulated unavailable evidence")
            return real(folder, root, name)

        with patch.object(dataset, "replay", side_effect=fail_first):
            self.assertEqual(dataset.run(self.source, self.out, self.root), 1)
        failed, second = self.rows()
        self.assertEqual(failed["status"], "failed")
        self.assertIn("simulated unavailable evidence", failed["error"])
        self.assertEqual(second["layer3_status"], "COMPLETE")

    def test_csv_compatibility(self):
        old = self.out/"legacy.csv"
        old.write_text(self.source.read_text().replace("groupId,artifactId", "group_id,artifact_id"))
        self.assertEqual(list(dataset.coordinates(self.source)), list(dataset.coordinates(old)))
