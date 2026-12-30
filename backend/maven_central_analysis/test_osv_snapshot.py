"""Self-contained unit tests for the offline OSV Maven ZIP snapshot loader."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from . import graphs, mapper_adapter
from .osv_snapshot import OsvSnapshot


def _build_snapshot_zip(path: Path) -> Path:
    advisories = [
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2026-1001"],
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:lib"},
                    "versions": ["1.0.0"],
                }
            ],
            "references": [
                {
                    "type": "FIX",
                    "url": "https://github.com/example/lib/commit/" + "a" * 40,
                }
            ],
        },
        {
            "id": "GHSA-dddd-eeee-ffff",
            "aliases": ["CVE-2026-1002"],
            "withdrawn": "2026-06-01T00:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:lib"},
                    "versions": ["1.0.0"],
                }
            ],
        },
        {
            "id": "GHSA-1111-2222-3333",
            "aliases": ["CVE-2026-1003"],
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:other"},
                    "versions": ["2.0.0"],
                }
            ],
        },
    ]
    with ZipFile(path, "w") as zf:
        for doc in advisories:
            zf.writestr(f"{doc['id']}.json", json.dumps(doc))
    return path


class OsvSnapshotTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.zip_path = _build_snapshot_zip(self.base / "all.zip")
        self.snapshot = OsvSnapshot(self.zip_path)
        self.addCleanup(self.snapshot.close)

    def test_metadata_and_missing_file(self):
        meta = self.snapshot.metadata()
        self.assertEqual(meta["advisory_count"], 3)
        self.assertEqual(len(meta["sha256"]), 64)
        with self.assertRaises(FileNotFoundError):
            OsvSnapshot(self.base / "missing.zip")

    def test_query_package_skips_withdrawn_and_checks_versions(self):
        hits = self.snapshot.query_package("org.example:lib", "1.0.0")
        self.assertEqual([d["id"] for d in hits], ["GHSA-aaaa-bbbb-cccc"])
        self.assertEqual(self.snapshot.query_package("org.example:lib", "1.0.1"), [])
        self.assertEqual(self.snapshot.query_package("org.example:unknown", "1.0.0"), [])

    def test_get_osv_info_resolves_alias_and_missing_secondary_alias_without_error(self):
        commits, pulls, pkgs, docs, errors = self.snapshot.get_osv_info("GHSA-aaaa-bbbb-cccc")
        self.assertEqual(errors, [])
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["id"], "GHSA-aaaa-bbbb-cccc")
        self.assertEqual(len(commits), 1)
        self.assertEqual(pulls, [])
        self.assertEqual(pkgs, {"org.example:lib"})

        # Lookup by CVE alias also works directly from snapshot index.
        _, _, _, alias_docs, alias_errors = self.snapshot.get_osv_info("CVE-2026-1001")
        self.assertEqual(alias_errors, [])
        self.assertEqual(alias_docs[0]["id"], "GHSA-aaaa-bbbb-cccc")

    def test_graphs_scan_uses_snapshot_offline_including_classifiers(self):
        graph = {
            "depths": {
                "org.example:lib:1.0.0": 1,
                "org.example:lib:shaded:1.0.0": 2,
                "org.example:other:2.0.1": 2,
                "org.example:snap:1.0.0-SNAPSHOT": 2,
            }
        }
        with patch.object(
            graphs.VulnerabilityService,
            "analyze_project_graph",
            side_effect=AssertionError("Must not call live VulnerabilityService"),
        ):
            checks = graphs.scan(graph, snapshot=self.snapshot)

        self.assertEqual(checks["org.example:lib:1.0.0"]["status"], "AFFECTED")
        self.assertEqual(checks["org.example:lib:shaded:1.0.0"]["status"], "AFFECTED")
        self.assertEqual(checks["org.example:lib:shaded:1.0.0"]["classifier"], "shaded")
        self.assertEqual(checks["org.example:other:2.0.1"]["status"], "NO_MATCH")
        self.assertEqual(checks["org.example:snap:1.0.0-SNAPSHOT"]["status"], "UNVERIFIED")
        self.assertEqual(
            graph["affected_pairs"],
            [
                ("org.example:lib:1.0.0", "CVE-2026-1001"),
                ("org.example:lib:shaded:1.0.0", "CVE-2026-1001"),
            ],
        )
        self.assertEqual(graph["affected_direct"], 1)
        self.assertEqual(graph["affected_transitive"], 1)

    def test_mapper_adapter_evidence_uses_snapshot_without_osv_http(self):
        cache = self.base / "phase5"
        cache.mkdir()
        with patch.object(
            mapper_adapter.mapper,
            "collect_osv_info",
            side_effect=AssertionError("Must not hit live OSV API"),
        ):
            data = mapper_adapter.evidence(
                cache,
                "CVE-2026-1001",
                online=False,
                fallback_ids=("GHSA-aaaa-bbbb-cccc",),
                snapshot=self.snapshot,
            )
        self.assertEqual(data["errors"], [])
        self.assertEqual(data["docs"][0]["id"], "GHSA-aaaa-bbbb-cccc")
