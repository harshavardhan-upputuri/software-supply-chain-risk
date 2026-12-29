"""Offline controls using synthetic advisory evidence and the existing cached fixture."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from .mapper_adapter import CACHE, _fallback_ids, evidence, join, match_pair, mapper
from .ownership import OwnershipIndex


class MappingControls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.gav = "org.apache.pdfbox:pdfbox:2.0.19"
        self.cls = "org.apache.pdfbox.filter.FilterFactory"
        d = CACHE / "phase3/after/org.apache.pdfbox"
        if not (d / "jars.tsv").exists():
            self.skipTest("Cached Phase 3 fixture unavailable")
        self.jar = next(Path(l.split("\t")[0]) for l in (d / "jars.tsv").read_text().splitlines()
                        if l.split("\t")[0].endswith("pdfbox-2.0.19.jar"))
        with ZipFile(self.jar) as jar:
            digest = hashlib.sha256(jar.read(self.cls.replace(".", "/") + ".class")).hexdigest()
        self.digest = digest
        self.owners = OwnershipIndex({self.cls: [(self.gav, digest)]},
                                     {self.gav: dict(gav=self.gav, jar=str(self.jar), position=1)})
        self.sig = "<" + self.cls + ": org.apache.pdfbox.filter.Filter getFilter(org.apache.pdfbox.cos.COSName)>"
        url = "https://github.com/example/control/commit/" + "a"*40
        self.ast = dict(commit_url=url, file="FilterFactory.java", class_fqn=self.cls,
                        method_name="getFilter", param_types=["COSName"], start_line=3, end_line=3)
        row = dict(errors=[], ast_methods=[self.ast],
                   commits_checked=[dict(url=url, parent_sha="b"*40)])
        self.doc = dict(id="control", references=[dict(url=url)], affected=[
            dict(package=dict(ecosystem="Maven", name="org.apache.pdfbox:pdfbox"), versions=["2.0.19"])])
        self.data = dict(docs=[self.doc], row=row, errors=[])
        for side, body in [("before", "return null;"), ("after", "throw new Error();")]:
            source = "package org.apache.pdfbox.filter;\nclass FilterFactory {\nFilter getFilter(COSName n) {" + body + "}\n}"
            raw = mapper.raw(mapper.sources(row, self.ast), side)
            (self.work / hashlib.sha256(raw.encode()).hexdigest()).write_bytes(source.encode())

    def check_mapping(self):
        return match_pair(self.gav, "control", self.jar, "app", "compile",
                          self.data, self.work, self.owners)

    def test_positive_and_negative_paths(self):
        result = self.check_mapping()
        candidate, = result["candidates"]
        self.assertEqual(candidate["soot_signature"], self.sig)
        self.assertEqual(candidate["vulnerability_confirmation_status"], "UNCONFIRMED_DIFF_ONLY")
        for owner, sig, status, expected in [
            (self.gav, self.sig, "UNVERIFIED", "CHA_PATH"),
            ("other", self.sig, "UNVERIFIED", "UNVERIFIED"),
            (self.gav, self.sig.replace("COSName", "String"), "COMPLETE", "NO_PATH_OBSERVED")
        ]:
            candidate.pop("witness", None)
            # Multi-source BFS emits all roots before descendants; target hangs off root1 after root2.
            (self.work / "reachable.tsv").write_text(
                f"root1\tapp\troot1\t\nroot2\tapp\troot2\t\nroot1\t{owner}\t{sig}\troot1\n")
            join(self.work, dict(status=status), [dict(owner=self.gav, **result)])
            self.assertEqual(candidate["reachability"], expected)
            if expected == "CHA_PATH":
                self.assertEqual(candidate["witness"], ["root1", sig])

    def test_wrong_version(self):
        self.doc["affected"][0]["versions"] = ["2.0.20"]
        self.assertEqual(self.check_mapping()["version"], "NOT_AFFECTED")

    def test_ambiguous_descriptor(self):
        with patch.object(mapper.JarBytecodeVerifier, "verify_method", return_value=["one", "two"]):
            self.assertTrue(self.check_mapping()["ambiguous"])

    def test_wrong_owner_hash(self):
        self.owners.definitions[self.cls] = [(self.gav, "invalid")]
        self.assertIn("hash mismatch", self.check_mapping()["missing"][0][1])

    def duplicate(self, digest):
        app = "example:application:1"
        self.owners.provenance[app] = dict(gav=app, position=0, jar="application.jar")
        self.owners.definitions[self.cls].insert(0, (app, digest))

    def test_identical_definitions_allow_diff_check_only(self):
        self.duplicate(self.digest)
        result = self.check_mapping()
        self.assertFalse(result["candidates"])
        record, = result["ownership"]
        self.assertTrue(record["eligible"])
        self.assertEqual([x["position"] for x in record["owners"]], [0, 1])
        candidate, = result["unattributed_candidates"]
        self.assertEqual(candidate["soot_signature"], self.sig)
        self.assertEqual(candidate["attribution"], "UNVERIFIED")
        self.assertEqual(candidate["reachability"], "UNVERIFIED")
        self.assertEqual(candidate["vulnerability_confirmation_status"], "UNCONFIRMED_DIFF_ONLY")

    def test_conflict_stops_before_diff(self):
        self.duplicate("0"*64)
        with patch.object(mapper, "map_candidates") as verify:
            result = self.check_mapping()
            verify.assert_not_called()
        record, = result["ownership"]
        self.assertEqual(record["kind"], "CONFLICTING")
        self.assertFalse(record["eligible"])
        self.assertEqual(record["attribution"], "UNVERIFIED")

    def test_missing_runtime_inventory(self):
        self.owners.unresolved.add(self.cls)
        result = self.check_mapping()
        self.assertEqual(result["ownership"][0]["kind"], "UNRESOLVED")
        self.assertFalse(result["candidates"])


class OsvAliasFallbackTests(unittest.TestCase):
    class _Response:
        def __init__(self, status_code, payload=None, headers=None):
            self.status_code = status_code
            self._payload = payload or {}
            self.headers = headers or {}

        def json(self):
            return self._payload

    def _session_for(self, responses):
        class _Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url, timeout=15):
                key = url.rsplit("/", 1)[-1]
                return responses[key]

        return _Session()

    def test_canonical_alias_404_not_reported_after_doc_fetched(self):
        ghsa = "GHSA-25qh-j22f-pwp8"
        cve = "CVE-2025-11226"
        responses = {
            cve: self._Response(404),
            ghsa: self._Response(200, {"id": ghsa, "aliases": [cve], "affected": [], "references": []}),
        }
        with patch.object(mapper.requests, "Session", side_effect=lambda: self._session_for(responses)):
            _, _, _, docs, errors = mapper.collect_osv_info(ghsa, self._session_for(responses))
            self.assertEqual(len(docs), 1)
            self.assertEqual(docs[0]["id"], ghsa)
            self.assertEqual(errors, [])

            with tempfile.TemporaryDirectory() as tmp:
                cache = Path(tmp)
                report = {"osv": {"ch.qos.logback:logback-core:1.5.16": {
                    "advisories": [{"id": ghsa, "status": "AFFECTED", "cves": [cve]}]
                }}}
                fallbacks = _fallback_ids(report, "ch.qos.logback:logback-core:1.5.16", cve)
                self.assertEqual(fallbacks, (ghsa,))
                data = evidence(cache, cve, online=True, fallback_ids=fallbacks)
                self.assertEqual(data["errors"], [])
                self.assertEqual(data["row"]["errors"], [])
                self.assertEqual(data["docs"][0]["id"], ghsa)
                self.assertTrue((cache / f"{ghsa}.json").exists())
                self.assertFalse((cache / f"{cve}.json").exists())

    def test_primary_404_still_reported(self):
        cve = "CVE-2025-99999"
        _, _, _, docs, errors = mapper.collect_osv_info(cve, self._session_for({cve: self._Response(404)}))
        self.assertEqual(docs, [])
        self.assertEqual(errors, [f"OSV {cve}: HTTP 404"])

    def test_alias_non_404_error_still_reported_and_not_cached(self):
        ghsa = "GHSA-6r3c-xf4w-jxjm"
        cve = "CVE-2025-41234"
        responses = {
            cve: self._Response(500),
            ghsa: self._Response(200, {"id": ghsa, "aliases": [cve], "affected": [], "references": []}),
        }
        with patch.object(mapper.requests, "Session", side_effect=lambda: self._session_for(responses)):
            _, _, _, docs, errors = mapper.collect_osv_info(ghsa, self._session_for(responses))
            self.assertEqual(len(docs), 1)
            self.assertEqual(errors, [f"OSV {cve}: HTTP 500"])

            with tempfile.TemporaryDirectory() as tmp:
                cache = Path(tmp)
                data = evidence(cache, cve, online=True, fallback_ids=(ghsa,))
                self.assertEqual(data["errors"], [f"OSV {cve}: HTTP 500"])
                self.assertFalse((cache / f"{ghsa}.json").exists())
                self.assertFalse((cache / f"{cve}.json").exists())

    def test_gh_get_json_caches_only_200_and_never_tokens(self):
        class _CountingSession:
            def __init__(self, responses):
                self.responses = list(responses)
                self.calls = 0

            def get(self, url, headers=None, timeout=20):
                self.calls += 1
                return self.responses.pop(0)

        url = "https://api.github.com/repos/example/proj/commits/" + "a" * 40
        with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_secret_test"}):
            gh_cache = Path(tmp)
            # 1) HTTP 200 is cached and second call avoids HTTP; token never written to disk.
            sess = _CountingSession([self._Response(200, {"sha": "a" * 40, "parents": []})])
            status, payload = mapper._gh_get_json(sess, url, gh_cache=gh_cache)
            self.assertEqual((status, payload["sha"], sess.calls), (200, "a" * 40, 1))
            cache_file = mapper._gh_cache_path(gh_cache, url)
            self.assertTrue(cache_file.is_file())
            self.assertNotIn("ghp_secret_test", cache_file.read_text(encoding="utf-8"))

            status2, payload2 = mapper._gh_get_json(sess, url, gh_cache=gh_cache)
            self.assertEqual((status2, payload2["sha"], sess.calls), (200, "a" * 40, 1))

            # 2) HTTP 403 and 500 are never cached.
            fail_url = "https://api.github.com/repos/example/proj/commits/" + "b" * 40
            fail_sess = _CountingSession([self._Response(403), self._Response(500)])
            self.assertEqual(mapper._gh_get_json(fail_sess, fail_url, gh_cache=gh_cache), (403, None))
            self.assertFalse(mapper._gh_cache_path(gh_cache, fail_url).exists())
            self.assertEqual(mapper._gh_get_json(fail_sess, fail_url, gh_cache=gh_cache), (500, None))
            self.assertFalse(mapper._gh_cache_path(gh_cache, fail_url).exists())


class DiffFileStatusTests(unittest.TestCase):
    class _RawResponse:
        def __init__(self, status_code, content=b"", payload=None):
            self.status_code = status_code
            self.content = content
            self._payload = payload or {}
            self.headers = {}

        def json(self):
            return self._payload

    def _run_commit_files(self, files, raw_map):
        repo = "example/proj"
        sha = "c" * 40
        parent_sha = "b" * 40
        commit_url = f"https://github.com/{repo}/commit/{sha}"
        requested_urls = []

        class _Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url, headers=None, timeout=20):
                requested_urls.append(url)
                if url.startswith("https://api.github.com/repos/"):
                    return DiffFileStatusTests._RawResponse(
                        200,
                        payload={"parents": [{"sha": parent_sha}], "files": files},
                    )
                return raw_map[url]

        osv_info = ([(repo, sha, commit_url, "FIX")], [], set(), [], [])
        with patch.object(mapper.requests, "Session", side_effect=lambda: _Session()):
            row = mapper.fetch_diff("CVE-2026-0001", osv_info=osv_info)
        return row, requested_urls, commit_url, parent_sha, sha

    def test_added_file_skipped_without_spurious_404(self):
        added = {
            "filename": "src/main/java/pkg/NewClass.java",
            "status": "added",
            "patch": "@@ -0,0 +1,3 @@\n+class NewClass {\n+  void f() {}\n+}",
        }
        row, urls, _, _, _ = self._run_commit_files([added], {})
        self.assertEqual(row["errors"], [])
        self.assertEqual(row["ast_methods"], [])
        self.assertFalse(any("raw.githubusercontent.com" in u for u in urls))

    def test_renamed_file_fetches_previous_filename_for_before_side(self):
        old_path = "src/main/java/pkg/OldName.java"
        new_path = "src/main/java/pkg/NewName.java"
        parent_sha = "b" * 40
        sha = "c" * 40
        src = b"package pkg;\nclass OldName {\n  void run(String x) {}\n}\n"
        renamed = {
            "filename": new_path,
            "previous_filename": old_path,
            "status": "renamed",
            "patch": "@@ -3,1 +3,1 @@\n-  void run(String x) {}\n+  void run(String x) { check(x); }",
        }
        old_raw = f"https://raw.githubusercontent.com/example/proj/{parent_sha}/{old_path}"
        row, urls, _, _, _ = self._run_commit_files([renamed], {old_raw: self._RawResponse(200, content=src)})
        self.assertEqual(row["errors"], [])
        self.assertIn(old_raw, urls)
        self.assertEqual(len(row["ast_methods"]), 1)
        ast = row["ast_methods"][0]
        self.assertEqual(ast["file"], new_path)
        self.assertEqual(ast["before_file"], old_path)
        ref = mapper.sources(row, ast)
        self.assertEqual(mapper.raw(ref, "before"), old_raw)
        self.assertEqual(mapper.raw(ref, "after"),
                         f"https://raw.githubusercontent.com/example/proj/{sha}/{new_path}")

    def test_modified_and_removed_file_404_still_reported(self):
        parent_sha = "b" * 40
        mod_path = "src/main/java/pkg/Mod.java"
        rem_path = "src/main/java/pkg/Rem.java"
        files = [
            {"filename": mod_path, "status": "modified", "patch": "@@ -1,1 +1,1 @@\n-a\n+b"},
            {"filename": rem_path, "status": "removed", "patch": "@@ -1,1 +0,0 @@\n-a"},
        ]
        raw_map = {
            f"https://raw.githubusercontent.com/example/proj/{parent_sha}/{mod_path}": self._RawResponse(404),
            f"https://raw.githubusercontent.com/example/proj/{parent_sha}/{rem_path}": self._RawResponse(404),
        }
        row, _, _, _, _ = self._run_commit_files(files, raw_map)
        self.assertEqual(len(row["errors"]), 2)
        self.assertTrue(any(f"Raw {mod_path}@{parent_sha[:8]}: HTTP 404" in e for e in row["errors"]))
        self.assertTrue(any(f"Raw {rem_path}@{parent_sha[:8]}: HTTP 404" in e for e in row["errors"]))
