import unittest
from unittest.mock import Mock, patch

import diff_mapper as dm


def advisory(**kwargs):
    return {"affected": [{"package": {"ecosystem": "Maven", "name": "g:a"}, **kwargs}]}


class StrictOwnerTests(unittest.TestCase):
    def map_patch(self, coords, completeness="COMPLETE"):
        session = Mock()
        commit = Mock(status_code=200)
        commit.json.return_value = {
            "parents": [{"sha": "before"}],
            "files": [{"filename": "src/main/java/p/A.java",
                       "patch": "@@ -3 +3 @@\n- void f() {}\n+ void f() { check(); }"}]}
        session.get.side_effect = [commit, Mock(status_code=200, content=(
            b"package p;\nclass A {\n void f() {}\n}\n"))]
        deps = [dict(group_id="g", artifact_id=a, version=v) for a, v in coords]
        tree = dict(status="OK", resolution_completeness=completeness, deps=deps)
        info = ([("org/lib", "fix", "url", "FIX")], [], {"g:a"}, [advisory(versions=["1"])], [])
        verifier = Mock()
        verifier.load_jar.return_value = (True, "OK")
        verifier.verify_method.return_value = ["<p.A: void f()>"]
        with patch.object(dm, "collect_osv_info", return_value=info), \
             patch.object(dm, "resolve_project_maven_dependencies", return_value=tree):
            return dm.map_cve_from_diff("CVE-test", "repo", "sha", session, verifier)

    def test_same_signature_different_versions_and_sibling(self):
        r = self.map_patch([("a", "2"), ("b", "1"), ("a", "1")])
        self.assertEqual(r["status"], "VERIFIED")
        for field, owner in [("verified_methods", "g:a:1"), ("unaffected_methods", "g:a:2"),
                             ("unknown_version_methods", "g:b:1")]:
            m, = r[field]
            self.assertEqual(m["owner_artifact"], owner)
            self.assertEqual(m["provenance"], "DIRECT_COMMIT_REF")
            self.assertEqual(m["vulnerability_confirmation_status"], "UNCONFIRMED_DIFF_ONLY")
        self.assertEqual(r["verified_method_artifact_pairs_count"], 1)
        self.assertEqual(r["soot_signatures"], ["<p.A: void f()>"])

    def test_excluded_only(self):
        for artifact in [("a", "2"), ("b", "1")]:
            r = self.map_patch([artifact])
            self.assertEqual(r["status"], "NO_AFFECTED_JAR_MATCH")
            self.assertEqual(r["soot_signatures"], [])
            self.assertEqual(r["unique_verified_methods_count"], 0)
            self.assertEqual(r["unverified_ast_methods"], [])

    def test_incomplete_stays_unverified(self):
        r = self.map_patch([("a", "1")], "INCOMPLETE")
        self.assertEqual(r["status"], "UNVERIFIED")
        self.assertEqual(len(r["verified_methods"]), 1)

    def test_missing_or_conflicting_owner_record(self):
        for records in [[], [{"artifact": "g:a:1", "osv_affected_status": "NOT_AFFECTED"}]]:
            r = dict(resolved_artifact_records=records, maven_resolution_completeness="COMPLETE")
            m = dict(owner_artifact="g:a:1", method_existence_status="JAR_VERIFIED",
                     osv_affected_status="AFFECTED", soot_signature="sig", provenance="PR_FILES_DIFF_UNCERTAIN")
            dm.partition_jar_matches(r, [m])
            self.assertFalse(r["verified_methods"])
            self.assertEqual(r["unknown_version_methods"][0]["provenance"], m["provenance"])

    def test_unsupported_and_failed_ranges_stay_unknown(self):
        for doc in [advisory(), advisory(ranges=[{"type": "GIT"}]),
                    advisory(ranges=[{"type": "ECOSYSTEM", "events": [{"bad": "2"}]}])]:
            self.assertEqual(dm.check_osv_affected_version([doc], "g:a", "1"), "UNVERIFIED_VERSION")
        withdrawn = dict(advisory(versions=["1"]), withdrawn="2025-01-01")
        self.assertEqual(dm.check_osv_affected_version([withdrawn], "g:a", "1"), "UNSPECIFIED_IN_OSV")
