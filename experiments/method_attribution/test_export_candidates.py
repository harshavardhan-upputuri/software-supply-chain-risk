import unittest
from unittest.mock import patch

import export_candidates as ex


class ExportTests(unittest.TestCase):
    def method(self, statement):
        source = 'class A { void f() {' + statement + '} }'
        return ex.index(source.encode())[("A", "f", ())]

    def change(self, before, after):
        return ex.compare(self.method(before), self.method(after), (1, 1))

    def test_trivia(self):
        for after in ["  foo ( ) ; ", "/* note */foo();", "foo();// note\n"]:
            self.assertEqual(self.change("foo();", after), "COMMENT_OR_WHITESPACE_ONLY")

    def test_meaningful_tokens(self):
        for old, new in [('log("// a");', 'log("// b");'), ('log("a b");', 'log("ab");'),
                         ('foo();', '/* note */bar();'), ('a = b + +c;', 'a = b++ + c;')]:
            self.assertEqual(self.change(old, new), "CODE_CHANGED")

    def test_ambiguous_and_missing(self):
        old = self.method("foo();")
        self.assertEqual(ex.compare(old, None, (1, 1)), "UNKNOWN")
        self.assertEqual(ex.compare(old, old, (2, 2)), "UNKNOWN")
        self.assertEqual(ex.compare(old, old, (1, 1)), "IDENTICAL_DECLARATION")

    def test_multiple_references(self):
        key = ("A", "f", ())
        old = {key: self.method("foo();")}
        trivia = {key: self.method("foo(); /* note */")}
        changed = {key: self.method("bar();")}
        ref = dict(param_types=[], start_line=1, end_line=1, before=None, after=None)
        for last, expected in [(changed, "CODE_CHANGED"), ({}, "UNKNOWN"),
                               (trivia, "COMMENT_OR_WHITESPACE_ONLY")]:
            m = dict(class_fqn="A", method_name="f", references=[ref.copy(), ref.copy()])
            with patch.object(ex, "snapshot", side_effect=[(s, None) for s in (old, trivia, old, last)]):
                self.assertEqual(ex.classify(m), expected)

    def test_export_matches_strict_cache(self):
        import json
        report = json.loads(ex.OUTPUT.read_text(encoding="utf-8"))
        strict = json.loads((ex.dm.HERE / "results_vex_bench_strict.json").read_text(encoding="utf-8"))
        expected = [(t["task_id"], m["owner_artifact"], m["soot_signature"])
                    for t in strict["tasks"] for m in t["verified_methods"]]
        rows = report["candidates"] + report["excluded"]
        self.assertCountEqual(expected, [(m["task_id"], m["owner_artifact"], m["soot_signature"])
                                         for m in rows])
        for m in rows:
            self.assertEqual(m["method_existence_status"], "JAR_VERIFIED")
            self.assertEqual(m["osv_affected_status"], "AFFECTED")
            self.assertTrue(m["references"])
            self.assertIn(m["maven_resolution_completeness"], ("COMPLETE", "INCOMPLETE"))
            self.assertEqual(m["change"] == "COMMENT_OR_WHITESPACE_ONLY", m in report["excluded"])
