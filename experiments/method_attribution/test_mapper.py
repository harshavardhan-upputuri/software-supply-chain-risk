import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import mapper


class InputTests(unittest.TestCase):
    def test_maven_order(self):
        versions = ["1.0-rc1", "1", "1.0.Final", "1.0-sp1", "1.2", "1.10"]
        ranks = mapper.maven_ranks(versions)
        self.assertEqual([ranks[v] for v in versions], [0, 1, 1, 2, 3, 4])

    def test_maven_windows(self):
        span = {"type": "ECOSYSTEM", "events": [
            {"introduced": "0"}, {"fixed": "2"}, {"introduced": "4"}, {"fixed": "6"}]}
        with patch.object(mapper, "maven_ranks", side_effect=lambda vs: {v:int(v) for v in vs}):
            self.assertEqual([mapper.in_range(str(i), span) for i in range(1, 8)],
                             [True, False, False, True, True, False, False])
            self.assertTrue(mapper.in_range("2", {"type":"ECOSYSTEM", "events":[{"introduced":"2"}]}))

    def test_last_limit_and_semver(self):
        span = {"type": "SEMVER", "events": [{"introduced":"0"}, {"last_affected":"1.2.0"}]}
        self.assertTrue(mapper.in_range("1.2.0+build", span))
        self.assertFalse(mapper.in_range("1.2.1", span))
        span["events"][-1] = {"limit":"1.2.0"}
        self.assertTrue(mapper.in_range("1.2.0-rc.2", span))
        self.assertFalse(mapper.in_range("1.2.0", span))
        self.assertFalse(mapper.in_range("1", {"type":"GIT", "events":[{"introduced":"0"}]}))

    def test_direct_cve_and_reverse_alias(self):
        cve, ghsa = "CVE-2001-0001", "GHSA-sample"
        row = {"package":{"ecosystem":"Maven", "name":"g:a"},
               "ranges":[{"type":"ECOSYSTEM", "events":[{"introduced":"0"}, {"fixed":"1.10"}]}]}
        docs = {cve: {"id":cve, "affected":[row]}}
        def fixture(url):
            return json.dumps(docs[url.split("/")[-1]]).encode()
        with patch.object(mapper, "fetch", fixture):
            mapper.collect(cve, "g:a", "1.9", {"sources":[], "errors":[]})
            self.assertFalse(mapper.applies(docs[cve], "other:a", "1.9"))
            docs[ghsa] = {"id":ghsa, "aliases":[cve]}
            docs[cve]["aliases"] = [ghsa]
            result = {"sources":[], "errors":[]}
            mapper.collect(ghsa, "g:a", "1.9", result)
            self.assertEqual(len(result["sources"]), 2)

    def test_invalid_inputs_never_fetch(self):
        with patch.object(mapper, "fetch") as fetch:
            for line in ("bad g:a:1", "CVE-2000-0001 g:a", "CVE-2000-0001 g:a:../1"):
                self.assertEqual(mapper.run(line)["status"], "UNKNOWN")
            fetch.assert_not_called()

    def test_local_first_and_central_fallback(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(mapper.os.environ, {"MAVEN_REPO_LOCAL": tmp}), \
                patch.object(mapper, "fetch", return_value=b"remote") as fetch:
            jar = Path(tmp)/"org/example/lib/1/lib-1.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr("sample", "local")
            self.assertEqual(mapper.jar_input("org.example", "lib", "1"),
                             (jar.resolve().as_uri(), jar.read_bytes()))
            fetch.assert_not_called()
            url = mapper.CENTRAL+"org/example/lib/2/lib-2.jar"
            self.assertEqual(mapper.jar_input("org.example", "lib", "2"), (url, b"remote"))
            fetch.assert_called_once_with(url, 50_000_000)


class MapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        src = root / "Demo.java"
        src.write_text("class Demo { private int size(){return 0;} void use(int n){} void use(String s){} }")
        subprocess.run(["javac", str(src)], check=True)
        cls.jar = root / "demo.jar"
        with zipfile.ZipFile(cls.jar, "w") as z:
            z.write(root / "Demo.class", "Demo.class")

    def test_exact_private(self):
        status, _, matches = mapper.verify(self.jar, "Demo", "size", True)
        self.assertEqual(status, "CANDIDATE")
        self.assertEqual(matches, [{"descriptor": "()I", "signature": "<Demo: int size()>"}])

    def test_overloads(self):
        self.assertEqual(mapper.verify(self.jar, "Demo", "use", False)[0], "AMBIGUOUS")
        self.assertEqual(mapper.verify(self.jar, "Demo", "use", True)[2], [])

    def test_missing_or_misspelled(self):
        for owner in ("", "DEmo", "other.Demo"):
            self.assertEqual(mapper.verify(self.jar, owner, "size", True)[2], [])

    def test_descriptor(self):
        self.assertEqual(mapper.soot("a.B", "f", "([I[[Ljava/lang/String;)V"),
                         "<a.B: void f(int[],java.lang.String[][])>")

    def test_case_only_preserves_overloads(self):
        with patch.object(mapper, "documented_spelling", return_value={"page": "Demo.html"}):
            result = mapper.alternatives(self.jar, "a:b:1", "DEmo", "use", False, ())
        self.assertEqual(result["documentation"]["page"], "Demo.html")
        self.assertEqual({m["descriptor"] for m in result["declarations"]},
                         {"(I)V", "(Ljava/lang/String;)V"})
        self.assertEqual(mapper.alternatives(self.jar, "a:b:1", "Demos", "use", False, ()), {})

    def test_missing_owner_recovers_only_exact_declarations(self):
        row = mapper.alternatives(self.jar, "a:b:1", "", "size", True, ())
        self.assertEqual(row["declarations"][0]["signature"], "<Demo: int size()>")
        self.assertEqual(mapper.alternatives(self.jar, "a:b:1", "", "use", True, ())["declarations"], [])

    def test_no_guess(self):
        self.assertEqual(list(mapper.mentions("method Demo.use(int)")), [])
        self.assertEqual(list(mapper.mentions("writeObject() method")), [("", "writeObject", True)])

    def test_typed_overloads(self):
        for text, desc in [("Demo#use(int n)", "(I)V"), ("Demo.use(String)", "(Ljava/lang/String;)V")]:
            owner, name, types = next(mapper.typed_mentions(text))
            status, _, matches = mapper.verify(self.jar, owner, name, False, types)
            self.assertEqual(status, "CANDIDATE")
            self.assertEqual(matches[0]["descriptor"], desc)
        for wrong in ("long", "other.String"):
            self.assertEqual(mapper.verify(self.jar, "Demo", "use", False, (wrong,))[2], [])

    def test_parameter_notation(self):
        text = "org.example.Parser#read(final java.util.Map<String, List<Integer>> m, byte[], String... names)"
        self.assertEqual(list(mapper.typed_mentions(text)), [
            ("org.example.Parser", "read", ("java.util.Map", "byte[]", "String[]"))])
        self.assertEqual(list(mapper.typed_mentions('Demo.use("str") Demo.use(42) Demo.use(x)')), [])

    def test_overloads_and_provenance(self):
        cve, alias = "CVE-2000-0000", "GHSA-test"
        docs = {cve: {"id": cve, "aliases": [alias], "details": "Demo.use(int) Demo.use(String)"},
                alias: {"id": alias, "aliases": [cve], "details": "Demo.use(java.lang.String)",
                        "affected": [{"package": {"ecosystem": "Maven", "name": "a:b"}, "versions": ["1"]}]}}
        with patch.object(mapper, "fetch", lambda url: json.dumps(docs[url.split("/")[-1]]).encode()), \
                patch.object(mapper, "jar_input", return_value=("fixture", self.jar.read_bytes())):
            result = mapper.run(cve+" a:b:1")
        self.assertEqual(len(result["methods"]), 2)
        self.assertEqual({m["matches"][0]["descriptor"]: len(m["sources"]) for m in result["methods"]},
                         {"(I)V": 1, "(Ljava/lang/String;)V": 2})

    def test_merge_and_version_gate(self):
        cve, alias = "CVE-2000-0000", "GHSA-test"
        docs = {cve: {"id": cve, "aliases": [alias], "details": "Demo.size()"},
                alias: {"id": alias, "aliases": [cve], "details": "Demo.size()",
                        "affected": [{"package": {"ecosystem": "Maven", "name": "a:b"},
                                      "versions": ["1"]}]}}
        def fixture(url, *args):
            if url.startswith(mapper.CENTRAL):
                return self.jar.read_bytes()
            return json.dumps(docs[url.split("/")[-1]]).encode()
        with patch.object(mapper, "fetch", fixture):
            result = mapper.run(cve+" a:b:1")
            self.assertEqual(result["status"], "CANDIDATE")
            self.assertEqual(len(result["methods"]), 1)
            self.assertEqual(len(result["methods"][0]["sources"]), 2)
            self.assertEqual(mapper.run(cve+" a:b:2")["status"], "UNKNOWN")


@unittest.skipUnless(os.getenv("MAPPER_LIVE") == "1", "requires public OSV and Maven access")
class LiveRegressionTests(unittest.TestCase):
    def test_five_cases(self):
        expected = {
            "CVE-2023-42503": ("UNKNOWN", "commit", None),
            "CVE-2022-42889": ("CANDIDATE", "advisory", "createInterpolator"),
            "CVE-2021-29425": ("AMBIGUOUS", "osv", "normalize"),
            "CVE-2022-25647": ("AMBIGUOUS", "pull", "writeReplace"),
            "CVE-2022-25857": ("UNKNOWN", "commit", None),
        }
        cases = Path(__file__).with_name("cases.txt").read_text().splitlines()
        self.assertEqual({line.split()[0] for line in cases}, set(expected))
        for line in cases:
            with self.subTest(case=line):
                status, source, method = expected[line.split()[0]]
                row = mapper.run(line)
                self.assertIn("sha256", row, row["errors"])
                self.assertIn(source, {s["kind"] for s in row["sources"]})
                self.assertEqual(row["status"], status)
                if method:
                    self.assertIn(method, {m["name"] for m in row["methods"]})
                if status == "AMBIGUOUS":
                    item = next(m for m in row["methods"] if m["name"] == method)
                    self.assertFalse(item["matches"])
                    detail = item["symbol_resolution"]
                    if method == "normalize":
                        self.assertTrue(detail["documentation"]["page"].endswith("/FilenameUtils.html"))
                        self.assertEqual(len(detail["declarations"]), 2)
                    else:
                        self.assertEqual(len(detail["declarations"]), 3)
                        self.assertIn("pull", item["evidence_kinds"])
                if status == "CANDIDATE":
                    self.assertEqual([m["matches"][0]["signature"] for m in row["methods"]
                                      if m["status"] == status], [
                        "<org.apache.commons.text.StringSubstitutor: org.apache.commons.text.StringSubstitutor createInterpolator()>"])
                if status == "UNKNOWN":
                    self.assertFalse(row["methods"])


if __name__ == "__main__":
    unittest.main()
