"""Controlled fixtures only. No benchmark inputs, downloads or Maven builds."""
import json
import gzip
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import runner as r

APP = "demo:app:1"
DEP = "demo:lib:1"
ROOT = "<demo.App: void main(java.lang.String[])>"
SINK = "<demo.Lib: void hit()>"
MID = "<demo.Bridge: void forward()>"


class Rules(unittest.TestCase):
    def test_hierarchy_union(self):
        lines = ("A\tone\t123\tBase\nA\ttwo\t456\tAlternate\nChild\tone\t789\tA\tInterface\n"
                 "Sibling\tone\tabc\tBase\nOther\tone\tdef\tUnrelated\n")
        _, _, same, affected, dispatch = r.evidence.definitions(lines)
        self.assertFalse(same)
        self.assertEqual(affected, {"A": "A", "Child": "A"})
        self.assertEqual(set(dispatch), {"A", "Child", "Base", "Alternate", "Interface"})
        with self.assertRaises(ValueError):
            r.evidence.definitions(lines + "A\tone\t123\n")

    def test_sampling(self):
        pool = [str(i) for i in range(100)]
        self.assertEqual(r.select(pool, None, "a"), sorted(pool))
        sample = r.select(pool, 5, "a")
        self.assertEqual(sample, r.select(pool[::-1], 5, "a"))
        self.assertNotEqual(sample, r.select(pool, 5, "b"))
        self.assertNotEqual(sample, sorted(pool)[:5])

    def test_failed_engine_cannot_promote_diagnostic_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            def emit(cmd, **kwargs):
                if cmd[-1] != "diagnostic":
                    raise subprocess.CalledProcessError(1, cmd)
                r.table(work, "analysis.tsv", [("CHA", ROOT, 1, 0, 0, 1, 0),
                        ("COMMON", ROOT, SINK, ""),
                        ("RESULT", ROOT, DEP, SINK, "NO_PATH_FOUND", "", "", "true")])
            with patch.object(r.subprocess, "run", side_effect=emit):
                result, = r.evaluate(work, ["engine", "preflight"], [(APP, ROOT, "main")],
                                     {(DEP, SINK): []}, [], {"demo.App": [APP], "demo.Lib": [DEP]})
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["reason"], "CalledProcessError")

    def test_scope_and_confirmation(self):
        row = candidate()
        self.assertEqual(r.candidates([row], "app 1")[0][DEP, SINK], ["UNCONFIRMED_DIFF_ONLY"])
        for key in ("resolution_status", "maven_resolution_completeness", "method_existence_status",
                    "osv_affected_status", "owner_artifact"):
            self.assertFalse(r.candidates([{**row, key: None}], "app 1")[0])
        row["modules"][0]["scope"] = "TEST"
        self.assertFalse(r.candidates([row], "app 1")[0])

    def test_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            path = " -> ".join([ROOT, MID, SINK])

            def check(issues=(), missing=0, middle=(DEP,), owner=DEP, common=path,
                      status="CANDIDATE_REACHABLE", route=path):
                owners = {"demo.App": [APP], "demo.Lib": [DEP], "demo.Bridge": list(middle)}
                def emit(*args, **kwargs):
                    r.table(work, "analysis.tsv", [
                        ("CHA", ROOT, 3, 2, missing, 3, 0),
                        ("COMMON", ROOT, SINK, common),
                        ("RESULT", ROOT, owner, SINK, status, route, route, "true")])
                with patch.object(r.subprocess, "run", side_effect=emit):
                    result, = r.evaluate(work, [], [(APP, ROOT, "main")],
                                         {(owner, SINK): []}, issues, owners)
                return result["status"]

            self.assertEqual(check(), "CANDIDATE_REACHABLE")
            for args in [dict(issues=["missing"]), dict(missing=1), dict(middle=()),
                         dict(middle=(APP, DEP)), dict(owner=APP), dict(common=""),
                         dict(common=ROOT), dict(route="")]:
                self.assertEqual(check(**args), "UNVERIFIED")
            miss = dict(status="NO_PATH_FOUND", common="", route="")
            self.assertEqual(check(**miss), "NO_PATH_FOUND")
            self.assertEqual(check(**miss, missing=1), "UNVERIFIED")
            self.assertEqual(check(**miss, issues=["omitted"]), "UNVERIFIED")

    def test_missing_and_unsupported(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "tree"
            tree.write_text("demo:app:pom:1\n+- demo:lib:jar:1:compile\n"
                            "+- demo:extra:war:1:runtime\n+- demo:tests:jar:1:test\n")
            _, paths, gaps = r.runtime(tree, Path(tmp), [], None)
            self.assertFalse(paths)
            self.assertEqual(len(gaps), 2)
            self.assertIn(DEP, gaps)

    def test_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            file = folder / "App.class"
            file.write_bytes(b"old")
            manifest = dict(revision="rev", source_sha256="src", tree_sha256="tree",
                            artifacts={APP: r.fingerprint(folder)})
            def issues():
                return r.check_inputs({APP: folder}, {APP: r.fingerprint(folder)}, manifest,
                                      "rev", "src", "tree", False)
            self.assertFalse(issues())
            file.write_bytes(b"new")
            self.assertTrue(issues())
            file.write_bytes(b"old")
            manifest["revision"] = "other"
            self.assertTrue(issues())

    def test_conflicting_metadata_overrides_matching_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar = Path(tmp)/"lib-1.jar"
            with zipfile.ZipFile(jar, "w") as z:
                z.writestr("META-INF/maven/demo/lib/pom.properties",
                           "groupId=demo\nartifactId=lib\nversion=2\n")
            hashes = {DEP: r.digest(jar)}
            record = dict(revision="r", source_sha256="s", tree_sha256="t", artifacts=hashes)
            issues = r.check_inputs({DEP: jar}, hashes, record, "r", "s", "t", False)
            self.assertEqual(issues, [f"{DEP}: conflicting Maven metadata"])

    def test_unsupported_scope_and_duplicate_coordinates(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp)
            tree = module/"runtime.txt"
            tree.write_text("demo:app:jar:1\n+- demo:lib:jar:1:system\n"
                            "+- demo:app:jar:1:runtime\n")
            classes = module/"target/classes"
            classes.mkdir(parents=True)
            (classes/"App.class").write_bytes(b"fixture")
            _, _, gaps = r.runtime(tree, module, [], None)
            self.assertEqual(len(gaps), 2)
            self.assertIn("duplicate coordinate: " + APP, gaps)


def candidate():
    return dict(task_id="case", owner_artifact=DEP, soot_signature=SINK,
                resolution_status="VERIFIED", maven_resolution_completeness="COMPLETE",
                method_existence_status="JAR_VERIFIED", osv_affected_status="AFFECTED",
                vulnerability_confirmation_status="UNCONFIRMED_DIFF_ONLY",
                modules=[dict(module="app 1", scope="COMPILE")])


class CompiledFixture(unittest.TestCase):
    def test_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base/"app/src/main/java/demo"
            src.mkdir(parents=True)
            classes = base/"app/target/classes"
            classes.mkdir(parents=True)
            pom = base/"app/pom.xml"
            pom.write_text("<project><groupId>demo</groupId><artifactId>app</artifactId>"
                           "<version>1</version></project>")
            app = src/"App.java"
            app.write_text("""package demo;
public class App {
    public static void main(String[] args) { Bridge.forward(); }
    /** Documented factory. */
    public static void api() {
        try {
            Lib.hit();
        } finally {}
    }
    public static void undocumented() { Lib.hit(); }
    public interface Action { void perform(); }
    /** Calls an interface that one variant implements. */
    public static void via(Action a) { a.perform(); }
    /** Includes both a JDK call and string-concat bootstrap. */
    public static String concat(String s) { return "length=" + s.length(); }
}
class Bridge { static void forward() { Lib.hit(); } }
""")
            lib = base/"Lib.java"
            lib.write_text("""package demo;
public class Lib {
    public static void main(String[] args) { hit(); }
    public static void hit() {}
    public static void miss() {}
}
""")
            servlet = base/"HttpServlet.java"
            servlet.write_text("""package javax.servlet.http;
public class HttpServlet {
    protected void doGet(HttpServletRequest r, HttpServletResponse s) {}
}
class HttpServletRequest {}
class HttpServletResponse {}
class Handler extends HttpServlet {
    protected void doGet(HttpServletRequest r, HttpServletResponse s) { demo.Lib.hit(); }
}
""")
            subprocess.run([Path(os.environ["JAVA_HOME"])/"bin/javac", "-g", "--release", "17",
                            "-proc:none", "-d", classes, app, lib, servlet], check=True)
            jar = base/"repo/demo/lib/1/lib-1.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as z:
                for f in classes.rglob("*.class"):
                    if f.stem not in ("App", "Bridge"):
                        z.write(f, f.relative_to(classes))
                        f.unlink()
            sha = "a"*40
            archive = base/"fixture.zip"
            prefix = "fixture-" + sha + "/"
            with zipfile.ZipFile(archive, "w") as z:
                z.comment = sha.encode()
                z.write(pom, prefix+"app/pom.xml")
                z.write(app, prefix+"app/src/main/java/demo/App.java")
                z.writestr(prefix+"bin/start", "exec java demo.App\nexec java demo.Lib\n")
            tree = base/"app/target/runtime.txt"
            tree.write_text("demo:app:jar:1\n+- demo:lib:jar:1:compile\n")
            tasks = base/"tasks"
            tasks.write_text(json.dumps(dict(task_id="case", commit_sha=sha,
                                             repo_url="https://github.com/unit/fixture")))
            record = base/"record"
            export = base/"export"
            output = base/"out"
            def run(rows, *flags):
                record.write_text(json.dumps(dict(revision=sha, source_sha256=r.digest(archive),
                    tree_sha256=r.digest(tree), artifacts={APP: r.fingerprint(classes), DEP: r.digest(jar)})))
                export.write_text(json.dumps(dict(candidates=rows)))
                with patch.object(sys, "argv", ["runner", str(archive), "app", "--checkout", str(base),
                        "--repo", str(base/"repo"), "--tasks", str(tasks), "--export", str(export),
                        "--build-record", str(record), "--output", str(output), *flags]):
                    r.main()
                return json.loads(output.read_text())

            report = run([candidate(), dict(candidate(), soot_signature="<demo.Lib: void miss()>")])
            self.assertFalse(report["issues"])
            data = report["tasks"]["case"]
            self.assertEqual(data["application"]["roots"], [ROOT])
            self.assertEqual(data["dependency"]["roots"], ["<demo.Lib: void main(java.lang.String[])>"])
            api = "<demo.App: void api()>"
            concat = "<demo.App: java.lang.String concat(java.lang.String)>"
            via = "<demo.App: void via(demo.App$Action)>"
            self.assertEqual(set(data["library"]["roots"]), {api, concat, via})
            causes = data["library"]["diagnostics"][concat]["causes"]
            self.assertIn("PLATFORM_CLASS", causes)
            self.assertIn("INVOKEDYNAMIC", causes)
            audit = output.with_suffix(".findings.tsv.gz")
            self.assertEqual(report["findings"]["sha256"], r.digest(audit))
            with gzip.open(audit, "rt") as stream:
                self.assertIn("java.lang.String: int length()", stream.read())
            self.assertEqual(len(data["callback"]["roots"]), 1)
            positive, negative = data["application"]["results"]
            self.assertEqual(positive["common"], [ROOT, MID, SINK])
            self.assertEqual(positive["status"], "CANDIDATE_REACHABLE")
            self.assertEqual(negative["status"], "NO_PATH_FOUND")
            other = run([dict(candidate(), owner_artifact="demo:other:1")])
            self.assertEqual(report["selected"], other["selected"])
            self.assertEqual(other["tasks"]["case"]["application"]["results"][0]["status"], "UNVERIFIED")
            with zipfile.ZipFile(jar, "a") as z:
                z.write(classes/"demo/Bridge.class", "demo/Bridge.class")
            identical = run([candidate()])
            self.assertEqual(identical["identical_classes"], ["demo.Bridge"])
            hit = identical["tasks"]["case"]["application"]["results"][0]
            self.assertEqual(hit["status"], "CANDIDATE_REACHABLE")
            self.assertEqual(hit["path_owners"][1], [APP, DEP])
            # Binary name stays the same; only the implementation differs.
            replacement = base/"Bridge.java"
            replacement.write_text("package demo; class Bridge implements App.Action { "
                                   "public void perform() {} static void forward() {} }")
            subprocess.run([Path(os.environ["JAVA_HOME"])/"bin/javac", "--release", "17",
                            "-cp", str(classes)+os.pathsep+str(jar), "-d", classes, replacement], check=True)
            conflict = run([candidate()], "--preflight")
            self.assertEqual(conflict["conflicting_classes"], ["demo.Bridge"])
            checked = conflict["tasks"]["case"]
            self.assertEqual(checked["application"]["results"][0]["status"], "UNVERIFIED")
            self.assertIn("AMBIGUOUS_CLASS", checked["application"]["diagnostics"][ROOT]["causes"])
            verdicts = {x["root"]: x["status"] for x in checked["library"]["results"]}
            self.assertEqual(verdicts[api], "CANDIDATE_REACHABLE")
            self.assertEqual(verdicts[via], "UNVERIFIED")
            self.assertEqual(verdicts[concat], "UNVERIFIED")
            self.assertEqual(checked["library"]["diagnostics"][concat]["cha_skipped"],
                             "unresolved ASM evidence")
            self.assertIn("AMBIGUOUS_DISPATCH", checked["library"]["diagnostics"][via]["causes"])
