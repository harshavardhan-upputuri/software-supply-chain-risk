"""Acquisition regressions using only temporary repositories."""
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from . import acquire as ac


class AcquisitionTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        override = patch.object(ac, "ROOT", self.root)
        override.start()
        self.addCleanup(override.stop)
        self.gav = ("example", "tool", "1")
        self.folder = self.root.joinpath("applications", *self.gav)

    @staticmethod
    def fixture(stage, repo, gav, offline):
        repo.mkdir(exist_ok=True)
        for name in ("tool-1.jar", "tool-1-sources.jar"):
            with ZipFile(stage/name, "w") as jar:
                jar.writestr("file", b"fixture")
        (stage/"tool-1.pom").write_text("<project/>")
        (stage/"dependency-tree.txt").write_text("example:tool:jar:1\n\\- example:tests:jar:1:test\n")
        (stage/"runtime.cp").write_bytes(b"")
        files = [repo/"parent.pom", repo/"import.pom", repo/"tests-1.jar"]
        for path in files:
            path.write_bytes(b"fixture")
            Path(str(path)+".sha1").write_text(hashlib.sha1(path.read_bytes()).hexdigest())
        (stage/"resolved.txt").write_text("\n".join(map(str, files)), encoding="utf8")
        return ""

    def test_full_cache_verification(self):
        with patch.object(ac, "resolve", side_effect=self.fixture) as resolve:
            first = ac.acquire(*self.gav)
            self.assertEqual(first["scopes"], {"test": 1})
            self.assertEqual(first["runtime"], 0)
            self.assertEqual(ac.acquire(*self.gav, offline=True)["status"], "cached")
            for path in (self.root/"repository/import.pom", self.root/"repository/parent.pom",
                         self.root/"repository/tests-1.jar", self.folder/"runtime.cp",
                         self.folder/"tool-1-sources.jar"):
                original = path.read_bytes()
                path.write_bytes(b"corrupt")
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    ac.acquire(*self.gav, offline=True)
                path.write_bytes(original)
            (self.folder/"tool-1.jar").unlink()
            with self.assertRaisesRegex(FileNotFoundError, "tool-1.jar"):
                ac.acquire(*self.gav, offline=True)
            resolve.assert_called_once()

    def test_missing_or_invalid_checksum(self):
        jar = self.root/"broken.jar"
        jar.write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "Missing repository checksum"):
            ac.verify_repository_file(jar, self.root)
        (self.root/"broken.jar.sha1").write_text("wrong")
        with self.assertRaisesRegex(ValueError, "sha1 mismatch"):
            ac.verify_repository_file(jar, self.root)

    def test_csv_continues_after_failure_and_deduplicates(self):
        csv = self.root/"apps.csv"
        csv.write_text("group_id,artifact_id,version\nexample,missing,1\nexample,tool,1\nexample,tool,1\n")

        def download(stage, repo, gav, offline):
            self.assertTrue(offline)
            if gav[1] == "missing":
                raise RuntimeError("Missing sources")
            return self.fixture(stage, repo, gav, offline)

        with patch.object(ac, "resolve", side_effect=download), \
                patch("sys.argv", ["acquire", "--offline", "--csv", str(csv)]), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(ac.main(), 1)
            rows = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual([r["status"] for r in rows], ["failed", "acquired"])
            self.assertIn("Missing sources", rows[0]["error"])
        self.assertFalse((self.root/"applications/example/missing/1/sha256.json").exists())

    def test_pom_aggregator_excluded_from_runtime_cp_but_kept_in_tree(self):
        with TemporaryDirectory() as tmp:
            stage, repo = Path(tmp)/"stage", Path(tmp)/"repo"
            stage.mkdir()
            repo.mkdir()
            for name in ("tool-1.jar", "tool-1-sources.jar"):
                with ZipFile(stage/name, "w") as jar:
                    jar.writestr("file", b"fixture")
            (stage/"tool-1.pom").write_text("<project/>")
            agg_pom = repo/"example/agg/1/agg-1.pom"
            leaf_jar = repo/"example/leaf/1/leaf-1.jar"
            for path in (agg_pom, leaf_jar):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
                Path(str(path)+".sha1").write_text(hashlib.sha1(path.read_bytes()).hexdigest())
            tree = (
                "example:tool:jar:1\n"
                "+- example:agg:pom:1:compile\n"
                "|  \\- example:leaf:jar:1:compile\n"
            )
            (stage/"dependency-tree.txt").write_text(tree, encoding="utf8")
            (stage/"runtime.cp").write_text(str(leaf_jar), encoding="utf8")
            (stage/"resolved.txt").write_text("\n".join([str(agg_pom), str(leaf_jar)]), encoding="utf8")
            outputs = ["tool-1.pom", "tool-1.jar", "tool-1-sources.jar", "runtime.cp", "dependency-tree.txt"]
            entries, counts = ac.inventory(stage, repo, outputs)
            self.assertEqual(counts["scopes"], {"compile": 2})
            self.assertEqual(counts["runtime"], 1)
            self.assertEqual(counts["direct"], 1)
            self.assertEqual(counts["transitive"], 1)
            self.assertEqual(counts["repository_poms"], 1)
            self.assertIn(str(agg_pom), entries)
            self.assertIn(str(leaf_jar), entries)

            # Verify load_graph also accepts the pom node while requiring its transitive jar.
            import os, django
            from django.conf import settings
            if not settings.configured:
                os.environ["DJANGO_SETTINGS_MODULE"] = "maven_central_analysis.research_settings"
                django.setup()
            from . import pipeline as pl
            from apps.vulnerability_analysis.services import pipeline as vp
            from apps.vulnerability_analysis.services.engine import runner
            (stage/"sha256.json").write_text(json.dumps(entries), encoding="utf8")
            nodes, _, paths, _, _ = pl.load_graph(stage, "example:tool:1", repo, vp, runner)
            self.assertIn("example:agg:1", nodes)
            self.assertEqual(nodes["example:agg:1"]["dep_type"], "pom")
            self.assertIn("example:leaf:1", nodes)
            self.assertEqual(list(paths), ["example:tool:1", "example:leaf:1"])
            # Mismatch (missing leaf jar in runtime.cp) must still fail.
            (stage/"runtime.cp").write_text("", encoding="utf8")
            with self.assertRaisesRegex(ValueError, "Runtime classpath and scoped tree disagree"):
                ac.inventory(stage, repo, outputs)

    def test_resolve_artifacts_skips_pom_and_rejects_other_non_jar(self):
        import os, shutil, subprocess
        mvn = shutil.which("mvn.cmd" if os.name == "nt" else "mvn")
        if not mvn:
            self.skipTest("Maven 3.9 not on PATH")
        lib = Path(mvn).resolve().parents[1] / "lib"
        java = Path(os.environ["JAVA_HOME"]) / "bin/java" if os.environ.get("JAVA_HOME") else "java"
        javac = Path(os.environ["JAVA_HOME"]) / "bin/javac" if os.environ.get("JAVA_HOME") else "javac"
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            agg = work/"agg-1.pom"; agg.write_text("<project/>")
            leaf = work/"leaf-1.jar"; leaf.write_bytes(b"jar")
            war = work/"web-1.war"; war.write_bytes(b"war")
            driver = work/"TreeCheck.java"
            driver.write_text(r"""
import java.io.*;
import java.util.*;
import org.eclipse.aether.artifact.*;
import org.eclipse.aether.graph.*;
public class TreeCheck {
    static void check(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }
    public static void main(String[] args) throws Exception {
        var root = new DefaultDependencyNode(new Dependency(new DefaultArtifact("g", "root", "jar", "1"), "compile"));
        var agg = new DefaultDependencyNode(new Dependency(
            new DefaultArtifact("g", "agg", "pom", "1").setFile(new File(args[0])), "compile"));
        var leaf = new DefaultDependencyNode(new Dependency(
            new DefaultArtifact("g", "leaf", "jar", "1").setFile(new File(args[1])), "compile"));
        agg.setChildren(List.of(leaf));
        root.setChildren(List.of(agg));
        var lines = new ArrayList<String>();
        var runtime = new ArrayList<String>();
        ResolveArtifacts.tree(root, "", false, lines, runtime);
        check(lines.size() == 2, "Expected both agg and leaf in tree, got " + lines);
        check(runtime.size() == 1 && runtime.get(0).endsWith("leaf-1.jar"),
            "Expected only leaf-1.jar on runtime classpath, got " + runtime);

        var war = new DefaultDependencyNode(new Dependency(
            new DefaultArtifact("g", "web", "war", "1").setFile(new File(args[2])), "runtime"));
        root.setChildren(List.of(war));
        try {
            ResolveArtifacts.tree(root, "", false, new ArrayList<>(), new ArrayList<>());
            throw new AssertionError("Expected IOException for war runtime artifact");
        } catch (IOException expected) {
            check(expected.getMessage().contains("Unsupported runtime artifact"), expected.getMessage());
        }
    }
}
""", encoding="utf8")
            subprocess.run([javac, "-cp", str(lib/"*"), "-d", str(work), str(ac.SOURCE), str(driver)],
                           check=True, timeout=60)
            subprocess.run([java, "-cp", str(work) + os.pathsep + str(lib/"*"), "TreeCheck",
                            str(agg), str(leaf), str(war)], check=True, timeout=60)


