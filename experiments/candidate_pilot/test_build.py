"""Local fixtures for provenance verification. No network or Maven execution."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build
import runner


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.sha = "1" * 40

    def test_extract_pinned_only(self):
        source = self.work/"archive.zip"
        prefix = "example-" + self.sha + "/"
        with zipfile.ZipFile(source, "w") as z:
            z.comment = self.sha.encode()
            z.writestr(prefix + "pom.xml", "original")
        checkout = self.work/"src"
        with self.assertRaises(ValueError):
            build.unpack(source, checkout, self.sha, "0"*64)
        with self.assertRaises(ValueError):
            build.unpack(source, checkout, "2"*40, runner.digest(source))
        build.unpack(source, checkout, self.sha, runner.digest(source))
        self.assertEqual((checkout/"pom.xml").read_text(), "original")
        with self.assertRaises(FileExistsError):
            build.unpack(source, checkout, self.sha, runner.digest(source))
        with zipfile.ZipFile(source, "a") as z:
            z.writestr(prefix+"../outside", "bad")
        with self.assertRaises(ValueError):
            build.unpack(source, self.work/"fresh", self.sha, runner.digest(source))

    def test_runtime_closure(self):
        module, repo = self.work/"src", self.work/"repo"
        classes = module/"target/classes"
        classes.mkdir(parents=True)
        (classes/"App.class").write_bytes(b"app")
        jar = repo/"org/example/lib/1/lib-1.jar"
        jar.parent.mkdir(parents=True)
        with zipfile.ZipFile(jar, "w") as z:
            z.writestr("Lib.class", b"lib")
        tree = module/"target/runtime.txt"
        tree.write_text("org.example:app:jar:1\n+- org.example:lib:jar:1:runtime\n")
        cp = module/"target/runtime.cp"
        cp.write_text(str(jar))
        (module/"pom.xml").write_text("pom")
        (self.work/"build.log").write_text("log")
        (self.work/"release").write_text("jdk")
        record = dict(status="BUILT", exit_code=0, pom_sha256=runner.digest(module/"pom.xml"),
                      log_sha256=runner.digest(self.work/"build.log"), jdk=runner.digest(self.work/"release"))
        build.verify_build(record, module, repo)
        def issues():
            own, paths, _ = runner.runtime(tree, module, [repo], None)
            hashes = {g: runner.fingerprint(p) for g, p in paths.items()}
            return runner.build_issues(record, self.work, module, own, paths, hashes, self.work/"bin")
        self.assertFalse(issues())
        record["exit_code"] = 1
        self.assertTrue(issues())
        record["exit_code"] = 0
        (classes/"App.class").write_bytes(b"changed")
        self.assertTrue(issues())
        cp.write_text(str(self.work/"external.jar"))
        with self.assertRaises(ValueError):
            build.verify_build({}, module, repo)
        cp.write_text(str(jar))
        reactor = module/"lib/target"
        reactor.mkdir(parents=True)
        (reactor/"runtime.txt").write_text("org.example:lib:jar:1\n")
        assembled = reactor/"custom-final-name.jar"
        shutil.copyfile(jar, assembled)
        cp.write_text(str(assembled))
        build.verify_build(record, module, repo)
        self.assertEqual(record["runtime_order"], ["org.example:lib:1"])
        self.assertFalse(issues())
        assembled.write_bytes(b"different")
        self.assertTrue(issues())
        with self.assertRaises(ValueError):
            build.verify_build({}, module, repo)
        cp.write_text(str(jar))
        jar.unlink()
        with self.assertRaises(ValueError):
            build.verify_build({}, module, repo)

    def test_wrapper_pin(self):
        checkout = self.work/"src"
        wrapper = checkout/".mvn/wrapper"
        wrapper.mkdir(parents=True)
        props = wrapper/"maven-wrapper.properties"
        props.write_text("distributionUrl=https://example.invalid/maven.zip\n"
                         "distributionSha256Sum=" + "a"*64 + "\n")
        fake = self.work/"download"
        fake.write_bytes(b"bad archive")
        with patch.object(build.urllib.request, "urlopen", return_value=fake.open("rb")):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                build.maven_launcher(checkout, {})
        self.assertFalse((self.work/"maven").exists())

    def test_full_tree_requires_exact_runtime_membership(self):
        module = self.work/"src"
        target = module/"target"
        target.mkdir(parents=True)
        repo = self.work/"repo"
        tree = target/"runtime.txt"
        tree.write_text("org.example:dist:pom:1\n"
                        "+- org.example:tools:jar:1:provided\n"
                        "|  \\- org.example:common:jar:1:compile\n"
                        "+- org.example:tests:test-jar:tests:1:test\n"
                        "\\- org.example:impl:jar:1:runtime\n")
        entries = []
        for artifact in ("impl", "common"):
            jar = repo/f"org/example/{artifact}/1/{artifact}-1.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as z:
                z.writestr(artifact+".class", b"fixture")
            entries.append(str(jar))
        cp = target/"runtime.cp"
        cp.write_text(os.pathsep.join(entries))
        record = {}
        build.verify_build(record, module, repo)
        self.assertEqual(record["runtime_order"], ["org.example:impl:1", "org.example:common:1"])
        for mismatch in (entries[:1], entries + entries[:1], entries + [str(self.work/"other.jar")]):
            cp.write_text(os.pathsep.join(mismatch))
            with self.assertRaises(ValueError):
                build.verify_build({}, module, repo)

    def test_checkout_settings_preserve_source(self):
        checkout = self.work/"src"
        checkout.mkdir()
        src = checkout/"example"
        src.write_bytes(b"one\ntwo\r\n")
        before = runner.digest(src)
        self.assertEqual(build.configure_checkout(checkout), runner.digest(checkout/".git/config"))
        self.assertEqual(runner.digest(src), before)
        with self.assertRaises(ValueError):
            build.configure_checkout(checkout)

    def test_runtime_jar(self):
        jdk = Path(os.environ["JAVA_HOME"])/"bin"
        subprocess.run([jdk/"javac", "-d", self.work, runner.HERE/"RuntimeJar.java"], check=True)
        paths = {}
        for tag in ("true", "false"):
            paths[tag] = self.work/(tag+".jar")
            with zipfile.ZipFile(paths[tag], "w") as z:
                z.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\nMulti-Release: {tag}\n\n")
                z.writestr("Example.class", b"base")
                z.writestr("META-INF/versions/17/Example.class", b"17")
                z.writestr("META-INF/versions/99/Example.class", b"future")
        views = runner.runtime_jars(self.work, jdk, paths, list(paths))
        for tag, expected in [("true", b"17"), ("false", b"base")]:
            with zipfile.ZipFile(views[tag]) as z:
                self.assertEqual(z.namelist(), ["Example.class"])
                self.assertEqual(z.read("Example.class"), expected)
