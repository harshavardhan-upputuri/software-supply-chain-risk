"""Runtime overlay cache controls without an application build or JVM."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from .runtime_cache import materialize


class RuntimeCacheTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cache = self.root/"cache"
        self.jdk = self.root/"jdk"/"bin"
        self.jdk.mkdir(parents=True)
        (self.jdk.parent/"release").write_text('JAVA_VERSION="21"')
        self.paths = {key: self.root/key for key in ("b.jar", "a.jar")}
        for key, path in self.paths.items():
            path.write_bytes(key.encode())
        self.calls = []

    def prepare(self, label, helper=b"helper"):
        work = self.root/label
        work.mkdir()
        (work/"RuntimeJar.class").write_bytes(helper)
        jars = {key: work/key for key in self.paths}

        def execute(cmd):
            rows = cmd[-1].read_text().splitlines()
            self.calls.append([Path(line.split("\t")[0]).name for line in rows])
            for row in rows:
                source, target = row.split("\t")
                with ZipFile(target, "x") as z:
                    z.writestr("test.class", Path(source).read_bytes())

        info = materialize(work, self.paths, jars, self.cache, self.jdk, [], execute, lambda: None)
        for key, jar in jars.items():
            with ZipFile(jar) as z:
                self.assertEqual(z.read("test.class"), self.paths[key].read_bytes())
        return info

    def test_partial_corruption_and_isolation(self):
        first = self.prepare("cold")
        self.assertEqual(self.prepare("warm")["hits"], 2)
        (self.root/"warm"/"b.jar").write_bytes(b"modified local copy")
        self.assertEqual(self.prepare("isolated")["hits"], 2)
        (self.cache/(first["keys"][0]+".jar")).write_bytes(b"corrupt")
        self.assertEqual(self.prepare("repair")["hits"], 1)
        (self.cache/(first["keys"][1]+".json")).write_text("{")
        self.assertEqual(self.prepare("receipt")["hits"], 1)
        self.assertEqual(self.prepare("recovered")["hits"], 2)
        self.assertEqual(self.calls, [["b.jar", "a.jar"], ["b.jar"], ["a.jar"]])

    def test_invalidation(self):
        self.prepare("cold")
        self.paths["a.jar"].write_bytes(b"changed")
        self.assertEqual(self.prepare("changed")["misses"], 1)
        self.assertEqual(self.prepare("helper", b"new")["misses"], 2)
        (self.jdk.parent/"release").write_text('JAVA_VERSION="22"')
        self.assertEqual(self.prepare("jdk-change")["misses"], 2)
        with patch.dict("os.environ", JAVA_TOOL_OPTIONS="-Djdk.util.jar.version=11"):
            self.assertEqual(self.prepare("multi")["misses"], 2)
        self.assertEqual(self.prepare("unchanged")["hits"], 2)
