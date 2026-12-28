"""Independent classpath controls. No compiler or SootUp execution."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from .analysis_classpath import prepare


def write(path, entries):
    with ZipFile(path, "x") as jar:
        for name, content in entries.items():
            jar.writestr(name, content)


def contents(path):
    with ZipFile(path) as jar:
        return {name: jar.read(name) for name in jar.namelist()}


class ClasspathControls(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def project(self, entries, originals=None):
        paths, rows = {}, []
        for i, classes in enumerate(entries):
            gav = f"fixture:jar{i}:1"
            src = paths[gav] = self.work/f"jar{i}.jar"
            write(src, originals[i] if originals else classes)
            runtime = self.work/f"runtime-{i}.jar"
            write(runtime, classes)
            rows.append(f"{gav}\t{runtime}\n")
        locations = self.work/"locations.tsv"
        locations.write_text("".join(rows), encoding="utf8")
        self.metrics = prepare(self.work, paths, lambda: None)
        self.assertEqual(locations.read_text(encoding="utf8"), "".join(rows))
        for i, expected in enumerate(entries):
            self.assertEqual(contents(self.work/f"runtime-{i}.jar"), expected)
        projected = (self.work/"analysis-locations.tsv").read_text(encoding="utf8").splitlines()
        self.assertEqual([line.split("\t")[0] for line in projected], list(paths))
        result = [contents(line.split("\t")[1]) for line in projected]
        # Compare the first definition for every class independently of the index.
        def first(jars):
            return {k: v for jar in reversed(jars) for k, v in jar.items()}
        self.assertEqual(first(entries), first(result))
        return result

    def test_repeated_exclusive_conflicting_and_empty(self):
        before = [{"A.class": b"a", "B.class": b"b"},
                  {"A.class": b"a", "B.class": b"b", "C.class": b"c"},
                  {"B.class": b"other", "C.class": b"c", "D.class": b"d"},
                  {"A.class": b"a"}]
        self.assertEqual(self.project(before), [
            before[0], {"B.class": b"b", "C.class": b"c"},
            {"B.class": b"other", "D.class": b"d"}, {}])
        self.assertEqual(self.metrics["removed"], 3)

    def test_multi_release_uses_selected_entries(self):
        base = {"A.class": b"old", "B.class": b"old"}
        packaged = {**base, "META-INF/versions/9/A.class": b"new",
                    "META-INF/versions/9/B.class": b"new"}
        selected = {"A.class": b"new", "B.class": b"new"}
        other = {"A.class": b"new", "B.class": b"old"}
        self.assertEqual(self.project([selected, other], [packaged, other]),
                         [selected, {"B.class": b"old"}])

    def test_missing_definition_prevents_elision(self):
        a = {"A.class": b"a"}
        self.assertEqual(self.project([{}, a, a], [a, a, a]), [{}, a, a])
        self.assertEqual(self.metrics["classes"]["UNRESOLVED"], 1)
