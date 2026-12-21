"""Per-run index for precompiled Maven modules. Never load or execute project classes."""
from collections import defaultdict
from contextlib import ExitStack
import hashlib
import logging
import mmap
from pathlib import Path
from types import SimpleNamespace
import re
import subprocess
from tempfile import TemporaryDirectory
import time

from .dependency_bytecode import DependencyGraph, java_tool, _helper, _compiler_lock

logger = logging.getLogger(__name__)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_artifacts(paths, feature, root):
    """Read a batch once with the same classfile inspector used during compilation."""
    java, javac = java_tool("java"), java_tool("javac")
    if not java or not javac:
        raise ValueError("JDK 24+ required")
    with _compiler_lock:
        helper = _helper(javac, java, Path(javac).stat().st_mtime_ns,
                         Path(__file__).with_name("DependencyEdges.java").read_bytes())
    (root / "jars.txt").write_text("\n".join(str(p.resolve()) for p in paths), encoding="utf8")
    (root / "scopes.txt").write_text("compile\n" * len(paths), encoding="utf8")
    run = subprocess.run([java, "-Xmx512m", "-Dstdout.encoding=UTF-8", "-cp", helper.name,
                          "DependencyEdges", str(feature), "--index"], cwd=root,
                         capture_output=True, encoding="utf8", errors="replace", timeout=900)
    if run.returncode or run.stdout.strip() != "END":
        raise ValueError(run.stderr[-1000:] or "Incomplete JVM index")
    return [root / f"{i}.rows" for i in range(len(paths))]


class ArtifactIndex:
    """Keep the hierarchy resident and fault in JVM method bodies by descriptor."""

    def __init__(self, rows, stack):
        self.data = {}
        self.classes = {}
        for key, path in rows.items():
            offsets = self.classes[key] = {}
            if not path.stat().st_size:
                continue  # resource-only or native JAR
            with path.open("rb") as stream:
                data = stack.enter_context(mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ))
            self.data[key] = data
            start = 0
            while start < len(data):
                end = data.find(b"\nC\t", start)
                end = len(data) if end == -1 else end + 1
                header = data.find(b"\n", start)
                kind, owner, _, rest = data[start:header].decode().split("\t", 3)
                if kind != "C" or owner in offsets:
                    raise ValueError(f"Invalid indexed class {owner} in {key}")
                offsets[owner] = (rest, header + 1, end)
                start = end

    def records(self, app, dependencies):
        for i, key in enumerate(dependencies):
            for owner, (rest, _, _) in self.classes[key].items():
                yield f"C\t{owner}\t{i}\t{rest}"
        for owner, (rest, start, end) in self.classes[app].items():
            yield f"C\t{owner}\tapp\t{rest}"
            yield from self.data[app][start:end].decode().splitlines()

    def methods(self, key, owner):
        _, start, end = self.classes[key][owner]
        for line in self.data[key][start:end].split(b"\n"):
            if line.startswith(b"M\t"):
                _, method, flags = line.split(b"\t")
                yield method.decode(), int(flags)

    def calls(self, key, method):
        data = self.data[key]
        _, start, end = self.classes[key][method.split("#", 1)[0]]
        pos = data.find(b"M\t" + method.encode() + b"\t", start, end)
        if pos < start:
            raise ValueError(f"Missing method {method}")
        stop = data.find(b"\nM\t", pos, end)
        for line in data[pos:end if stop < 0 else stop].decode().splitlines()[1:]:
            if line.startswith("E\t"):
                yield line.split("\t")[2:]
            elif line.startswith("D\t"):
                yield None

    def link(self, app, deps, source_graph):
        graph = DependencyGraph()
        if not self.classes[app]:
            raise ValueError(f"No compiled bytecode for {app}")
        graph._link(self.records(app, deps), deps, source_graph, self)
        return graph


def compiled_reactor(result, resolution, resolver, source_graph, directories, java_target, progress,
                     sink_symbols=()):
    """Only accept caller-attested build outputs. Never discover target/ in a source upload."""
    requested = set()
    for symbol in sink_symbols:
        owner = symbol.partition("(")[0].replace("#", ".").rpartition(".")[0]
        if owner:
            requested.add(owner.replace(".", "/"))
    modules = {m["source_pom"]: m for m in resolution.modules}
    reactor = {m["module"]: p for p, m in modules.items()}
    if len(reactor) != len(modules):
        raise ValueError("Ambiguous reactor coordinates")
    groups = defaultdict(dict)
    paths = {}
    for pom, directory in directories.items():
        module = modules[pom]
        app = module["module"]
        paths[app] = Path(directory)
        feature = java_target or module.get("java_target")
        if not feature or pom not in resolution.module_trees or not paths[app].is_dir():
            raise ValueError(f"Missing target runtime, dependency tree or output for {pom}")
        deps = []
        for node in resolution.module_trees[pom]["nodes"]:
            if node["scope"] == "test" or node["dep_type"] == "pom":
                continue
            g, a, v = (node[k] for k in ("group_id", "artifact_id", "version"))
            classifier = node.get("classifier") or ""
            key = f"{g}:{a}:{v}"
            if node["dep_type"] == "tar.gz" and key in reactor:
                continue  # Native distribution, never part of the JVM classpath.
            if (node["dep_type"] not in ("jar", "bundle") or
                    node["scope"] not in ("compile", "provided", "runtime") or
                    any(not re.fullmatch(r"[\w+-][\w.+-]*", x)
                        for x in [g, a, v] + ([classifier] if classifier else []))):
                raise ValueError(f"Unsupported classpath entry {key}")
            if key in reactor:
                if classifier or reactor[key] not in directories:
                    raise ValueError(f"Missing reactor output {key}")
            else:
                key += ":" + classifier if classifier else ""
                if key not in paths:
                    path = resolver._locate_local_jar(g, a, v, classifier=classifier)
                    if not path:
                        raise ValueError(f"Missing JAR {key}")
                    paths[key] = path
            if node["scope"] != "provided" and key not in deps:
                deps.append(key)
        groups[int(feature)][pom] = (app, deps)

    for feature, plans in groups.items():
        keys = sorted({key for app, deps in plans.values() for key in [app, *deps]})
        with ExitStack() as stack:
            start = time.monotonic()
            if progress:
                progress(f"Reading {len(keys)} artifacts for Java {feature}")
            root = Path(stack.enter_context(TemporaryDirectory(prefix="ssc_index_")))
            hashes = {k: digest(paths[k]) for k in keys if k not in reactor}
            rows = read_artifacts([paths[k] for k in keys], feature, root)
            if any(digest(paths[k]) != sha for k, sha in hashes.items()):
                raise ValueError("JAR changed during indexing")
            result.digests.update(hashes)
            index = ArtifactIndex(dict(zip(keys, rows)), stack)
            if progress:
                progress(f"Indexed {len(keys)} artifacts in {time.monotonic()-start:.2f}s")
            for pom, (app, deps) in plans.items():
                start = time.monotonic()
                if progress:
                    progress(f"Linking {pom}")
                entries = [k for k in source_graph.entry_points if
                           source_graph.nodes[k].file_path.startswith(pom[:-7]) and
                           not any(other != pom and other.startswith(pom[:-7]) and
                                   source_graph.nodes[k].file_path.startswith(other[:-7]) for other in modules)]
                view = SimpleNamespace(entry_points=entries, nodes=source_graph.nodes,
                                       file_packages=source_graph.file_packages)
                graph = index.link(app, deps, view)
                # A requested declaration is distinct from a reachable method.
                # Retain every overload, including methods that BFS never visited.
                declarations = set()
                for owner, origin in graph.owners.items():
                    if origin not in hashes or owner in graph.duplicate_classes:
                        continue
                    if owner in requested or owner.rsplit("/", 1)[-1] in requested:
                        for method, flags in index.methods(origin, owner):
                            name = method.partition("(")[0]
                            declarations.add(name)
                            graph.by_name[name].add(method)
                graph.digests = {k: hashes[k] for k in deps if k in hashes}
                if graph.duplicate_classes:
                    graph.status = "AMBIGUOUS_OWNERSHIP"
                    result.gaps.add(f"{pom}: ambiguous class ownership")
                external = sum(graph.owners[callee.split("#", 1)[0]] in hashes
                               for caller, edges in graph.edges.items()
                               if graph.owners[caller.split("#", 1)[0]] == "app"
                               for callee in edges)
                result.coverage[pom] = dict(status=graph.status, java_target=feature,
                    classes=len(index.classes[app]), available=len(deps),
                    edges=sum(map(len, graph.edges.values())), external_edges=external,
                    duplicate_classes=len(graph.duplicate_classes), gaps=len(graph.gaps),
                    seconds=round(time.monotonic()-start, 3))
                if graph.gaps:
                    result.gaps.add(f"{pom}: {len(graph.gaps)} unresolved JVM sites")
                # Keep only path evidence after linking. Preserve every overload
                # of a visited name, including unreachable overloads.
                graph.bases.clear()
                graph.methods.clear()
                graph.by_name = {name: choices for name, choices in graph.by_name.items()
                                 if name in declarations or any(m in graph.parents for m in choices)}
                linked = graph.edges
                graph.edges = {parent: {} for parent in graph.parents.values() if parent}
                for child, parent in graph.parents.items():
                    if parent:
                        graph.edges[parent][child] = linked[parent][child]
                del linked
                result.graphs[pom] = (app, graph)
                if progress:
                    progress(f"Linked {pom} in {time.monotonic()-start:.2f}s")
    result.status = "PARTIAL" if result.gaps else "MODULES_INDEXED"
    return result
