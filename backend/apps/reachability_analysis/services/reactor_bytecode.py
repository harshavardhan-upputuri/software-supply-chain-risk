"""Isolated JVM graphs for resolved Maven reactor consumers."""
from collections import defaultdict
import hashlib
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from .dependency_bytecode import DependencyGraph


class ReactorGraph:
    def __init__(self):
        self.graphs = {}
        self.coverage = {}
        self.digests = {}
        self.gaps = set()
        self.status = "MODULE_CLASSPATH_UNRESOLVED"

    @classmethod
    def build(cls, sources, resolution, resolver, source_graph, file_info=None, *,
              compiled_dirs=None, java_target=None, progress=None, sink_symbols=()):
        result = cls()
        if compiled_dirs is not None:
            from .bytecode_index import compiled_reactor
            try:
                return compiled_reactor(result, resolution, resolver, source_graph,
                                        compiled_dirs, java_target, progress, sink_symbols)
            except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
                failures = result.coverage
                result = cls()
                result.coverage = failures
                result.gaps.add(str(exc))
                return result
        modules = {m["source_pom"]: m for m in getattr(resolution, "modules", [])}
        trees = getattr(resolution, "module_trees", {})
        owners = defaultdict(list)
        units = defaultdict(dict)
        for pom, module in modules.items():
            owners[module["module"]].append(pom)
        prefixes = sorted(((p[:-7], p) for p in modules), reverse=True)
        for file, code in sources.items():
            name = file.replace("\\", "/")
            if file_info is not None:
                info = file_info.get(name, {})
                if info.get("category") not in ("PRODUCTION_MAIN", "PRODUCTION_GENERATED"):
                    result.gaps.add("Unconfirmed source root: " + name)
                    continue
                pom = info.get("pom")
            else:
                pom = next((p for prefix, p in prefixes if name.startswith(prefix)), None)
            if pom and name.endswith(".java"):
                units[pom][file] = code

        outputs = {}
        def compile_module(pom):
            if pom in result.coverage:
                return
            module = modules[pom]
            gav = module["module"]
            report = result.coverage[pom] = dict(status="BLOCKED", sources=len(units[pom]))
            if not units[pom] or module["packaging"] not in ("jar", "bundle"):
                report["status"] = "NO_SOURCES" if not units[pom] else "UNSUPPORTED_PACKAGING"
                return
            if pom not in trees or len(owners[gav]) != 1 or resolver is None:
                report["status"] = "UNRESOLVED_TREE"
                return

            mappings, missing, blocked = {}, set(), set()
            paths = {}
            for node in trees[pom]["nodes"]:
                scope = node["scope"]
                if scope == "test" or node["dep_type"] == "pom":
                    continue
                g, a, v = (node[k] for k in ("group_id", "artifact_id", "version"))
                classifier = node.get("classifier") or ""
                dep = f"{g}:{a}:{v}"
                key = dep + (":" + classifier if classifier else "")
                if (scope not in ("compile", "runtime", "provided")
                        or node["dep_type"] not in ("jar", "bundle")
                        or any(not re.fullmatch(r"[\w+-][\w.+-]*", part)
                               for part in [g, a, v] + ([classifier] if classifier else []))):
                    blocked.add(key)
                    continue
                if dep in owners:
                    if classifier or len(owners[dep]) != 1:
                        blocked.add(key)
                        continue
                    sibling = owners[dep][0]
                    compile_module(sibling)
                    jar = outputs.get(sibling)
                    if not jar:
                        blocked.add(key)
                        continue
                else:
                    jar = resolver._locate_local_jar(g, a, v, classifier=classifier)
                    if not jar:
                        missing.add(key)
                        continue
                paths[key] = (jar, scope)
            report.update(available=len(paths), missing=sorted(missing), blocked=sorted(blocked))
            if missing or blocked:
                return
            for key, (jar, scope) in paths.items():
                try:
                    with jar.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                except OSError:
                    missing.add(key)
                    continue
                mappings[key] = SimpleNamespace(jar_path=jar, jar_sha256=digest, scope=scope)
            if missing:
                report["missing"] = sorted(missing)
                return

            entries = [k for k in source_graph.entry_points
                       if source_graph.nodes[k].file_path in units[pom]]
            view = SimpleNamespace(entry_points=entries, nodes=source_graph.nodes,
                                   file_packages=source_graph.file_packages)
            output = Path(tmp) / f"{len(outputs)}.jar"
            if progress:
                progress(f"Compiling and indexing {pom}")
            graph = DependencyGraph.build(units[pom], mappings, view, output_jar=output,
                                          java_target=java_target or module.get("java_target"))
            report["status"] = graph.status
            if graph.status not in ("INDEXED", "NO_ENTRY") or not output.is_file():
                report["errors"] = sorted(graph.gaps)[:5]
                if not hasattr(result, "first_failure"):
                    result.first_failure = {"pom": pom, "status": graph.status, "errors": report["errors"]}
                result.gaps.update(f"{pom}: {gap}" for gap in graph.gaps)
                return
            outputs[pom] = output
            result.graphs[pom] = (gav, graph)
            result.digests.update(graph.digests)
            report.update(classes=sum(o == "app" for o in graph.owners.values()),
                          edges=sum(map(len, graph.edges.values())),
                          entries=sum(parent is None for parent in graph.parents.values()))
            result.gaps.update(f"{pom}: {gap}" for gap in graph.gaps)

        with TemporaryDirectory(prefix="ssc_reactor_") as tmp:
            for pom in sorted(modules):
                compile_module(pom)
        for pom, report in result.coverage.items():
            if report["status"] not in ("NO_SOURCES", "INDEXED", "NO_ENTRY"):
                result.gaps.add(f"{pom}: {report['status']}")
        if result.graphs:
            result.status = "PARTIAL" if result.gaps else "MODULES_INDEXED"
        return result

    def targets(self, ga, symbols, version, classifier=""):
        if not version:
            return set()
        return {(pom, method) for pom, (_, graph) in self.graphs.items()
                for key in graph.digests if ":".join(key.split(":")[:2]).lower() == ga
                and key.split(":")[2:] == [version] + ([classifier] if classifier else [])
                for method in graph.targets(key, symbols)}

    def path(self, targets):
        for pom, (gav, graph) in self.graphs.items():
            hops = graph.path({m for p, m in targets if p == pom})
            if hops:
                for hop in hops:
                    key = gav if hop["artifact"] == "app" else hop["artifact"]
                    g, a, v, *classifier = key.split(":")
                    hop.update(module_pom=pom, artifact=f"{g}:{a}", version=v,
                               classifier="".join(classifier))
                return hops
        return []

    def has_duplicate_for(self, ga):
        return any(graph.has_duplicate_for(key) for _, graph in self.graphs.values()
                   for key in graph.digests if key.lower().startswith(ga + ":"))

    def excludes(self, targets, artifacts):
        # A complete consumer graph cannot exclude paths from other modules.
        return False
