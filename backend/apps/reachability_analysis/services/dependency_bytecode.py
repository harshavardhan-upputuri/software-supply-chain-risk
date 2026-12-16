"""Bounded, project-local JVM graph. Nodes include owner, method and JVM descriptor."""
from collections import defaultdict, deque
import hashlib
import os
from pathlib import Path
from functools import lru_cache
from threading import Lock
import shutil
import subprocess
import tempfile
import zipfile


def java_tool(name):
    home = os.environ.get("JAVA_HOME")
    if home:
        tool = Path(home) / "bin" / (name + (".exe" if os.name == "nt" else ""))
        if tool.is_file():
            return str(tool)
    return shutil.which(name)


_compiler_lock = Lock()


@lru_cache(maxsize=2)
def _helper(javac, java, release, source):
    """Cache only the trusted reader, never project bytecode or verdicts."""
    directory = tempfile.TemporaryDirectory(prefix="ssc_reader_", ignore_cleanup_errors=True)
    helper = Path(directory.name) / "DependencyEdges.java"
    helper.write_bytes(source)
    subprocess.run([javac, "-proc:none", "-encoding", "UTF-8", str(helper)], cwd=directory.name,
                   capture_output=True, timeout=30, check=True)
    return directory


def _params(args):
    primitives = dict(byte="B", char="C", double="D", float="F", int="I",
                      long="J", short="S", boolean="Z")
    result = ""
    for arg in args.split(",") if args.strip() else []:
        t = arg.strip().replace("...", "[]")
        while t.endswith("[]"):
            result += "["
            t = t[:-2]
        if t in {"String", "Object", "Integer", "Long", "Boolean", "Class"}:
            t = "java.lang." + t
        result += primitives.get(t, "L" + t.replace(".", "/") + ";")
    return "(" + result + ")"


class DependencyGraph:
    def __init__(self):
        self.owners = {}
        self.bases = {}
        self.methods = {}
        self.by_name = defaultdict(set)
        self.edges = defaultdict(dict)
        self.gaps = set()
        self.parents = {}
        self.entry_locations = {}
        self.status = "NO_BYTECODE"
        self.digests = {}

    @classmethod
    def build(cls, sources, mappings, source_graph):
        graph = cls()
        jars = [(ga, Path(m.jar_path), m.jar_sha256) for ga, m in sorted(mappings.items()) if m.jar_path]
        if not jars or not sources:
            return graph
        if len(jars) > 128 or len(sources) > 1500 or sum(map(len, sources.values())) > 16_000_000:
            graph.status = "BUDGET_EXCEEDED"
            return graph
        try:
            for ga, path, digest in jars:
                if path.stat().st_size > 134217728:
                    graph.status = "BUDGET_EXCEEDED"
                    return graph
                with zipfile.ZipFile(path) as jar:
                    if not any(i.filename.endswith(".class") and i.file_size > 16 for i in jar.infolist()):
                        continue
                graph.digests[ga] = digest
            if not graph.digests:
                return graph
            if len(graph.digests) != len(jars):
                graph.status = "INVALID_CLASSPATH"
                return graph
            with tempfile.TemporaryDirectory(prefix="ssc_jvm_", ignore_cleanup_errors=True) as tmp:
                root = Path(tmp)
                for i, (file, code) in enumerate(sorted(sources.items())):
                    if not file.endswith(".java"):
                        continue
                    target = root / "src" / str(i) / Path(file).name
                    target.parent.mkdir(parents=True)
                    target.write_text(code, encoding="utf-8")
                (root / "jars.txt").write_text("\n".join(str(p.resolve()) for _, p, _ in jars), encoding="utf-8")
                tool = java_tool("java")
                javac = java_tool("javac")
                if not tool or not javac:
                    graph.status = "JDK_UNAVAILABLE"
                    return graph
                with _compiler_lock:
                    helper = _helper(javac, tool, Path(javac).stat().st_mtime_ns,
                                     Path(__file__).with_name("DependencyEdges.java").read_bytes())
                run = subprocess.run([tool, "-Xmx512m", "-Dfile.encoding=UTF-8",
                                      "-cp", helper.name, "DependencyEdges"],
                                     cwd=root, timeout=45, capture_output=True, encoding="utf-8", errors="replace")
                if run.returncode or not run.stdout.rstrip().endswith("END"):
                    graph.status = "BYTECODE_UNAVAILABLE"
                    graph.gaps.add((run.stderr.strip().splitlines() or ["JDK 24+ required"])[0][:180])
                    return graph
                for ga, path, digest in jars:
                    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                        graph.status = "JAR_CHANGED"
                        return graph
                graph._link(run.stdout, [ga for ga, _, _ in jars], source_graph)
        except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError, RecursionError) as exc:
            graph.status = type(exc).__name__
        return graph

    def _link(self, text, artifacts, source_graph):
        calls = []
        concrete = set()
        superclasses = {}
        children = defaultdict(set)
        for line in text.splitlines():
            kind, *fields = line.split("\t")
            if kind == "C":
                owner, origin, base, interfaces, flags = fields
                if owner in self.owners:
                    self.status = "DUPLICATE_CLASS"
                    return
                self.owners[owner] = "app" if origin == "app" else artifacts[int(origin)]
                if not int(flags) & (0x200 | 0x400):
                    concrete.add(owner)
                superclasses[owner] = base
                self.bases[owner] = [x for x in [base, *interfaces.split(",")] if x]
                for parent in self.bases[owner]:
                    children[parent].add(owner)
            elif kind == "M":
                method, flags = fields
                if "#<clinit>" in method or int(flags) & 0x100:
                    self.gaps.add(method)
                self.methods[method] = int(flags)
                self.by_name[method.split("(")[0]].add(method)
            elif kind == "E":
                calls.append(fields)
            elif kind == "D":
                self.gaps.add(fields[0])

        # Resolve inherited declarations, then add possible overrides for virtual calls.
        for caller, opcode, target in calls:
            owner, sig = target.split("#", 1)
            if owner not in self.owners:
                if target != "java/lang/Object#<init>()V":
                    self.gaps.add(caller)
                continue
            virtual = opcode in ("INVOKEINTERFACE", "INVOKEVIRTUAL")
            queue = deque([owner])
            seen = set()
            matches = set()
            while queue:
                current = queue.popleft()
                if current in seen:
                    continue
                seen.add(current)
                candidate = current + "#" + sig
                if candidate in self.methods:
                    if not self.methods[candidate] & (0x400 | 0x100):
                        matches.add(candidate)
                elif not sig.startswith("<init>"):
                    queue.extend(self.bases.get(current, []))
            if virtual:
                queue = deque(children[owner])
                seen = set()
                while queue:
                    sub = queue.popleft()
                    if sub in seen:
                        continue
                    seen.add(sub)
                    queue.extend(children[sub])
                    if sub not in concrete:
                        continue
                    # A concrete implementor may inherit its implementation from
                    # a base that does not itself declare the interface.
                    base_seen = set()
                    while sub and sub not in base_seen:
                        base_seen.add(sub)
                        method = sub + "#" + sig
                        if method in self.methods and not self.methods[method] & 0xA:
                            if not self.methods[method] & (0x400 | 0x100):
                                matches.add(method)
                            break
                        sub = superclasses.get(sub)
            if not matches:
                self.gaps.add(caller)
            for callee in sorted(matches):
                self.edges[caller][callee] = (opcode, target)

        roots = {m for m, flags in self.methods.items() if m.endswith("#main([Ljava/lang/String;)V")
                 and flags & 9 == 9 and self.owners[m.split("#")[0]] == "app"}
        for key in source_graph.entry_points:
            node = source_graph.nodes[key]
            if node.entry_point_type == "PUBLIC_API":
                continue
            pkg = source_graph.file_packages.get(node.file_path, "")
            owner = (pkg.replace(".", "/") + "/" if pkg else "") + (node.class_name or "")
            candidates = self.by_name.get(owner + "#" + node.name, set())
            if node.name == "main":
                candidates = candidates & roots
            if len(candidates) == 1 and self.owners.get(owner) == "app":
                roots.update(candidates)
                self.entry_locations[next(iter(candidates))] = (node.file_path, node.line_number)
        pending = deque(sorted(roots))
        self.parents = dict.fromkeys(roots)
        while pending:
            caller = pending.popleft()
            for callee in self.edges.get(caller, {}):
                if callee not in self.parents:
                    self.parents[callee] = caller
                    pending.append(callee)
        self.status = "INDEXED" if roots else "NO_ENTRY"

    def targets(self, ga, symbols):
        targets = set()
        for symbol in symbols:
            head, sep, args = symbol.partition("(")
            owner, _, name = head.replace("#", ".").rpartition(".")
            if not owner or not name:
                continue
            owners = [c for c, origin in self.owners.items() if origin == ga and
                      (c == owner.replace(".", "/") or ("." not in owner and c.split("/")[-1] == owner))]
            if len(owners) != 1:
                continue
            cls = owners[0]
            if name == cls.split("/")[-1]:
                name = "<init>"
            choices = self.by_name.get(cls + "#" + name, set())
            if sep:
                params, closing, ret = args.partition(")")
                if not closing:
                    continue
                desc = "(" + args if ret else _params(params)
                choices = {m for m in choices if m.split("(", 1)[1].startswith(desc[1:])}
            if len(choices) == 1:
                targets.update(choices)
        return targets

    def excludes(self, targets, artifacts):
        """Closed-world negative for explicit invocations from modeled roots only."""
        return (self.status == "INDEXED" and bool(targets) and not self.gaps
                and set(self.digests) == set(artifacts) and targets.isdisjoint(self.parents))

    def path(self, targets):
        if self.status != "INDEXED":
            return []
        found = next((n for n in self.parents if n in targets), None)
        path = []
        while found:
            path.append(found)
            found = self.parents[found]
        path.reverse()
        hops = []
        for i, method in enumerate(path):
            owner, sig = method.split("#")
            hop = dict(step=i+1, node_id=method, function=sig, file=owner+".class",
                       artifact=self.owners[owner], line=None, is_entry_point=i == 0,
                       is_sink_caller=i == len(path)-2, is_sink=i == len(path)-1)
            if i == 0 and method in self.entry_locations:
                hop["file"], hop["line"] = self.entry_locations[method]
            if i:
                opcode, target = self.edges[path[i-1]][method]
                hop.update(opcode=opcode, declared_target=target)
            hops.append(hop)
        return hops
