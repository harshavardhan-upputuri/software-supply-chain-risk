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


def method_parts(symbol):
    """Separate the binary class name from either a source or JVM signature."""
    head, sep, args = symbol.strip().partition("(")
    owner, _, name = head.replace("#", ".").rpartition(".")
    return owner.replace(".", "/"), name, sep, args


class DependencyGraph:
    def __init__(self):
        self.owners = {}
        self.bases = {}
        self.methods = {}
        self.by_name = defaultdict(set)
        self.edges = defaultdict(dict)
        self.gaps = set()
        self.duplicate_classes = set()
        self.duplicate_origins = defaultdict(set)
        self.parents = {}
        self.entry_locations = {}
        self.status = "NO_BYTECODE"
        self.digests = {}

    @classmethod
    def build(cls, sources, mappings, source_graph, *, output_jar=None, java_target=None):
        graph = cls()
        jars = [(ga, Path(m.jar_path), m.jar_sha256) for ga, m in sorted(mappings.items()) if m.jar_path]
        if (not jars and output_jar is None) or not sources:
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
            if not graph.digests and output_jar is None:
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
                (root / "scopes.txt").write_text("\n".join(
                    getattr(mappings[key], "scope", None) or "compile" for key, _, _ in jars), encoding="utf-8")
                tool = java_tool("java")
                javac = java_tool("javac")
                if not tool or not javac:
                    graph.status = "JDK_UNAVAILABLE"
                    return graph
                with _compiler_lock:
                    helper = _helper(javac, tool, Path(javac).stat().st_mtime_ns,
                                     Path(__file__).with_name("DependencyEdges.java").read_bytes())
                args = [tool, "-Xmx512m", "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8",
                        "-cp", helper.name, "DependencyEdges"]
                if java_target is not None:
                    args.append(str(java_target))
                run = subprocess.run(args,
                                     cwd=root, timeout=45, capture_output=True, encoding="utf-8", errors="replace")
                if run.returncode or not run.stdout.rstrip().endswith("END"):
                    graph.status = "BYTECODE_UNAVAILABLE"
                    messages = [s for s in run.stderr.splitlines() if s.strip()
                                and not s.startswith(("Picked up ", "WARNING:"))]
                    graph.gaps.add((messages or ["No complete reader output (JDK 24+ required)"])[0][:500])
                    return graph
                for ga, path, digest in jars:
                    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                        graph.status = "JAR_CHANGED"
                        return graph
                graph._link(run.stdout, [ga for ga, _, _ in jars], source_graph)
                if output_jar is not None:
                    with zipfile.ZipFile(output_jar, "w") as archive:
                        for file in sorted((root / "out").rglob("*.class")):
                            archive.writestr(zipfile.ZipInfo(file.relative_to(root / "out").as_posix()),
                                             file.read_bytes())
        except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError, RecursionError) as exc:
            graph.status = type(exc).__name__
            graph.gaps.add(str(exc)[:500])
        return graph

    def _link(self, text, artifacts, source_graph, index=None):
        calls = []
        concrete = set()
        superclasses = {}
        children = defaultdict(set)
        for line in (text.splitlines() if index is None else text):
            kind, *fields = line.split("\t")
            if kind == "C":
                owner, origin, base, interfaces, flags = fields
                resolved_origin = "app" if origin == "app" else artifacts[int(origin)]
                if owner in self.owners:
                    self.duplicate_classes.add(owner)
                    self.duplicate_origins[owner].add(self.owners[owner])
                    self.duplicate_origins[owner].add(resolved_origin)
                    continue
                self.owners[owner] = resolved_origin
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

        # The complete hierarchy is always visible. For compiled reactors, fetch
        # dependency bodies only when BFS reaches the method, retaining overloads.
        loaded = set()
        def declarations(owner):
            if index is None or owner in loaded or self.owners.get(owner) in (None, "app"):
                return
            loaded.add(owner)
            for method, flags in index.methods(self.owners[owner], owner):
                self.methods[method] = flags
                self.by_name[method.split("(")[0]].add(method)

        # Dispatch depends only on the immutable hierarchy of this module.
        # Keep caller-specific gaps and edges outside this bounded cache.
        @lru_cache(maxsize=4096)
        def dispatch(opcode, target):
            owner, sig = target.split("#", 1)
            if owner not in self.owners:
                return ()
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
                declarations(current)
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
                        declarations(sub)
                        if method in self.methods and not self.methods[method] & 0xA:
                            if not self.methods[method] & (0x400 | 0x100):
                                matches.add(method)
                            break
                        sub = superclasses.get(sub)
            return tuple(sorted(matches))

        def resolve(caller, opcode, target):
            matches = dispatch(opcode, target)
            if not matches and target != "java/lang/Object#<init>()V":
                self.gaps.add(caller)
            for callee in matches:
                self.edges[caller][callee] = (opcode, target)

        for call in calls:
            resolve(*call)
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
            if index is not None:
                origin = self.owners[caller.split("#", 1)[0]]
                if origin != "app":
                    for operation in index.calls(origin, caller):
                        if operation is None:
                            self.gaps.add(caller)
                        else:
                            resolve(caller, *operation)
            for callee in self.edges.get(caller, {}):
                if callee not in self.parents:
                    self.parents[callee] = caller
                    pending.append(callee)
        self.status = "INDEXED" if roots else "NO_ENTRY"

    def targets(self, ga, symbols):
        targets = set()
        for symbol in symbols:
            owner, name, sep, args = method_parts(symbol)
            if not owner or not name:
                continue
            if "/" in owner:
                owners = [owner] if (self.owners.get(owner) == ga
                                     and owner not in self.duplicate_classes) else []
            else:
                owners = [c for c, origin in self.owners.items()
                          if origin == ga and c.rsplit("/", 1)[-1] == owner]
                if any(c in self.duplicate_classes for c in owners):
                    continue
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
                if ret:
                    # An explicit JVM descriptor must match the complete return type.
                    choices = {m for m in choices if m == cls + "#" + name + "(" + args}
                else:
                    desc = _params(params)
                    choices = {m for m in choices if m.startswith(cls + "#" + name + desc)}
            if len(choices) == 1:
                targets.update(choices)
        return targets

    def has_duplicate_for(self, ga):
        return any(ga in origins for origins in self.duplicate_origins.values())

    def excludes(self, targets, artifacts):
        """Closed-world negative for explicit invocations from modeled roots only."""
        return (self.status == "INDEXED" and bool(targets) and not self.gaps
                and not self.duplicate_classes
                and set(self.digests) == set(artifacts) and targets.isdisjoint(self.parents))

    def path(self, targets):
        if not targets or self.status != "INDEXED":
            return []
        for candidate in self.parents:
            if candidate not in targets:
                continue
            path = []
            cur = candidate
            while cur:
                path.append(cur)
                cur = self.parents[cur]
            path.reverse()
            if any(m.split("#", 1)[0] in self.duplicate_classes for m in path):
                continue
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
        return []
