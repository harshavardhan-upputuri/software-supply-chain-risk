"""Effective class definitions, hierarchy risks and scoped graph diagnostics."""
from collections import defaultdict, deque
from pathlib import Path
import zipfile


def propagate(seeds, edges):
    """Associate each affected type with one reproducible conflict witness."""
    seen = dict(seeds)
    todo = deque(sorted(seen))
    while todo:
        name = todo.popleft()
        for related in sorted(edges.get(name, ())):
            if related not in seen:
                seen[related] = seen[name]
                todo.append(related)
    return seen


def definitions(lines):
    owners, hashes = {}, {}
    parents, children = defaultdict(set), defaultdict(set)
    for line in lines.splitlines():
        name, gav, digest, *bases = line.split("\t")
        if gav in owners.setdefault(name, []):
            raise ValueError(f"duplicate definition inside {gav}: {name}")
        owners[name].append(gav)
        hashes.setdefault(name, {})[gav] = digest
        for base in bases:
            children[base].add(name)
            parents[name].add(base)
    duplicates = {n: h for n, h in hashes.items() if len(h) > 1}
    identical = {n for n, h in duplicates.items() if len(set(h.values())) == 1}
    conflicts = sorted(duplicates.keys() - identical)
    # All variants contribute parent edges, even if a variant will be quarantined.
    hierarchy = propagate({n: n for n in conflicts}, children)
    dispatch = propagate(hierarchy, parents)
    return owners, duplicates, identical, hierarchy, dispatch


def canonicalize(work, paths, duplicates, identical):
    """Filter only affected artifacts. No conflicting variant enters either engine."""
    excluded = defaultdict(set)
    for name, definitions_by_gav in duplicates.items():
        skip = list(definitions_by_gav)[1:] if name in identical else definitions_by_gav
        for gav in skip:
            excluded[gav].add(name.replace(".", "/") + ".class")
    result = dict(paths)
    for i, (gav, drop) in enumerate(excluded.items()):
        src = paths[gav]
        dst = work/f"filtered-{i}.jar"
        with zipfile.ZipFile(dst, "x") as out:
            def copy(name, read):
                if name in drop:
                    drop.remove(name)
                elif name.endswith(".class") and not name.startswith("META-INF/"):
                    out.writestr(zipfile.ZipInfo(name), read())
            if src.is_dir():
                for file in sorted(src.rglob("*.class")):
                    copy(file.relative_to(src).as_posix(), file.read_bytes)
            else:
                with zipfile.ZipFile(src) as jar:
                    for entry in jar.infolist():
                        copy(entry.filename, lambda: jar.read(entry))
            if drop:
                raise ValueError(f"inventory changed for {gav}")
            if not out.namelist():
                del result[gav]
            else:
                result[gav] = dst
    return result


def diagnostics(work, evidence):
    """Stream every witness to the audit file. Store counts and examples per root."""
    summaries = {}
    file = work/"findings.tsv"
    if not file.exists():
        return summaries
    with file.open(encoding="utf8") as lines:
        for line in lines:
            root, engine, cause, method, caller, detail = line.rstrip("\n").split("\t")
            if evidence:
                evidence.write(line)
            row = summaries.setdefault(root, {})
            group = row.setdefault(cause, {"count": 0, "examples": []})
            group["count"] += 1
            if len(group["examples"]) < 2:
                group["examples"].append(dict(engine=engine, method=method, caller=caller, detail=detail))
    return summaries
