"""Ordered class definitions for the mapper. Never alter the analysis classpath."""
from collections import defaultdict
from email.parser import BytesHeaderParser
import hashlib
from pathlib import Path
from zipfile import ZipFile


class OwnershipIndex:
    def __init__(self, definitions, provenance, unresolved=()):
        self.definitions = definitions
        self.provenance = provenance
        self.unresolved = set(unresolved)

    @classmethod
    def load(cls, work, jars, graph):
        index = cls.from_overlays(work, jars, graph)
        recorded = defaultdict(list)
        if (work/"owners.tsv").exists():
            with (work/"owners.tsv").open(encoding="utf8") as stream:
                for line in stream:
                    name, gav, digest, *_ = line.rstrip("\r\n").split("\t")
                    recorded[name].append((gav, digest))
        for name in index.definitions.keys() | recorded.keys():
            if index.definitions.get(name) != recorded.get(name):
                index.unresolved.add(name)
        return index

    @classmethod
    def from_overlays(cls, work, jars, graph, check=lambda: None):
        # jars is the ordered, manifest-verified mapping used by the adapter.
        locations = [line.split("\t") for line in (work/"locations.tsv").read_text().splitlines()]
        if [g for g, _ in locations] != list(jars):
            raise ValueError("Inconsistent or duplicate classpath coordinates")
        definitions = defaultdict(list)
        provenance = {}
        uncertain = set()
        for position, (gav, runtime) in enumerate(locations):
            check()
            source = jars[gav]
            provenance[gav] = dict(position=position, jar=str(source), runtime_jar=runtime,
                                   gav=gav, dependency=graph.get(gav), application=position == 0)
            # Read effective JDK overlays, not arbitrary META-INF/versions entries.
            with ZipFile(source) as original, ZipFile(Path(runtime)) as overlay:
                base = {n for n in original.namelist() if class_entry(n)}
                effective = set()
                for i, entry in enumerate(overlay.infolist()):
                    if i % 256 == 0:
                        check()
                    path = entry.filename
                    if not class_entry(path):
                        continue
                    name = class_name(path)
                    if path in effective:
                        uncertain.add(name)
                    effective.add(path)
                    digest = hashlib.sha256(overlay.read(entry)).hexdigest()
                    definitions[name].append((gav, digest))
                uncertain.update(class_name(n) for n in base - effective)
        return cls(definitions, provenance, uncertain)

    def classify(self, name):
        rows = self.definitions.get(name, ())
        if (not rows or name in self.unresolved or len({g for g, _ in rows}) != len(rows)
                or any(g not in self.provenance for g, _ in rows)):
            return "UNRESOLVED"
        if len(rows) == 1:
            return "SINGLE"
        return "IDENTICAL" if len({h for _, h in rows}) == 1 else "CONFLICTING"

    def check(self, name, gav, jar, *, runtime_signature=None):
        kind = self.classify(name)
        rows = self.definitions.get(name, ())
        owners = [dict(**self.provenance[g], sha256=h) for g, h in rows if g in self.provenance]
        result = dict(kind=kind, owners=owners, eligible=False, attribution="UNVERIFIED")
        if kind == "UNRESOLVED":
            return dict(result, reason="Incomplete or inconsistent class inventory")
        if kind == "CONFLICTING":
            # Resolution order alone cannot establish the executing class loader.
            return dict(result, reason="Conflicting bytecode; runtime precedence unverified")
        if gav not in self.provenance or Path(self.provenance[gav]["jar"]) != jar:
            return dict(result, reason="Runtime owner or class hash mismatch")
        with ZipFile(jar) as archive:
            path = name.replace(".", "/") + ".class"
            if archive.namelist().count(path) != 1:
                return dict(result, reason="Missing or duplicate class entry")
            digest = hashlib.sha256(archive.read(path)).hexdigest()
            if (gav, digest) not in rows and kind == "IDENTICAL" and runtime_signature:
                # The mapper reads the base class. For a multi-release archive also
                # require the exact descriptor in the JDK-selected, inventoried copy.
                entry = self.versioned_entry(archive, path, rows[0][1])
                if entry and runtime_signature(Path(self.provenance[gav]["runtime_jar"])):
                    result["versioned_entry"] = entry
                    digest = rows[0][1]
        if (gav, digest) not in rows:
            return dict(result, reason="Runtime owner or class hash mismatch")
        result["eligible"] = True
        if kind == "SINGLE":
            result["attribution"] = "UNIQUE_OWNER"
        else:
            result["reason"] = "Identical bytecode; unique dependency attribution unverified"
        return result

    @staticmethod
    def versioned_entry(archive, path, expected):
        manifest = "META-INF/MANIFEST.MF"
        if archive.namelist().count(manifest) != 1:
            return None
        headers = BytesHeaderParser().parsebytes(archive.read(manifest))
        if headers.get("Multi-Release", "").strip().lower() != "true":
            return None
        matches = []
        for entry in archive.infolist():
            parts = entry.filename.split("/", 3)
            if (len(parts) == 4 and parts[:2] == ["META-INF", "versions"]
                    and parts[2].isdigit() and int(parts[2]) >= 9 and parts[3] == path
                    and hashlib.sha256(archive.read(entry)).hexdigest() == expected):
                matches.append(entry.filename)
        return matches[0] if len(matches) == 1 else None


def class_entry(path):
    return path.endswith(".class") and not path.startswith("META-INF/") and path != "module-info.class"


def class_name(path):
    return path[:-6].replace("/", ".")
