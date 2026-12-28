"""Build a separate SootUp input from the JDK-selected class overlays."""
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

from .ownership import OwnershipIndex


def prepare(work, paths, remaining):
    index = OwnershipIndex.from_overlays(work, paths, {}, remaining)
    omit = defaultdict(set)
    counts = Counter()
    for name, definitions in index.definitions.items():
        kind = index.classify(name)
        counts[kind] += 1
        if kind == "IDENTICAL":
            for gav, _ in definitions[1:]:
                omit[gav].add(name.replace(".", "/") + ".class")
    # Preserve every position, even if the filtered overlay becomes empty.
    lines = []
    for gav, record in index.provenance.items():
        remaining()
        source = Path(record["runtime_jar"])
        target = source
        if omit[gav]:
            target = work / f"analysis-{record['position']}.jar"
            removed = set()
            with ZipFile(source) as original, ZipFile(target, "x") as filtered:
                for i, entry in enumerate(original.infolist()):
                    if i % 256 == 0:
                        remaining()
                    if entry.filename in omit[gav]:
                        removed.add(entry.filename)
                    else:
                        filtered.writestr(entry, original.read(entry))
            if removed != omit[gav]:
                raise ValueError("Incomplete overlay projection for " + gav)
        lines.append(f"{gav}\t{target}\n")
    (work/"analysis-locations.tsv").write_text("".join(lines), encoding="utf8")
    return dict(classes=dict(counts), removed=sum(map(len, omit.values())))
