"""Export strict candidate evidence. --fetch retrieves missing pinned source files only."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import hashlib
import json
import re
import tempfile
from pathlib import Path

import requests
import diff_mapper as dm
from rescore_cached import BASE, RECHECK, replay

CACHE = Path(tempfile.gettempdir()) / "method-attribution-sources"
OUTPUT = dm.HERE / "candidate_export.json"


def sources(row, ast):
    url = ast["commit_url"]
    ref = next(c for c in row["commits_checked"] + row.get("prs_checked", []) if c["url"] == url)
    repo = url.split("github.com/")[1].split("/")
    if "parent_sha" in ref:
        old, new = ref["parent_sha"], repo[3]
    else:
        old, new = ref.get("base_sha"), ref.get("merge_commit_sha")
    return dict(url=url, file=ast["file"], repository="/".join(repo[:2]),
                before=old, after=new, start_line=ast["start_line"], end_line=ast["end_line"],
                provenance=ast.get("provenance", ref.get("provenance", "DIRECT_COMMIT_REF")),
                ref_type=ref.get("ref_type"), param_types=ast["param_types"])


def evidence(row, m):
    sig = m["soot_signature"]
    params = sig[sig.rfind("(")+1:sig.rfind(")")]
    types = [p.strip() for p in params.split(",")] if params else []
    return [sources(row, a) for a in row["ast_methods"]
            if (a["class_fqn"], a["method_name"]) == (m["class_fqn"], m["method_name"])
            and len(types) == len(a["param_types"])
            and all(dm._type_matches(x, y) for x, y in zip(a["param_types"], types))]


def raw(e, side):
    sha = e[side]
    if sha and re.fullmatch("[a-fA-F0-9]{40}", sha):
        return f"https://raw.githubusercontent.com/{e['repository']}/{sha}/{e['file']}"


def path(url):
    return CACHE / hashlib.sha256(url.encode()).hexdigest()


def fetch(url):
    dest = path(url)
    if dest.exists():
        return
    for _ in range(2):
        try:
            r = requests.get(url, timeout=20)
            r.raise_for_status()
            dest.write_bytes(r.content)
            return
        except requests.RequestException as exc:
            print(url, exc, flush=True)


def inputs():
    rows = json.loads((dm.HERE / BASE).read_text(encoding="utf-8"))["tasks"]
    checks = {x["task_id"]: x for x in json.loads((dm.HERE / RECHECK).read_text(encoding="utf-8"))}
    for row in rows:
        result = replay(row, checks)
        if "verified_methods" not in row:
            row = {**checks[row["task_id"]], **row}
        for m in result["verified_methods"]:
            m["references"] = evidence(row, m)
        yield row, result


def download():
    CACHE.mkdir(exist_ok=True)
    urls = {raw(e, side) for _, r in inputs() for m in r["verified_methods"]
            for e in m["references"] for side in ("before", "after")}
    urls.discard(None)
    print(len(urls), "pinned source files", flush=True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(fetch, sorted(urls)))


def tokens(node):
    # Literal spelling (including text block indentation) and token boundaries matter.
    if node.type in {"line_comment", "block_comment"}:
        return
    if not node.child_count or node.type in {"string_literal", "character_literal", "text_block"}:
        yield node.type, node.text
    else:
        for child in node.children:
            yield from tokens(child)


def index(source):
    methods = {}

    def observe(key, node):
        if key in methods or node.has_error or re.search(rb"\\u+[a-fA-F0-9]{4}", node.text):
            methods[key] = None  # ambiguous declaration or Java pre-lexing escape
        else:
            methods[key] = (node.start_point[0]+1, node.end_point[0]+1,
                            node.text, tuple(tokens(node)))

    dm.extract_methods_at_lines(source, None, observer=observe)
    return methods


@lru_cache(maxsize=256)
def snapshot(url):
    if not url or not path(url).is_file():
        return {}, None
    data = path(url).read_bytes()
    return index(data), hashlib.sha256(data).hexdigest()


def compare(old, new, lines):
    if not old or not new or old[:2] != lines:
        return "UNKNOWN"
    if old[2] == new[2]:
        return "IDENTICAL_DECLARATION"
    if old[3] == new[3]:
        return "COMMENT_OR_WHITESPACE_ONLY"
    return "CODE_CHANGED"


def classify(m):
    changes = []
    for e in m["references"]:
        key = (m["class_fqn"], m["method_name"], tuple(e["param_types"]))
        old, e["before_sha256"] = snapshot(raw(e, "before"))
        new, e["after_sha256"] = snapshot(raw(e, "after"))
        e["change"] = compare(old.get(key), new.get(key), (e["start_line"], e["end_line"]))
        changes.append(e["change"])
    if "CODE_CHANGED" in changes:
        return "CODE_CHANGED"
    if not changes or "UNKNOWN" in changes:
        return "UNKNOWN"
    if "COMMENT_OR_WHITESPACE_ONLY" in changes:
        return "COMMENT_OR_WHITESPACE_ONLY"
    return "IDENTICAL_DECLARATION"


def export():
    candidates, excluded, tasks = [], [], []
    for row, r in inputs():
        start = len(candidates)
        for m in r["verified_methods"]:
            if not any(e["url"] == m["commit_url"] and e["file"] == m["file"]
                       for e in m["references"]):
                raise ValueError(f"Missing primary evidence for {m['soot_signature']}")
            for e in m["references"]:
                for side in ("before", "after"):
                    url = raw(e, side)
                    if url and not path(url).is_file():
                        raise SystemExit("Missing source cache. Run export_candidates.py --fetch")
            m["change"] = classify(m)
            m.update(task_id=r["task_id"], cve_id=r["cve_id"], resolution_status=r["status"],
                     maven_resolution_status=row["maven_resolution_status"],
                     maven_resolution_method=row["maven_resolution_method"],
                     maven_resolution_completeness=r["maven_resolution_completeness"])
            if m["references"]:
                m.setdefault("provenance", m["references"][0]["provenance"])
            target = excluded if m["change"] == "COMMENT_OR_WHITESPACE_ONLY" else candidates
            target.append(m)
        tasks.append(dict(task_id=r["task_id"], strict_status=r["status"],
                          before=len(r["verified_methods"]), after=len(candidates)-start))
    metrics = dict(before_pairs=len(candidates)+len(excluded), after_pairs=len(candidates),
                   changes=Counter(m["change"] for m in candidates+excluded),
                   resolutions=Counter(m["resolution_status"] for m in candidates),
                   before_verified_tasks=sum(t["strict_status"] == "VERIFIED" for t in tasks),
                   after_verified_tasks=sum(t["strict_status"] == "VERIFIED" and t["after"] > 0
                                            for t in tasks))
    print(json.dumps(metrics, indent=2))
    OUTPUT.write_text(json.dumps(dict(metrics=metrics, tasks=tasks, candidates=candidates,
                                      excluded=excluded), indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    if parser.parse_args().fetch:
        download()
    export()
