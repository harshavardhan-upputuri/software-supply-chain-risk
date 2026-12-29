"""Research measures. Counts are per resolved GAV, except explicit advisory pairs."""
import csv
import json
from pathlib import Path
import tempfile


def percent(part, base):
    return round(100 * part / base, 2) if base else None


def summarize(report):
    graph = report["graph"]
    pairs = {tuple(pair) for pair in report["affected_pairs"]}
    affected = {g for g, _ in pairs}
    runtime = {g for g in affected if report["layer1"][g]["status"] == "RUNTIME"}
    layer = report["layer3"]
    reached = layer["dependencies"]
    direct = {g for g, node in graph.items() if node["depth"] == 1}
    imported = {g for g in runtime if report["layer2"][g]["status"] == "IMPORTED"}
    paths = {g for g in runtime if reached.get(g, {}).get("status") == "CHA_PATH"}
    mapping = report["phase5"]["pairs"]
    eligible = {(g, a) for g, a in pairs if g in runtime}
    if {(p["owner"], p["advisory"]) for p in mapping} != eligible or len(mapping) != len(eligible):
        raise ValueError("Mapper coverage does not match runtime advisory pairs")
    candidates = [c for p in mapping for c in p["candidates"]]
    mapped = sum(bool(p["candidates"]) for p in mapping)
    reasons = dict(report["errors"])
    for stage in ("osv", "layer1", "layer2"):
        for g, value in report[stage].items():
            if value["status"] == "UNVERIFIED":
                reasons[stage + ":" + g] = (value.get("uncertainty_reasons") or value.get("reason")
                                             or value.get("evidence") or "UNVERIFIED")
    if layer["status"] != "COMPLETE":
        reasons["layer3"] = layer["reasons"]
    for p in mapping:
        issues = {k: len(p[k]) for k in ("missing", "ambiguous", "errors") if p[k]}
        if issues or not p["candidates"]:
            reasons[p["advisory"] + "@" + p["owner"]] = issues or "No verified mapping"
    # A smaller positive count is not evidence that the other dependencies are safe.
    l1_unverified = sum(report["layer1"][g]["status"] == "UNVERIFIED" for g in affected)
    l2_unverified = sum(report["layer2"][g]["status"] == "UNVERIFIED" for g in runtime)
    l3_unverified = sum(reached.get(g, {}).get("status", "UNVERIFIED") == "UNVERIFIED"
                        for g in runtime)
    cand_unverified = sum(c["reachability"] == "UNVERIFIED" for c in candidates)
    counts = dict(
        direct=len(direct), transitive=len(graph)-len(direct),
        runtime_direct=len(direct.intersection(report["runtime_order"])),
        runtime_transitive=len(set(report["runtime_order"])-direct),
        osv_affected_dependencies=len(affected), osv_pairs=len(pairs),
        osv_distinct_advisories=len({a for _, a in pairs}),
        osv_affected_direct=len(affected & direct), osv_affected_transitive=len(affected-direct),
        layer1_runtime=len(runtime), layer2_imported=len(imported), layer3_cha_path=len(paths),
        osv_unverified_all=sum(v["status"] == "UNVERIFIED" for v in report["osv"].values()),
        layer2_unverified_all=sum(v["status"] == "UNVERIFIED" for v in report["layer2"].values()),
        layer3_unverified_all=sum(v["status"] == "UNVERIFIED" for v in reached.values()),
        layer1_unverified=l1_unverified,
        layer2_unverified=l2_unverified,
        layer3_unverified=l3_unverified,
        layer3_no_path_observed=sum(reached.get(g, {}).get("status") == "NO_PATH_OBSERVED"
                                    for g in runtime),
        layer1_reduction_pct=percent(len(affected)-len(runtime), len(affected)),
        layer1_unverified_pct=percent(l1_unverified, len(affected)),
        layer2_positive_reduction_pct=percent(len(runtime)-len(imported), len(runtime)),
        layer2_unverified_pct=percent(l2_unverified, len(runtime)),
        layer3_positive_reduction_pct=percent(len(runtime)-len(paths), len(runtime)),
        layer3_unverified_pct=percent(l3_unverified, len(runtime)),
        layer3_status=layer["status"], runtime_pairs=len(eligible), mapped_pairs=mapped,
        mapping_coverage_pct=percent(mapped, len(eligible)),
        unmapped_pairs=len(mapping)-mapped,
        pairs_with_missing_evidence=sum(bool(p["missing"]) for p in mapping),
        pairs_with_ambiguity=sum(bool(p["ambiguous"]) for p in mapping),
        pairs_with_errors=sum(bool(p["errors"]) for p in mapping),
        candidate_pairs=len(candidates),
        candidate_paths=sum(c["reachability"] == "CHA_PATH" for c in candidates),
        candidate_unverified=cand_unverified,
        candidate_unverified_pct=percent(cand_unverified, len(candidates)),
        candidate_no_path_observed=sum(c["reachability"] == "NO_PATH_OBSERVED" for c in candidates))
    return counts, reasons


def export(output, results):
    rows = []
    for result in results:
        meta = result.get("metadata", {})
        row = {k: result.get(k) for k in ("application", "status", "error", "manifest_sha256")}
        row.update(result.get("summary", {}))
        row.update({k + "_seconds": result.get("report", {}).get("seconds", {}).get(k)
                    for k in ("graph", "osv", "layer1", "layer2", "layer3", "phase5")})
        row.update(mode=meta.get("mode"), recorded_utc=meta.get("recorded_utc"),
                   timing_basis=meta.get("timing"),
                   code_sha256=meta.get("code_sha256"), acquisition_seconds=result.get("acquisition_seconds"),
                   elapsed_seconds=result.get("elapsed_seconds"),
                   unverified_reasons=json.dumps(result.get("reasons", {}), sort_keys=True))
        rows.append(row)
    fields = dict.fromkeys(key for row in rows for key in row)
    with tempfile.NamedTemporaryFile(mode="w", dir=output, delete=False, encoding="utf8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    Path(f.name).replace(output / "aggregate.csv")
