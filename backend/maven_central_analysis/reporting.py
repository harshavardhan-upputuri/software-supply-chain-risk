"""Research measures. Counts are per resolved GAV, except explicit advisory pairs."""
from collections import defaultdict, deque
import csv
import json
from pathlib import Path
from statistics import median
import tempfile


ABSTENTION_CATEGORIES = (
    "NO_ADVISORY_PATCH_REF",
    "PATCH_FILE_MISSING",
    "DESCRIPTOR_MISMATCH",
    "UNCHANGED_METHOD_DECLARATION",
    "DIFF_CHANGE_UNKNOWN",
    "IDENTICAL_MULTI_OWNER",
    "CONFLICTING_BYTECODE",
    "MISSING_CLASS_ON_CLASSPATH",
    "TIMEOUT",
    "API_ERROR",
    "LAYER2_SCAN_GAP",
    "LAYER1_UNVERIFIED",
    "OSV_UNVERIFIED",
    "OTHER",
)


def _classify_text(text: str, stage: str) -> str:
    low = (text or "").lower()
    if "deadline" in low or "timeout" in low or "timed out" in low:
        return "TIMEOUT"
    if "conflicting bytecode" in low or "conflicting" in low:
        return "CONFLICTING_BYTECODE"
    if "identical bytecode" in low or "unique dependency attribution unverified" in low:
        return "IDENTICAL_MULTI_OWNER"
    if "identical_declaration" in low:
        return "UNCHANGED_METHOD_DECLARATION"
    if stage == "phase5" and low.strip() == "unknown":
        return "DIFF_CHANGE_UNKNOWN"
    if "descriptor absent" in low or "ambiguous" in low and stage == "phase5":
        return "DESCRIPTOR_MISMATCH"
    if "no linked production java method diff" in low or "unlinked reference" in low or "no verified mapping" in low or "no mapping" in low:
        return "NO_ADVISORY_PATCH_REF"
    if "missing source snapshot" in low or "missing commit" in low or ("raw " in low and "http 404" in low):
        return "PATCH_FILE_MISSING"
    if "http 403" in low or "http 429" in low or "http 5" in low or "osv " in low and "http " in low or "rate limit" in low:
        return "API_ERROR"
    if stage == "osv":
        return "OSV_UNVERIFIED"
    if stage == "layer1":
        return "LAYER1_UNVERIFIED"
    if stage == "layer2":
        return "LAYER2_SCAN_GAP"
    if stage == "layer3":
        if "missing:" in low or "unknown:" in low or "ambiguous:" in low:
            return "MISSING_CLASS_ON_CLASSPATH"
    return "OTHER"


def classify_abstentions(report) -> dict:
    """Bucket abstention/uncertainty events into canonical research categories.

    Counting units:
      - ``total_events`` / ``by_category`` / ``by_stage`` count raw failure/abstention
        records (a single dependency or CVE pair can emit multiple events).
      - ``counting_units`` separately reports unique affected dependencies, unique
        Phase 5 CVE pairs with abstentions, and Layer 3 unresolved method records so
        event totals are never conflated with unique entities.
    """
    by_stage: dict[str, dict[str, int]] = {}
    by_category: dict[str, int] = {}

    def record(stage: str, category: str, count: int = 1) -> None:
        if count <= 0:
            return
        by_category[category] = by_category.get(category, 0) + count
        stage_map = by_stage.setdefault(stage, {})
        stage_map[category] = stage_map.get(category, 0) + count

    osv_map = report.get("osv") or {}
    l1_map = report.get("layer1") or {}
    l2_map = report.get("layer2") or {}
    for stage, stage_data in (("osv", osv_map), ("layer1", l1_map), ("layer2", l2_map)):
        for val in stage_data.values():
            if val.get("status") != "UNVERIFIED":
                continue
            detail = str(val.get("uncertainty_reasons") or val.get("reason") or val.get("evidence") or "")
            record(stage, _classify_text(detail, stage))

    layer3 = report.get("layer3") or {}
    l3_unresolved_methods = (layer3.get("coverage") or {}).get("unresolved_methods")
    if l3_unresolved_methods is None:
        l3_unresolved_methods = sum(
            v for k, v in (layer3.get("diagnostics") or {}).items()
            if k not in ("PLATFORM", "INHERITED_PLATFORM", "IDENTICAL")
        )
    if layer3.get("status") != "COMPLETE":
        l3_reasons = layer3.get("reasons") or []
        if l3_reasons:
            for reason in l3_reasons:
                record("layer3", _classify_text(str(reason), "layer3"))
        else:
            record("layer3", "OTHER")

    pairs_with_abstention: set[tuple[str, str]] = set()
    unattributed_sigs: set[str] = set()
    for pair in ((report.get("phase5") or {}).get("pairs") or []):
        pair_key = (str(pair.get("owner") or ""), str(pair.get("advisory") or ""))
        had_event = False
        for err in pair.get("errors") or []:
            record("phase5", _classify_text(str(err), "phase5"))
            had_event = True
        for miss in pair.get("missing") or []:
            if isinstance(miss, dict) and miss.get("reason") is not None:
                text = str(miss["reason"])
            elif isinstance(miss, (list, tuple)) and len(miss) > 1:
                text = str(miss[1])
            else:
                text = str(miss)
            record("phase5", _classify_text(text, "phase5"))
            had_event = True
        for amb in pair.get("ambiguous") or []:
            text = amb[1] if isinstance(amb, (list, tuple)) and len(amb) > 1 else str(amb)
            record("phase5", _classify_text(str(text), "phase5"))
            had_event = True
        unattr = pair.get("unattributed_candidates") or []
        if unattr:
            record("phase5", "IDENTICAL_MULTI_OWNER", len(unattr))
            for cand in unattr:
                sig = cand.get("soot_signature")
                if sig:
                    unattributed_sigs.add(sig)
            had_event = True
        if had_event:
            pairs_with_abstention.add(pair_key)

    l3_deps = layer3.get("dependencies") or {}
    counting_units = {
        "failure_events": sum(by_category.values()),
        "unique_osv_unverified_dependencies": sum(
            v.get("status") == "UNVERIFIED" for v in osv_map.values()
        ),
        "unique_layer1_unverified_dependencies": sum(
            v.get("status") == "UNVERIFIED" for v in l1_map.values()
        ),
        "unique_layer2_unverified_dependencies": sum(
            v.get("status") == "UNVERIFIED" for v in l2_map.values()
        ),
        "unique_layer3_unverified_runtime_dependencies": sum(
            v.get("status") == "UNVERIFIED" for v in l3_deps.values()
        ),
        "unique_phase5_pairs_with_abstention": len(pairs_with_abstention),
        "unique_unattributed_signatures": len(unattributed_sigs),
        "layer3_unresolved_method_records": int(l3_unresolved_methods),
    }

    return {
        "total_events": sum(by_category.values()),
        "counting_units": counting_units,
        "by_category": dict(sorted(by_category.items())),
        "by_stage": {k: dict(sorted(v.items())) for k, v in sorted(by_stage.items())},
    }


def ablation_funnel(report) -> dict:
    """Build side-by-side L0 -> L1 -> L2 -> L3 -> Method funnel with paired UNVERIFIED counts."""
    graph = report.get("graph") or {}
    pairs = {tuple(pair) for pair in (report.get("affected_pairs") or ())}
    affected = {g for g, _ in pairs}
    l1 = report.get("layer1") or {}
    l2 = report.get("layer2") or {}
    l3 = report.get("layer3") or {}
    reached = l3.get("dependencies") or {}
    runtime = {g for g in affected if (l1.get(g) or {}).get("status") == "RUNTIME"}
    imported = {g for g in runtime if (l2.get(g) or {}).get("status") == "IMPORTED"}
    not_imported = {g for g in runtime if (l2.get(g) or {}).get("status") == "NOT_IMPORTED"}
    l3_paths = {g for g in runtime if (reached.get(g) or {}).get("status") == "CHA_PATH"}
    l3_no_path = {g for g in runtime if (reached.get(g) or {}).get("status") == "NO_PATH_OBSERVED"}
    mapping = (report.get("phase5") or {}).get("pairs") or []
    candidates = [c for p in mapping for c in (p.get("candidates") or [])]

    l1_u = sum((l1.get(g) or {}).get("status") == "UNVERIFIED" for g in affected)
    l2_u = sum((l2.get(g) or {}).get("status") == "UNVERIFIED" for g in runtime)
    l3_u = sum((reached.get(g) or {}).get("status", "UNVERIFIED") == "UNVERIFIED" for g in runtime)
    c_u = sum(c.get("reachability") == "UNVERIFIED" for c in candidates)

    return {
        "L0_sca_osv": {
            "total_dependencies": len(graph),
            "affected_dependencies": len(affected),
            "pairs": len(pairs),
            "unverified_dependencies": sum(
                v.get("status") == "UNVERIFIED" for v in (report.get("osv") or {}).values()
            ),
        },
        "L1_scope": {
            "runtime_dependencies": len(runtime),
            "excluded_non_runtime": len(affected) - len(runtime) - l1_u,
            "unverified": l1_u,
            "unverified_pct": percent(l1_u, len(affected)),
        },
        "L2_imports": {
            "imported_dependencies": len(imported),
            "not_imported_dependencies": len(not_imported),
            "unverified": l2_u,
            "unverified_pct": percent(l2_u, len(runtime)),
        },
        "L3_dep_cha": {
            "status": l3.get("status"),
            "cha_path_dependencies": len(l3_paths),
            "no_path_observed_dependencies": len(l3_no_path),
            "unverified": l3_u,
            "unverified_pct": percent(l3_u, len(runtime)),
        },
        "L4_method_cha": {
            "runtime_pairs": (rt_pairs := len({(g, a) for g, a in pairs if g in runtime})),
            "mapped_pairs": (mp_pairs := sum(bool(p.get("candidates")) for p in mapping)),
            "unmapped_pairs": rt_pairs - mp_pairs,
            "mapping_coverage_pct": percent(mp_pairs, rt_pairs),
            "candidate_pairs": len(candidates),
            "cha_path_candidates": sum(c.get("reachability") == "CHA_PATH" for c in candidates),
            "no_path_observed_candidates": sum(
                c.get("reachability") == "NO_PATH_OBSERVED" for c in candidates
            ),
            "unverified_candidates": c_u,
            "unverified_pct": percent(c_u, len(candidates)),
            "unattributed_bytecode": _unattributed_bytecode_summary(mapping),
        },
    }


def _hop_stats(witnesses: list[list[str]]) -> dict:
    hops = sorted(len(w) - 1 for w in witnesses if isinstance(w, (list, tuple)) and len(w) >= 1)
    if not hops:
        return {"count": 0, "min": None, "max": None, "median": None, "histogram": {}}
    hist: dict[str, int] = {}
    for h in hops:
        key = str(h)
        hist[key] = hist.get(key, 0) + 1
    return {
        "count": len(hops),
        "min": hops[0],
        "max": hops[-1],
        "median": median(hops),
        "histogram": hist,
    }


def _introducing_direct_deps(report, target_gavs: set[str]) -> dict[str, list[str]]:
    """Map transitive affected dependencies to the direct (depth=1) dependencies that reach them."""
    graph = report.get("graph") or {}
    edges = (report.get("maven_graph") or {}).get("edges") or []
    direct = sorted(g for g, node in graph.items() if node.get("depth") == 1)
    if not edges or not direct or not target_gavs:
        return {}
    adj: dict[str, list[str]] = defaultdict(list)
    for src, dst in edges:
        adj[src].append(dst)
    introducers: dict[str, list[str]] = {}
    for root_dep in direct:
        seen = {root_dep}
        queue = deque([root_dep])
        while queue:
            cur = queue.popleft()
            for nxt in adj.get(cur, ()):
                if nxt in seen:
                    continue
                seen.add(nxt)
                if nxt in target_gavs:
                    introducers.setdefault(nxt, []).append(root_dep)
                queue.append(nxt)
    return {k: sorted(set(v)) for k, v in sorted(introducers.items())}


def depth_and_entrypoint_breakdown(report) -> dict:
    """Summarize direct vs transitive depth, introducing direct deps, call-chain hops, and entry policy."""
    graph = report.get("graph") or {}
    pairs = {tuple(pair) for pair in (report.get("affected_pairs") or ())}
    affected = {g for g, _ in pairs}
    l3 = report.get("layer3") or {}
    reached = l3.get("dependencies") or {}
    mapping = (report.get("phase5") or {}).get("pairs") or []

    direct = {g for g, node in graph.items() if node.get("depth") == 1}
    transitive = set(graph) - direct
    affected_direct = affected & direct
    affected_transitive = affected - direct

    by_depth: dict[int, int] = {}
    for g in affected:
        d = (graph.get(g) or {}).get("depth")
        if d is not None:
            by_depth[d] = by_depth.get(d, 0) + 1

    dep_cha_direct = [
        g for g in affected_direct if (reached.get(g) or {}).get("status") == "CHA_PATH"
    ]
    dep_cha_trans = [
        g for g in affected_transitive if (reached.get(g) or {}).get("status") == "CHA_PATH"
    ]
    dep_witnesses = [
        (reached.get(g) or {}).get("witness")
        for g in (*dep_cha_direct, *dep_cha_trans)
        if (reached.get(g) or {}).get("witness")
    ]

    cand_direct = 0
    cand_trans = 0
    cand_witnesses: list[list[str]] = []
    for pair in mapping:
        owner = pair.get("owner")
        is_direct = owner in direct
        for cand in pair.get("candidates") or []:
            if cand.get("reachability") != "CHA_PATH":
                continue
            if is_direct:
                cand_direct += 1
            else:
                cand_trans += 1
            if cand.get("witness"):
                cand_witnesses.append(cand["witness"])

    return {
        "policy": l3.get("policy"),
        "root_count": len(l3.get("roots") or ()),
        "dependencies": {
            "direct_total": len(direct),
            "transitive_total": len(transitive),
            "affected_direct": len(affected_direct),
            "affected_transitive": len(affected_transitive),
            "affected_by_depth": {str(k): by_depth[k] for k in sorted(by_depth)},
            "cha_path_direct": len(dep_cha_direct),
            "cha_path_transitive": len(dep_cha_trans),
            "cha_path_witness_hops": _hop_stats(dep_witnesses),
            "affected_transitive_introducers": _introducing_direct_deps(report, affected_transitive),
        },
        "candidates": {
            "cha_path_direct": cand_direct,
            "cha_path_transitive": cand_trans,
            "cha_path_witness_hops": _hop_stats(cand_witnesses),
        },
    }


def _unattributed_bytecode_summary(mapping: list[dict]) -> dict:
    """Strictly separate unattributed IDENTICAL-owner bytecode reachability from attributed mappings."""
    records = []
    pair_keys = set()
    unique_sigs = set()
    unique_path_sigs = set()
    for pair in mapping:
        u_cands = [c for c in (pair.get("unattributed_candidates") or []) if c.get("soot_signature")]
        if not u_cands:
            continue
        pair_keys.add((str(pair.get("owner") or ""), str(pair.get("advisory") or "")))
        for cand in u_cands:
            records.append(cand)
            sig = cand["soot_signature"]
            unique_sigs.add(sig)
            if cand.get("bytecode_reachability") == "CHA_PATH":
                unique_path_sigs.add(sig)
    return {
        "unattributed_candidate_pairs": len(records),
        "unique_unattributed_pairs": len(pair_keys),
        "unique_unattributed_signatures": len(unique_sigs),
        "bytecode_paths": sum(c.get("bytecode_reachability") == "CHA_PATH" for c in records),
        "unique_bytecode_path_signatures": len(unique_path_sigs),
        "bytecode_no_path_observed": sum(
            c.get("bytecode_reachability") == "NO_PATH_OBSERVED" for c in records
        ),
        "bytecode_unverified": sum(
            c.get("bytecode_reachability", "UNVERIFIED") == "UNVERIFIED" for c in records
        ),
    }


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
                   abstention_taxonomy=json.dumps(
                       classify_abstentions(result["report"]) if result.get("report") else {},
                       sort_keys=True,
                   ),
                   ablation_funnel=json.dumps(
                       ablation_funnel(result["report"]) if result.get("report") else {},
                       sort_keys=True,
                   ),
                   depth_entrypoint_breakdown=json.dumps(
                       depth_and_entrypoint_breakdown(result["report"]) if result.get("report") else {},
                       sort_keys=True,
                   ),
                   unverified_reasons=json.dumps(result.get("reasons", {}), sort_keys=True))
        rows.append(row)
    fields = dict.fromkeys(key for row in rows for key in row)
    with tempfile.NamedTemporaryFile(mode="w", dir=output, delete=False, encoding="utf8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    Path(f.name).replace(output / "aggregate.csv")
