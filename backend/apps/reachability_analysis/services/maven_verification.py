"""Version reconciliation and evidence gates shared by Maven analysis and replay."""
from collections import defaultdict
from .reactor_bytecode import ReactorGraph
from .maven_build_provider import MavenBuildError, PINNED_MAVEN_IMAGE


def selected_dependencies(resolution):
    """Keep consumer membership. Do not promote test-only or reactor dependencies."""
    modules = {m["module"] for m in resolution.modules}
    consumers = defaultdict(list)
    for pom, tree in resolution.module_trees.items():
        if tree.get("dep_type") == "pom":
            continue
        for node in tree["nodes"]:
            if node["scope"] not in ("compile", "runtime") or node["dep_type"] not in ("jar", "bundle"):
                continue
            ga = node["group_id"] + ":" + node["artifact_id"]
            version = node["version"]
            if not version or "${" in version or ga + ":" + version in modules:
                continue
            consumers[ga, version].append(dict(pom=pom, classifier=node.get("classifier") or "",
                                                scope=node["scope"], depth=node["depth"]))
    return dict(consumers)


def reconcile_findings(baseline, selected, resolved_findings):
    """Preserve the graph cohort as evidence. Never transfer a CVE to another version."""
    keyed = {}
    for item in baseline:
        key = item["package_name"], item["package_version"], item["cve_id"]
        keyed[key] = dict(item, maven_origin="GRAPH_ONLY", consumers=[])
    for item in resolved_findings:
        key = item["package_name"], item["package_version"], item["cve_id"]
        if key[:2] not in selected:
            continue
        origin = "GRAPH_AND_MAVEN" if key in keyed else "MAVEN_ONLY"
        keyed[key] = dict(item, maven_origin=origin, consumers=selected[key[:2]])
    return list(keyed.values())


def verified_graph(snapshot, resolution, source_graph, build, progress, symbols):
    outputs, resolver, _ = build
    if (outputs.status != "OUTPUTS_VALIDATED" or outputs.gaps or
            outputs.commit_sha != snapshot.commit_sha or not snapshot.commit_sha or
            outputs.snapshot_checksum != snapshot.snapshot_checksum or not snapshot.snapshot_checksum or
            outputs.image_digest != PINNED_MAVEN_IMAGE):
        raise MavenBuildError("Maven build provenance mismatch")
    expected = {m["source_pom"]: m.get("java_target") for m in resolution.modules
                if m["packaging"] != "pom"}
    if expected != outputs.java_targets or set(expected) != set(outputs.compiled_dirs):
        raise MavenBuildError("Maven build modules or Java targets differ")
    outputs.verify_artifacts()
    graph = ReactorGraph.build({}, resolution, resolver, source_graph, compiled_dirs=outputs.compiled_dirs,
                               progress=progress, sink_symbols=symbols)
    outputs.verify_artifacts()
    resolver.verify_artifacts()
    return graph


def evidence_gap(item, graph, targets, path, metadata):
    """An advisory text token can identify a candidate, never authenticate the sink."""
    if metadata.get("version_matches_resolved") is False:
        return "Finding version differs from the Maven resolution."
    if item.get("maven_origin") == "GRAPH_ONLY":
        return "No confirmed Maven application occurrence with this exact advisory and version."
    if len({c["classifier"] for c in item.get("consumers", [])}) > 1:
        return "Multiple Maven classifiers for the advisory coordinate."
    if not item.get("symbols"):
        return "No vulnerability sink symbol available."
    if not graph.graphs:
        return "No verified module graph. " + str(getattr(graph, "first_failure", graph.status))[:500]
    if not targets:
        return "No unique method declaration for the requested symbols in the selected artifact."
    if not path:
        return "Method candidate found without a verified invocation path from a modeled entry."
    if item.get("sink_source") == "ADVISORY_METADATA":
        return "Static path reaches an advisory text candidate only. Vulnerability sink not confirmed."
    if item.get("sink_source") not in {"OSV_SYMBOLS", "COMMIT_DIFF"}:
        return "Vulnerability sink evidence source unknown."
    return ""

