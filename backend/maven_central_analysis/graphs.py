"""Bridge resolved Maven trees and the original deps.dev graph and OSV services."""
from collections import defaultdict
from functools import lru_cache
from types import SimpleNamespace

from django.conf import settings
from django.core.management import call_command
from django.db import connection

from apps.dependency_graph.models import (
    PackageGraphCache, PackageGraphNode, PackageGraphEdge, Project, ProjectPackage,
    PackageVulnerabilityCache, VulnerabilityFinding,
)
from apps.dependency_graph.services.graph_builder import GraphBuilder
from apps.dependency_graph.services.osv_client import OSVDevClient, OSVDevAPIError
from apps.dependency_graph.services.vulnerability_service import VulnerabilityService
from apps.vulnerability_analysis.services.mapper import check_osv_affected_version


@lru_cache(maxsize=1)
def prepare_database():
    if not hasattr(settings, "GRAPH_DB") or connection.settings_dict["NAME"] != settings.GRAPH_DB:
        raise RuntimeError("Run the Maven Central CLI in its isolated research settings")
    call_command("migrate", "dependency_graph", interactive=False, verbosity=0)


class ResolvedTree:
    """Supply the GraphBuilder cache interface without polluting the deps.dev cache."""

    def __init__(self, own, nodes):
        self.nodes, self.edges = [], []
        stack = []
        for index, (gav, node) in enumerate([(own, {"depth": 0}), *nodes.items()]):
            depth = node["depth"]
            if depth > len(stack) or (index and depth < 1):
                raise ValueError(f"Invalid Maven tree depth for {gav}")
            del stack[depth:]
            if stack:
                self.edges.append(PackageGraphEdge(from_node_index=stack[-1], to_node_index=index))
            stack.append(index)
            name, version = gav.rsplit(":", 1)
            relation = "SELF" if not depth else "DIRECT" if depth == 1 else "INDIRECT"
            self.nodes.append(PackageGraphNode(node_index=index, system="MAVEN", name=name,
                                               version=version, relation=relation))

    def get_or_fetch_package_graph(self, **kwargs):
        return SimpleNamespace(status=PackageGraphCache.STATUS_COMPLETE,
                               nodes=SimpleNamespace(all=lambda: self.nodes),
                               edges=SimpleNamespace(all=lambda: self.edges)), True


def build(own, resolved=None):
    name, version = own.rsplit(":", 1)
    source = "MAVEN_TREE" if resolved is not None else "DEPS_DEV"
    project, _ = Project.objects.get_or_create(
        ecosystem="MAVEN", project_name=f"{source}/{own}",
        defaults=dict(project_type="MAVEN", source_type=source, package_count=1, version_count=1))
    ProjectPackage.objects.get_or_create(project=project, package_name=name, version=version,
                                         relation_type="ROOT")
    # Bypass package cache for the Maven view, even if deps.dev has the same root.
    graph, cached, stats = GraphBuilder(cache_manager=resolved).build_project_graph(
        project, force_rebuild=resolved is not None)
    warnings = list(stats["fetch_errors"])
    if resolved is None:
        entry = PackageGraphCache.objects.filter(ecosystem="MAVEN", package_name=name, version=version).first()
        if entry and entry.error_message:
            warnings.append(entry.error_message)
    depths = {f"{n.name}:{n.version}": n.depth for n in graph.nodes.all()
              if not n.is_original_project_package}
    edges = sorted((f"{e.source_name}:{e.source_version}", f"{e.target_name}:{e.target_version}")
                   for e in graph.edges.all())
    return dict(project_id=project.pk, graph_id=graph.pk, root=own, status=graph.status,
                cached=cached, warnings=sorted(set(warnings)), depths=depths, edges=edges,
                direct=sum(d == 1 for d in depths.values()), transitive=sum(d > 1 for d in depths.values()))


def compare(original, maven, nodes):
    if original["status"] != "COMPLETE" or original["warnings"]:
        return {"status": "UNVERIFIED", "reasons": original["warnings"] or [original["status"]]}
    first, second = original["depths"], maven["depths"]
    only_maven = sorted(second.keys() - first.keys())
    by_name = defaultdict(list)
    for gav in first:
        by_name[gav.rsplit(":", 1)[0]].append(gav)
    return dict(status="COMPARED",
                only_original=sorted(first.keys() - second.keys()),
                only_maven={g: dict(scope=nodes[g]["scope"], optional=nodes[g]["optional"],
                                    other_versions=by_name[g.rsplit(":", 1)[0]]) for g in only_maven},
                depth_changes={g: [first[g], second[g]] for g in sorted(first.keys() & second.keys())
                               if first[g] != second[g]},
                edges_only_original=sorted(set(original["edges"]) - set(maven["edges"])),
                edges_only_maven=sorted(set(maven["edges"]) - set(original["edges"])))


def scan(graph, snapshot=None):
    """Use the original service (or an offline OSV snapshot) and retain version-verified aliases."""
    if snapshot is not None:
        checks, pairs = {}, set()
        for gav in sorted(graph["depths"]):
            name, version = gav.rsplit(":", 1)
            parts = name.split(":")
            reason = None
            classifier = None
            osv_name = name
            if version.upper().endswith("-SNAPSHOT"):
                reason = "Unpinned version"
            elif len(parts) == 3 and all(parts):
                osv_name = f"{parts[0]}:{parts[1]}"
                classifier = parts[2]
            elif len(parts) != 2 or not all(parts):
                reason = "Unsupported Maven coordinate"
            advisories = []
            if not reason:
                for doc in snapshot.query_package(osv_name, version):
                    ids = sorted({a for a in [doc["id"], *doc.get("aliases", [])] if a.startswith("CVE-")})
                    advisories.append(dict(id=doc["id"], status="AFFECTED", cves=ids))
                    pairs.update((gav, alias) for alias in ids or [doc["id"]])
            affected = any(a["status"] == "AFFECTED" for a in advisories)
            entry = dict(status="UNVERIFIED" if reason else "AFFECTED" if affected else "NO_MATCH",
                         advisories=advisories, reason=reason)
            if classifier:
                entry["classifier"] = classifier
                entry["osv_package"] = osv_name
            checks[gav] = entry
        graph["affected_pairs"] = sorted(pairs)
        graph["cves"] = sorted({a for _, a in pairs if a.startswith("CVE-")})
        graph["affected_dependencies"] = sorted({g for g, _ in pairs})
        graph["affected_direct"] = sum(graph["depths"][g] == 1 for g in graph["affected_dependencies"])
        graph["affected_transitive"] = len(graph["affected_dependencies"]) - graph["affected_direct"]
        return checks

    result = VulnerabilityService().analyze_project_graph(graph["project_id"])
    if result.get("error"):
        raise ValueError(result["error"])
    checks, pairs = {}, set()
    osv_client = None
    classifier_cache = {}
    for item in result["packages"]:
        name, version = item["package_name"], item["package_version"]
        gav = f"{name}:{version}"
        if gav not in graph["depths"]:  # root is scanned by the service, never counted
            continue
        reason = item.get("error")
        if item["check_status"] == PackageVulnerabilityCache.STATUS_ERROR:
            reason = reason or "OSV lookup failed"
        classifier = None
        osv_name = name
        parts = name.split(":")
        if version.upper().endswith("-SNAPSHOT"):
            reason = "Unpinned version"
        elif len(parts) == 3 and all(parts):
            osv_name = f"{parts[0]}:{parts[1]}"
            classifier = parts[2]
        elif len(parts) != 2 or not all(parts):
            reason = "Unsupported Maven coordinate"
        advisories = []
        raw_docs = []
        if not reason and item["findings"]:
            docs = list(VulnerabilityFinding.objects.filter(
                cache__ecosystem="MAVEN", cache__package_name=name, cache__package_version=version,
                vulnerability_id__in=[f["vulnerability_id"] for f in item["findings"]]
            ).values_list("raw_data", flat=True))
            if len(docs) != len(item["findings"]):
                reason = "Incomplete cached OSV evidence"
            raw_docs = docs
        elif not reason and classifier:
            # VulnerabilityService queries group:artifact:classifier, which OSV does not index.
            # Fall back to the canonical group:artifact coordinate with version checking.
            cache_key = (osv_name, version)
            if cache_key not in classifier_cache:
                if osv_client is None:
                    osv_client = OSVDevClient()
                try:
                    classifier_cache[cache_key] = (osv_client.query_vulnerabilities("MAVEN", osv_name, version), None)
                except OSVDevAPIError as exc:
                    classifier_cache[cache_key] = ([], f"OSV lookup failed for {osv_name}: {exc}")
            raw_docs, lookup_err = classifier_cache[cache_key]
            if lookup_err:
                reason = lookup_err
        if not reason:
            for doc in raw_docs:
                if not doc:
                    reason = "Missing OSV document"
                    continue
                if doc.get("withdrawn"):
                    continue
                state = check_osv_affected_version([doc], osv_name, version)
                ids = sorted({a for a in [doc["id"], *doc.get("aliases", [])] if a.startswith("CVE-")})
                advisories.append(dict(id=doc["id"], status=state, cves=ids))
                if state == "AFFECTED":
                    pairs.update((gav, alias) for alias in ids or [doc["id"]])
                elif state != "NOT_AFFECTED":
                    reason = state
        affected = any(a["status"] == "AFFECTED" for a in advisories)
        entry = dict(status="UNVERIFIED" if reason else "AFFECTED" if affected else "NO_MATCH",
                     advisories=advisories, reason=reason)
        if classifier:
            entry["classifier"] = classifier
            entry["osv_package"] = osv_name
        checks[gav] = entry
    if checks.keys() != graph["depths"].keys():
        raise ValueError("OSV service returned incomplete dependency coverage")
    graph["affected_pairs"] = sorted(pairs)
    graph["cves"] = sorted({a for _, a in pairs if a.startswith("CVE-")})
    graph["affected_dependencies"] = sorted({g for g, _ in pairs})
    graph["affected_direct"] = sum(graph["depths"][g] == 1 for g in graph["affected_dependencies"])
    graph["affected_transitive"] = len(graph["affected_dependencies"]) - graph["affected_direct"]
    return checks

