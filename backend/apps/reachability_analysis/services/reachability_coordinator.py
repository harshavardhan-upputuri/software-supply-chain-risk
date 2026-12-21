"""Coordinates the four reachability layers and persists findings into the DB cache."""

from collections import Counter
import logging
import os
import re
import threading
import time
from typing import Dict, Any, List, Optional
from django.db import transaction
from django.utils import timezone

from apps.dependency_graph.models import Project, ProjectGraph, ProjectGraphNode, PackageVulnerabilityCache
from apps.reachability_analysis.models import ProjectReachabilityReport, CVEReachabilityFinding
from .github_client import GitHubClient
from .maven_lookup import statuses, cache_rows
from .layer1_scope_filter import Layer1ScopeFilter
from .layer2_import_analyzer import Layer2ImportAnalyzer
from .maven_package_resolver import (
    ClassOwnershipRegistry,
    MavenPackageMapping,
    MavenPackageResolver,
    extract_pom_shade_relocations,
)
from .java_source_parser import JavaSourceParser
from .layer3_callgraph_matcher import Layer3CallGraphMatcher
from .call_graph_builder import CallGraphBuilder
from .dependency_bytecode import DependencyGraph
from .reactor_bytecode import ReactorGraph
from .maven_verification import selected_dependencies, reconcile_findings, verified_graph, evidence_gap
import shutil

from .maven_build_provider import (
    build_verified_reactor,
    MavenBuildError,
)
from .reachability_path_solver import ReachabilityPathSolver, ReachabilityPathResult
from .vulnerability_sink_extractor import VulnerabilitySinkExtractor
from .workspace_manager import RepositoryWorkspaceManager

logger = logging.getLogger(__name__)


def _reason_code(item, metadata, graph, targets, path, ambiguous):
    if metadata.get("version_matches_resolved") is False:
        return "VERSION_MISMATCH"
    if ambiguous:
        return "AMBIGUOUS_OWNERSHIP"
    if item.get("maven_origin") == "GRAPH_ONLY":
        return "GRAPH_ONLY"
    if not item.get("symbols"):
        return "NO_SINK_SYMBOLS"
    if graph.status == "NO_VERIFIABLE_SINK":
        return "UNCONFIRMED_SINK"
    if isinstance(graph, ReactorGraph) and not graph.graphs:
        return "NO_MODULE_GRAPH"
    if graph.status not in ("INDEXED", "MODULES_INDEXED", "PARTIAL"):
        return graph.status
    if not targets:
        return "NO_UNIQUE_METHOD"
    if not path:
        return "NO_CONFIRMED_PATH"
    return "UNCONFIRMED_SINK"


class ReachabilityCoordinator:
    """Orchestrates shared workspace snapshots, 4-layer evaluation, checkpoints, and database persistence."""

    _progress_lock = threading.Lock()
    _progress_by_project: Dict[int, Dict[str, Any]] = {}

    def __init__(
        self,
        github_client: Optional[GitHubClient] = None,
        workspaces_root: Optional[Any] = None,
    ):
        self.github_client = github_client or GitHubClient()
        self.workspace_manager = RepositoryWorkspaceManager(workspaces_root=workspaces_root)

    @classmethod
    def _set_progress(
        cls,
        project_id: int,
        stage: str,
        detail: str,
        percent: int,
        started_at: float,
        current: int = 0,
        total: int = 0,
    ) -> None:
        elapsed = max(0.0, time.perf_counter() - started_at)
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability {elapsed:.1f}s] {stage}: {detail}", flush=True)
        eta_s = round(elapsed * (100 - percent) / percent) if 15 <= percent < 100 else None
        with cls._progress_lock:
            cls._progress_by_project[project_id] = {
                "stage": stage,
                "detail": detail,
                "percent": min(100, max(0, int(percent))),
                "current": current,
                "total": total,
                "elapsed_s": round(elapsed, 1),
                "eta_s": eta_s,
            }

    @classmethod
    def get_progress(cls, project_id: int) -> Dict[str, Any]:
        with cls._progress_lock:
            info = cls._progress_by_project.get(project_id)
            if not info:
                return {
                    "stage": "Initializing",
                    "detail": "Preparing 3-layer reachability pipeline...",
                    "percent": 5,
                    "current": 0,
                    "total": 0,
                    "elapsed_s": 0.0,
                    "eta_s": None,
                }
            return dict(info)

    def analyze_project(
        self,
        project: Project,
        force_refresh: bool = False,
        *,
        resume_workspace_id: Optional[str] = None,
        trusted_maven_build: bool = False,
        scan_resolved_maven: bool = False,
    ) -> Dict[str, Any]:
        """Runs (or resumes / returns cached) 4-layer reachability analysis for a project."""
        started_at = time.perf_counter()
        self.stage_starts = {}
        self.lookup_stats = {}
        self.stage_seconds = {}
        commit_match = re.search(r"\(Commit:\s*([a-fA-F0-9]+)\)", project.description or "")
        ref = commit_match.group(1) if commit_match else "HEAD"
        # 1. Check DB Cache
        # Maven reports lack a frozen external repository and settings identity.
        # Do not reuse them solely by project or mutable HEAD.
        if not force_refresh and not resume_workspace_id and project.ecosystem.upper() != "MAVEN":
            cached_report = (
                ProjectReachabilityReport.objects.filter(
                    project=project, status=ProjectReachabilityReport.STATUS_COMPLETED
                )
                .filter(**({"commit_sha__istartswith": ref} if commit_match else {}))
                .order_by("-updated_at")
                .first()
            )
            if cached_report:
                return self._serialize_report(cached_report, is_cached=True)

        self._set_progress(
            project.id,
            "Collecting CVEs",
            "Gathering vulnerable packages from dependency graph...",
            8,
            started_at,
        )
        self.stage_starts["sinks"] = round(time.perf_counter() - started_at, 3)
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START findings", flush=True)
        # 2. Gather CVEs + Layer 4 Sinks for project from dependency graph
        cve_items = self._get_project_cves(project)
        if not cve_items and project.ecosystem.upper() != "MAVEN":
            # Create a report showing 0 CVEs
            report = ProjectReachabilityReport.objects.create(
                project=project,
                status=ProjectReachabilityReport.STATUS_COMPLETED,
                total_cves=0,
                reachable_cves=0,
                unreachable_cves=0,
                dead_code_pruned_cves=0,
                unverified_cves=0,
                pruning_ratio=0.0,
            )
            return self._serialize_report(report, is_cached=False)

        # 3. Resolve GitHub Repository Coordinates
        coords = GitHubClient.parse_repo_coords(project.homepage) or GitHubClient.parse_repo_coords(project.project_name)
        if not coords:
            report = ProjectReachabilityReport.objects.create(
                project=project,
                status=ProjectReachabilityReport.STATUS_FAILED,
                total_cves=len(cve_items),
                error_message=f"Could not parse valid GitHub repository from '{project.project_name}' or homepage.",
            )
            return self._serialize_report(report, is_cached=False)

        owner, repo_name = coords

        self.stage_starts["workspace"] = round(time.perf_counter() - started_at, 3)
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START workspace", flush=True)
        # 4. Shared Immutable Workspace Acquisition (Download Once, All 4 Layers Share Snapshot)
        self._set_progress(
            project.id,
            "Downloading Repository",
            f"Acquiring complete repository snapshot for {owner}/{repo_name}...",
            18,
            started_at,
            total=len(cve_items),
        )
        snapshot, ws_state = self.workspace_manager.create_or_resume_workspace(
            project_id=project.id,
            owner=owner,
            repo_name=repo_name,
            requested_ref=ref,
            ecosystem=project.ecosystem,
            github_client=self.github_client,
            cve_items=cve_items,
            resume_workspace_id=resume_workspace_id,
        )

        if snapshot.snapshot_source == "FAILED" and not snapshot.snapshot_complete:
            # Retain failed workspace and fail conservatively
            report = ProjectReachabilityReport.objects.create(
                project=project,
                status=ProjectReachabilityReport.STATUS_FAILED,
                total_cves=len(cve_items),
                workspace_id=snapshot.workspace_id,
                workspace_path=str(snapshot.workspace_dir),
                workspace_retained=True,
                commit_sha=snapshot.commit_sha,
                snapshot_checksum=snapshot.snapshot_checksum,
                scan_completeness="FAILED",
                file_inventory_summary=snapshot.inventory_summary,
                layer_status_metadata=ws_state.get("layer_statuses", {}),
                error_message=snapshot.error_message or "Repository snapshot acquisition failed.",
            )
            return self._serialize_report(report, is_cached=False)

        manifests_content: Dict[str, str] = snapshot.manifests_content
        source_files_content: Dict[str, str] = snapshot.source_files_content
        resource_files_content: Dict[str, str] = snapshot.resource_files_content
        scan_gaps: List[str] = list(snapshot.scan_gaps)
        is_source_scan_complete: bool = (snapshot.scan_completeness == "COMPLETE")
        source_root_classification: Dict[str, Any] = snapshot.source_root_classification

        self.stage_starts["analysis"] = round(time.perf_counter() - started_at, 3)
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START analysis", flush=True)
        # 5. Evaluate CVEs across Layers 1, 2, 3, and 4 using shared snapshot + checkpoints
        ws_dir = snapshot.workspace_dir
        eco_upper = (project.ecosystem or "PYPI").upper()
        total_cves_count = len(cve_items)
        has_package_manifest = any(
            m.lower().endswith(("pom.xml", "pyproject.toml", "setup.py", "setup.cfg", "build.gradle", "build.gradle.kts"))
            for m in manifests_content.keys()
        )

        resumed_stage = snapshot.resumed_from_stage
        layer_order = {"": 0, "snapshot": 0, "layer1": 1, "layer2": 2, "layer3": 3, "layer4": 4}
        resumed_rank = layer_order.get(resumed_stage, 0)

        call_graph = None
        compiled = DependencyGraph()
        active = set()
        l1_cache: Dict[str, Dict[str, Any]] = {}
        l2_cache: Dict[str, Dict[str, Any]] = {}
        l2_parsed_java_cache: Dict[str, Any] = {}
        ancestor_scan_cache: Dict[Any, Any] = {}
        evaluated_findings: List[Dict[str, Any]] = []
        reachable_count = 0
        unreachable_count = 0
        dead_code_pruned_count = 0
        unverified_count = 0
        layer_exception = False

        # Reuse the verified source snapshot, but recompute Maven evidence if
        # dependencies, local settings or profiles may have changed.
        if eco_upper == "MAVEN":
            resumed_rank = 0
        try:
            maven_resolution = None
            osv_gaps = []
            if eco_upper == "MAVEN":
                self.stage_starts["maven_resolution"] = round(time.perf_counter() - started_at, 3)
                maven_resolution = Layer1ScopeFilter.analyze_maven_project(manifests_content)
                if maven_resolution.module_trees and project.source_type != "VEX_BENCH":
                    selected = selected_dependencies(maven_resolution)
                    self.stage_starts["resolved_osv"] = round(time.perf_counter() - started_at, 3)
                    resolved, osv_gaps = self._resolved_maven_findings(project, selected, scan_resolved_maven)
                    cve_items = reconcile_findings(cve_items, selected, resolved)
                    total_cves_count = len(cve_items)
                elif not cve_items:
                    osv_gaps.append("Missing resolved Maven application tree")
            self.stage_starts["scope"] = round(time.perf_counter() - started_at, 3)
            # --- Stage: Layer 4 Sink Inventory (pre-extracted, tracked explicitly) ---
            self.workspace_manager.mark_layer_status(ws_dir, ws_state, "layer4", "RUNNING")
            cves_with_sinks = sum(1 for it in cve_items if it.get("symbols"))
            cves_missing_sinks = len(cve_items) - cves_with_sinks
            self.workspace_manager.mark_layer_status(
                ws_dir,
                ws_state,
                "layer4",
                "COMPLETED",
                f"sinks_extracted={cves_with_sinks}/{len(cve_items)}",
            )

            # --- Stage: Layer 1 Scope & Role Analysis ---
            self.workspace_manager.mark_layer_status(ws_dir, ws_state, "layer1", "RUNNING")
            if eco_upper == "MAVEN":
                ws_state["layer_statuses"]["layer1"].update(
                    unresolved_osv=osv_gaps, advisory_origins=dict(Counter(
                        item.get("maven_origin", "GRAPH") for item in cve_items)))
            loaded_l1 = (
                self.workspace_manager.load_layer_checkpoint_data(ws_dir, "layer1_cache")
                if resumed_rank >= 1
                else None
            )
            loaded_l1_deps = (
                self.workspace_manager.load_layer_checkpoint_data(ws_dir, "layer1_active_deps")
                if resumed_rank >= 1
                else None
            )
            active_l1_dep_records: List[Dict[str, str]] = []
            if isinstance(loaded_l1, dict):
                l1_cache = loaded_l1
                if isinstance(loaded_l1_deps, list):
                    active_l1_dep_records = loaded_l1_deps
                maven_resolution = None
            else:
                if maven_resolution is not None:
                    app_deps = getattr(maven_resolution, "application_dependencies", {}) or {}
                    for rec in app_deps.values():
                        role = getattr(rec, "dependency_role", "")
                        if role not in ("TEST_ONLY", "BUILD_PLUGIN", "MANAGED_ONLY", "EXCLUDED"):
                            active_l1_dep_records.append({
                                "ga": rec.canonical_ga.lower(),
                                "coordinate": rec.canonical_ga,
                                "resolved_version": getattr(rec, "resolved_version", "") or "",
                                "classifier": getattr(rec, "classifier", ""),
                                "dep_type": getattr(rec, "dep_type", "jar"),
                            })
                for item in cve_items:
                    pkg = item["package_name"]
                    pkg_ver = item.get("package_version", "")
                    l1_key = f"{pkg}||{pkg_ver}"
                    if l1_key not in l1_cache:
                        l1_cache[l1_key] = Layer1ScopeFilter.evaluate_scope(
                            pkg,
                            manifests_content,
                            ecosystem=project.ecosystem,
                            package_version=pkg_ver,
                            maven_resolution=maven_resolution,
                            graph_context={
                                "graph_relation": item.get("graph_relation"),
                                "graph_depth": item.get("graph_depth"),
                                "is_original_project_package": item.get("is_original_project_package"),
                            },
                        )
                self.workspace_manager.save_layer_checkpoint_data(ws_dir, "layer1_cache", l1_cache)
                self.workspace_manager.save_layer_checkpoint_data(ws_dir, "layer1_active_deps", active_l1_dep_records)
            self.workspace_manager.mark_layer_status(
                ws_dir, ws_state, "layer1", "PARTIAL" if osv_gaps else "COMPLETED",
                f"evaluated_packages={len(l1_cache)}, unresolved_osv={len(osv_gaps)}"
            )

            # --- Stage: Layer 2 Package Resolution, Ownership Registry & Source Scan ---
            self.workspace_manager.mark_layer_status(ws_dir, ws_state, "layer2", "RUNNING")
            self.stage_starts["ownership"] = round(time.perf_counter() - started_at, 3)
            if os.environ.get("REACHABILITY_TRACE") == "1":
                print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START ownership", flush=True)
            l2_package_resolver = (
                MavenPackageResolver(
                    local_repo_dirs=self._discover_maven_repo_dirs(snapshot.snapshot_dir, ws_state.get("snapshot_root")),
                )
                if eco_upper == "MAVEN"
                else None
            )
            l2_pom_relocations = (
                extract_pom_shade_relocations(manifests_content)
                if eco_upper == "MAVEN" and manifests_content
                else []
            )

            # Parse Java CST once for Layer 2 & Layer 3 and build ClassOwnershipRegistry across project + deps
            class_ownership_registry = None
            resolved_artifact_summary: Dict[str, str] = {}
            needs_scan = any(
                r.get("should_continue_pipeline", r["is_production"]) or
                not r.get("is_scope_verified") or r["status"] == "UNVERIFIED"
                for r in l1_cache.values()
            )
            if eco_upper == "MAVEN" and needs_scan:
                proj_cls_index: Dict[str, Dict[str, List[str]]] = {}
                for fp, code in source_files_content.items():
                    if fp.endswith(".java") and code:
                        p_java = JavaSourceParser.parse_java(fp, code)
                        l2_parsed_java_cache[fp] = p_java
                        if p_java.package_name and p_java.declared_types:
                            p_map = proj_cls_index.setdefault(p_java.package_name.lower(), {})
                            for dt in p_java.declared_types:
                                p_map.setdefault(dt, []).append(fp)

                dep_mappings_by_ga: Dict[str, MavenPackageMapping] = {}
                # Resolve active Maven dependencies discovered in Layer 1 + CVE items for full same-pkg disambiguation
                if l2_package_resolver is not None:
                    for rec in active_l1_dep_records:
                        ga = rec.get("ga", "")
                        if ga and ga not in dep_mappings_by_ga:
                            m = l2_package_resolver.resolve_package(
                                package_name=rec.get("coordinate", ga),
                                resolved_version=rec.get("resolved_version", ""),
                                pom_relocations=l2_pom_relocations,
                                l1_metadata={
                                    "classifier": rec.get("classifier", ""),
                                    "dependency_type_packaging": rec.get("dep_type", "jar"),
                                },
                            )
                            dep_mappings_by_ga[ga] = m
                            resolved_artifact_summary[ga] = m.artifact_resolution_status

                active_l1_gas = {r.get("ga", "") for r in active_l1_dep_records if r.get("ga")}
                if l2_package_resolver is not None:
                    for item in cve_items:
                        pkg = item["package_name"]
                        pkg_ver = item.get("package_version", "")
                        l1_r = l1_cache.get(f"{pkg}||{pkg_ver}", {})
                        ga_low = pkg.strip().lower()
                        if (
                            ga_low not in dep_mappings_by_ga
                            and (not active_l1_gas or ga_low in active_l1_gas or l1_r.get("status") == "UNVERIFIED")
                        ):
                            l1_m = l1_r.get("metadata") if isinstance(l1_r.get("metadata"), dict) else {}
                            m = l2_package_resolver.resolve_package(
                                package_name=pkg,
                                resolved_version=l1_r.get("resolved_version") or pkg_ver,
                                raw_data=item.get("raw_data"),
                                pom_relocations=l2_pom_relocations,
                                l1_metadata=l1_m,
                            )
                            dep_mappings_by_ga[ga_low] = m
                            resolved_artifact_summary[ga_low] = m.artifact_resolution_status

                class_ownership_registry = ClassOwnershipRegistry(
                    project_classes_by_pkg=proj_cls_index,
                    dependency_mappings=dep_mappings_by_ga,
                )

            loaded_l2 = (
                self.workspace_manager.load_layer_checkpoint_data(ws_dir, "layer2_cache")
                if resumed_rank >= 2
                else None
            )
            if isinstance(loaded_l2, dict):
                l2_cache = loaded_l2

            self.stage_starts["import_loop"] = round(time.perf_counter() - started_at, 3)
            if os.environ.get("REACHABILITY_TRACE") == "1":
                print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START import_loop", flush=True)
            for item in cve_items:
                pkg = item["package_name"]
                pkg_ver = item.get("package_version", "")
                l1 = l1_cache[f"{pkg}||{pkg_ver}"]
                should_continue_l1 = bool(l1.get("should_continue_pipeline", l1["is_production"]))
                can_exclude_at_l1 = (
                    not should_continue_l1
                    and bool(l1.get("is_scope_verified", False))
                    and l1["status"] != "UNVERIFIED"
                )
                if can_exclude_at_l1:
                    continue
                resolved_ver_l1 = l1.get("resolved_version") or pkg_ver
                source_pom_l1 = l1.get("source_pom") or ""
                l2_cache_key = f"{pkg}||{resolved_ver_l1}||{source_pom_l1}"
                if l2_cache_key not in l2_cache:
                    if os.environ.get("REACHABILITY_TRACE") == "1":
                        print(f"[Layer 2] Scanning {pkg}:{resolved_ver_l1}", flush=True)
                    scan_started = time.perf_counter()
                    l2_cache[l2_cache_key] = Layer2ImportAnalyzer.scan_imports(
                        pkg,
                        source_files_content,
                        ecosystem=project.ecosystem,
                        l1_result=l1,
                        resolved_version=resolved_ver_l1,
                        manifests=manifests_content,
                        resource_files=resource_files_content,
                        raw_data=item.get("raw_data"),
                        scan_complete=is_source_scan_complete,
                        scan_gaps=scan_gaps,
                        parsed_java_cache=l2_parsed_java_cache,
                        package_resolver=l2_package_resolver,
                        pom_relocations=l2_pom_relocations,
                        class_ownership_registry=class_ownership_registry,
                        source_root_classification=source_root_classification,
                        ancestor_scan_cache=ancestor_scan_cache,
                    )
                    if os.environ.get("REACHABILITY_TRACE") == "1":
                        print(f"[Layer 2] DONE {pkg}: {time.perf_counter() - scan_started:.2f}s", flush=True)
            self.workspace_manager.save_layer_checkpoint_data(ws_dir, "layer2_cache", l2_cache)
            ws_state["layer_statuses"]["layer2"]["artifact_resolution"] = resolved_artifact_summary
            self.workspace_manager.mark_layer_status(
                ws_dir, ws_state, "layer2", "COMPLETED", f"scanned_packages={len(l2_cache)}"
            )

            # --- Stage: Layer 3 Call Graph & Path Solver (or load Layer 3 checkpoint) ---
            self.workspace_manager.mark_layer_status(ws_dir, ws_state, "layer3", "RUNNING")
            ambiguous_variant_gas = set()
            if eco_upper == "MAVEN" and l2_cache and source_files_content:
                self.stage_starts["graph_build"] = round(time.perf_counter() - started_at, 3)
                if os.environ.get("REACHABILITY_TRACE") == "1":
                    print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START graph_build", flush=True)
                call_graph = CallGraphBuilder.build(
                    source_files_content, ecosystem="MAVEN", parsed_java_cache=l2_parsed_java_cache,
                    resource_files=resource_files_content)
                self.stage_starts["dependency_bytecode"] = round(time.perf_counter() - started_at, 3)
                if os.environ.get("REACHABILITY_TRACE") == "1":
                    print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START dependency_bytecode", flush=True)
                ga_counts = Counter(r["ga"] for r in active_l1_dep_records if r.get("ga"))
                ambiguous_variant_gas = {ga for ga, cnt in ga_counts.items() if cnt > 1}
                active = set(ga_counts) - ambiguous_variant_gas
                if len(manifests_content) > 1 and sum(p.endswith("pom.xml") for p in manifests_content) > 1:
                    stage = ws_state["layer_statuses"]["layer3"]
                    no_symbols = not any(item.get("symbols") for item in cve_items)
                    # Verified builds require an authenticated sink and a selected
                    # version. Building bytecode cannot supply either prerequisite.
                    no_verified_candidate = trusted_maven_build and not any(
                        item.get("symbols") and item.get("maven_origin") != "GRAPH_ONLY"
                        and item.get("sink_source") in {"OSV_SYMBOLS", "COMMIT_DIFF"}
                        for item in cve_items)
                    if no_symbols or no_verified_candidate:
                        compiled = ReactorGraph()
                        compiled.status = "NO_SINK_SYMBOLS" if no_symbols else "NO_VERIFIABLE_SINK"
                        stage["reader_mode"] = "skipped_no_sinks"
                        compiled.first_failure = {"stage": "mapping", "error": compiled.status}
                    elif trusted_maven_build:
                        compiled = self._verified_bytecode(snapshot, ws_state, maven_resolution,
                                                           call_graph, cve_items, stage)
                    else:
                        stage["reader_mode"] = "isolated_source"
                        compiled = ReactorGraph.build(source_files_content, maven_resolution,
                                                      l2_package_resolver, call_graph,
                                                      snapshot.source_root_classification.get("file_classification"))
                    stage["bytecode_modules"] = compiled.coverage
                    stage["first_failure"] = getattr(compiled, "first_failure", None)
                    edge_count = sum(r.get("edges", 0) for r in compiled.coverage.values())
                elif not any(item.get("symbols") for item in cve_items):
                    compiled.status = "NO_SINK_SYMBOLS"
                    edge_count = 0
                else:
                    compiled = DependencyGraph.build(source_files_content,
                        {ga: m for ga, m in dep_mappings_by_ga.items() if ga in active}, call_graph)
                    edge_count = sum(map(len, compiled.edges.values()))
                ws_state["layer_statuses"]["layer3"].update(
                    bytecode_status=compiled.status, jar_sha256=compiled.digests,
                    bytecode_gaps=sorted(compiled.gaps)[:10],
                    bytecode_edges=edge_count)
            loaded_l3 = (
                self.workspace_manager.load_layer_checkpoint_data(ws_dir, "layer3_findings")
                if resumed_rank >= 3
                else None
            )
            if isinstance(loaded_l3, list) and len(loaded_l3) == total_cves_count:
                evaluated_findings = loaded_l3
                for f in evaluated_findings:
                    v = f.get("verdict")
                    if v == CVEReachabilityFinding.VERDICT_REACHABLE:
                        reachable_count += 1
                    elif v == CVEReachabilityFinding.VERDICT_UNREACHABLE:
                        unreachable_count += 1
                    elif v == CVEReachabilityFinding.VERDICT_DEAD_CODE:
                        dead_code_pruned_count += 1
                    else:
                        unverified_count += 1
            else:
                self.stage_starts["verdicts"] = round(time.perf_counter() - started_at, 3)
                if os.environ.get("REACHABILITY_TRACE") == "1":
                    print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START verdicts", flush=True)
                for idx, item in enumerate(cve_items, start=1):
                    pkg = item["package_name"]
                    pkg_ver = item.get("package_version", "")
                    if idx == 1 or idx % 5 == 0 or idx == total_cves_count:
                        pct = 45 + int((idx / max(total_cves_count, 1)) * 48)
                        self._set_progress(
                            project.id,
                            "Evaluating 4-Layer Pipeline",
                            f"Checking CVE {idx}/{total_cves_count}: {item['cve_id']} ({pkg})",
                            pct,
                            started_at,
                            current=idx,
                            total=total_cves_count,
                        )
                    symbol = item.get("symbol", "")
                    call_chain = []
                    call_chain_string = ""

                    l1 = l1_cache[f"{pkg}||{pkg_ver}"]
                    l1_metadata = l1.get("metadata") if isinstance(l1.get("metadata"), dict) else {}

                    dependency_type = self._classify_dependency_type(
                        item, manifests_content, project.ecosystem, l1_result=l1
                    )

                    should_continue_l1 = bool(l1.get("should_continue_pipeline", l1["is_production"]))
                    is_prod_scope_confirmed = bool(
                        l1.get("is_production_scope_confirmed", l1.get("is_production") and l1.get("is_scope_verified"))
                    ) and l1["status"] != "UNVERIFIED"
                    can_exclude_at_l1 = (
                        not should_continue_l1
                        and bool(l1.get("is_scope_verified", False))
                        and l1["status"] != "UNVERIFIED"
                    )

                    if can_exclude_at_l1:
                        verdict = CVEReachabilityFinding.VERDICT_UNREACHABLE
                        evidence = l1["evidence"]
                        l1_role = l1.get("dependency_role", "")
                        l2_metadata = {"skipped_by_layer1": True, "layer1_scope": l1["status"]}
                        if l1_role == "BUILD_PLUGIN" or l1["status"] == "BUILD_ONLY":
                            l2_status = "SKIPPED_BUILD_SCOPE"
                            l3_status = "SKIPPED_BUILD_SCOPE"
                        elif l1_role in ("MANAGED_ONLY", "EXCLUDED", "OPTIONAL_OMITTED", "ABSENT"):
                            l2_status = "SKIPPED_NOT_IN_GRAPH"
                            l3_status = "SKIPPED_NOT_IN_GRAPH"
                        else:
                            l2_status = "SKIPPED_TEST_SCOPE"
                            l3_status = "SKIPPED_TEST_SCOPE"
                    else:
                        resolved_ver_l1 = l1.get("resolved_version") or pkg_ver
                        source_pom_l1 = l1.get("source_pom") or ""
                        l2 = l2_cache[f"{pkg}||{resolved_ver_l1}||{source_pom_l1}"]
                        l2_status = l2["status"]
                        l2_metadata = l2.get("metadata") if isinstance(l2.get("metadata"), dict) else {}
                        l3_evidence = l2.get("layer3_evidence")

                        if isinstance(compiled, ReactorGraph):
                            targets = compiled.targets(pkg.lower(), item.get("symbols") or [],
                                                       pkg_ver or resolved_ver_l1, l1_metadata.get("classifier") or "")
                        else:
                            targets = compiled.targets(pkg.lower(), item.get("symbols", [])) if eco_upper == "MAVEN" else set()
                        path = compiled.path(targets)
                        if path and l1_metadata.get("version_matches_resolved") is not False:
                            verdict = CVEReachabilityFinding.VERDICT_REACHABLE
                            l3_status = "CALLED"
                            call_chain = path
                            call_chain_string = " -> ".join(h["node_id"] for h in path)
                            if path[0]["file"].endswith(".java"):
                                call_chain_string = f'{path[0]["file"]}:{path[0]["line"]} ' + call_chain_string
                            evidence = "Static JVM invocation path (class hierarchy dispatch): " + call_chain_string
                        elif l2_status == "UNVERIFIED":
                            verdict = CVEReachabilityFinding.VERDICT_UNVERIFIED
                            evidence = l2["evidence"]
                            if scan_gaps and not l2.get("uncertainty_reasons"):
                                evidence = f"{evidence} Coverage gaps: {' '.join(scan_gaps)}"
                            l3_status = "SKIPPED_UNVERIFIED"
                        elif not l2["is_imported"]:
                            dyn_l2_files = l2.get("dynamic_loading_files") or []
                            is_compile_role = (
                                l1.get("dependency_role") == "PRODUCTION_COMPILE"
                                if eco_upper == "MAVEN"
                                else l1["status"] == "RUNTIME"
                            )
                            is_l2_absence_proven = bool(
                                l2.get("is_import_absence_proven", l2_status == "NOT_IMPORTED")
                            ) and not l2.get("is_heuristic_only", False) and not l2.get("parse_failed_files") and not l2.get("scan_incomplete", False) and not l2.get("has_ambiguous_ownership", False)
                            if (
                                eco_upper != "MAVEN" and is_compile_role
                                and is_prod_scope_confirmed
                                and l1.get("is_scope_verified", False)
                                and l1["status"] != "UNVERIFIED"
                                and dependency_type == "DIRECT"
                                and is_source_scan_complete
                                and is_l2_absence_proven
                                and not dyn_l2_files
                            ):
                                verdict = CVEReachabilityFinding.VERDICT_UNREACHABLE
                                evidence = f"{l2['evidence']} Verified unused direct compile/runtime dependency across complete source scan ({len(source_files_content)} files)."
                                l3_status = "SKIPPED_NOT_IMPORTED"
                            else:
                                verdict = CVEReachabilityFinding.VERDICT_UNVERIFIED
                                l3_status = "SKIPPED_UNVERIFIED"
                                reasons = []
                                if eco_upper == "MAVEN" and l1.get("dependency_role") == "PRODUCTION_RUNTIME":
                                    reasons.append(
                                        f"Dependency '{pkg}' has Maven runtime scope; excluded from compile classpath and commonly loaded dynamically/via SPI, so static import absence cannot prove unreachability."
                                    )
                                elif l1["status"] == "PROVIDED":
                                    reasons.append(
                                        f"Dependency '{pkg}' has Maven PROVIDED scope; container/SPI runtime usage cannot be excluded by static import absence alone."
                                    )
                                elif l1["status"] == "SYSTEM":
                                    reasons.append(
                                        f"Dependency '{pkg}' has Maven SYSTEM scope; local/external runtime usage cannot be excluded by static import absence alone."
                                    )
                                elif l1["status"] == "UNVERIFIED":
                                    reasons.append(
                                        f"Scope of '{pkg}' could not be confirmed from project manifests ({l1.get('evidence', '')})."
                                    )
                                if dependency_type == "TRANSITIVE":
                                    reasons.append(
                                        f"'{pkg}' is a transitive dependency; intermediate upstream package call paths were not inspected."
                                    )
                                elif dependency_type == "UNKNOWN":
                                    reasons.append(
                                        f"Direct vs transitive provenance for '{pkg}' could not be established from manifests or dependency graph."
                                    )
                                if not is_source_scan_complete:
                                    reasons.extend(scan_gaps)
                                if dyn_l2_files:
                                    reasons.append(
                                        f"Dynamic import/classloading calls present in {', '.join(dyn_l2_files[:3])} prevent proving absence by static import scan alone."
                                    )
                                evidence = f"{l2['evidence']} Insufficient exclusion evidence (UNVERIFIED): {' '.join(reasons)}"
                        else:
                            # Layer 3: Build call graph lazily only if at least one CVE passes L1 & L2
                            if call_graph is None:
                                self._set_progress(
                                    project.id,
                                    "Layer 3 Call Graph",
                                    f"Building call graph across {len(source_files_content)} source files...",
                                    55,
                                    started_at,
                                    current=idx,
                                    total=total_cves_count,
                                )
                                self.stage_starts["graph_build"] = round(time.perf_counter() - started_at, 3)
                                if os.environ.get("REACHABILITY_TRACE") == "1":
                                    print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START graph_build", flush=True)
                                call_graph = CallGraphBuilder.build(
                                    source_files_content,
                                    ecosystem=project.ecosystem,
                                    parsed_java_cache=l2_parsed_java_cache if eco_upper == "MAVEN" else None,
                                    resource_files=resource_files_content if eco_upper == "MAVEN" else None,
                                )
                            from .vulnerability_sink_extractor import GENERIC_STOPWORDS
                            target_syms = [
                                s for s in item.get("symbols", [])
                                if s and s.strip().lower() not in GENERIC_STOPWORDS
                            ]

                            imported_files = {
                                loc["file"] for loc in l2.get("import_locations", []) if loc.get("file")
                            }
                            solver_dep_type = (
                                dependency_type
                                if dependency_type in ("DIRECT", "TRANSITIVE", "UNKNOWN")
                                else "UNKNOWN"
                            )
                            path_res: ReachabilityPathResult = ReachabilityPathSolver.solve(
                                call_graph=call_graph,
                                target_symbols=target_syms,
                                package_name=pkg,
                                imported_files=imported_files,
                                has_package_manifest=has_package_manifest,
                                is_scan_complete=is_source_scan_complete,
                                dependency_type=solver_dep_type,
                                scan_gaps=scan_gaps,
                                layer2_evidence=l3_evidence,
                            )

                            if path_res.is_reachable:
                                verdict = CVEReachabilityFinding.VERDICT_REACHABLE
                                l3_status = "CALLED"
                            elif path_res.verdict == "DEAD_CODE_PRUNED":
                                verdict = CVEReachabilityFinding.VERDICT_DEAD_CODE
                                l3_status = "CALLED"
                            elif path_res.verdict == "UNREACHABLE":
                                verdict = CVEReachabilityFinding.VERDICT_UNREACHABLE
                                l3_status = "NOT_CALLED"
                            else:
                                verdict = CVEReachabilityFinding.VERDICT_UNVERIFIED
                                l3_status = "UNVERIFIED"

                            evidence = path_res.evidence
                            call_chain = [h.to_dict() for h in path_res.call_chain]
                            call_chain_string = path_res.call_chain_string

                    if eco_upper == "MAVEN" and not can_exclude_at_l1:
                        symbols = item.get("symbols") or []
                        l2_metadata = dict(l2_metadata, sink_source=item.get("sink_source"),
                                           sink_symbols=symbols, bytecode_status=compiled.status,
                                           maven_origin=item.get("maven_origin"), consumers=item.get("consumers", []),
                                           candidate_methods=sorted(targets), preliminary_verdict=verdict,
                                           preliminary_evidence=evidence, candidate_path=path)
                        reason = ""
                        pkg_low = pkg.strip().lower()
                        has_local_ambiguity = (
                            compiled.status == "JAR_CHANGED"
                            or pkg_low in ambiguous_variant_gas
                            or (not path and compiled.has_duplicate_for(pkg_low))
                            or (
                                not path
                                and l2.get("has_ambiguous_ownership")
                                and (not l2.get("is_imported") or verdict == CVEReachabilityFinding.VERDICT_UNREACHABLE)
                            )
                        )
                        if l1_metadata.get("version_matches_resolved") is False:
                            reason = "Finding version differs from the Maven resolution."
                        elif has_local_ambiguity:
                            reason = "Ambiguous class ownership."
                        elif (isinstance(compiled, ReactorGraph)
                              and (trusted_maven_build or getattr(maven_resolution, "module_trees", None)
                                   or len({h.get("file") for h in call_chain if h.get("file")}) > 1)):
                            reason = evidence_gap(item, compiled, targets, path, l1_metadata)
                        elif not symbols:
                            reason = "No vulnerability sink symbol available."
                        elif (not path and len(symbols) == len(targets) == 1
                              and compiled.excludes(targets, active)
                              and l1.get("resolution_completeness") == "COMPLETE"
                              and l1.get("is_production_scope_confirmed")
                              and is_source_scan_complete and l2.get("is_parse_complete")
                              and not l2.get("dynamic_loading_files") and not l2.get("spi_and_config_references")
                              and not call_graph.parse_failed_files and not call_graph.unresolved_dispatch_sites):
                            verdict = CVEReachabilityFinding.VERDICT_UNREACHABLE
                            call_chain, call_chain_string, l3_status = [], "", "NOT_CALLED"
                            evidence = ("No static invocation path from modeled entries on the complete Maven "
                                        "classpath to " + next(iter(targets)) + ".")
                        elif not path and any("(" in s for s in symbols):
                            reason = "No verified invocation for the requested method signature."
                        elif not path and compiled.status in ("INDEXED", "NO_ENTRY") and pkg.lower() in compiled.digests:
                            reason = "No unique static JVM path to the target in the compiled graph."
                        elif not path and symbols and all(s.rsplit(".", 1)[-1][:1].isupper() for s in symbols):
                            reason = "Class-only advisory evidence does not identify a method."
                        elif verdict == "UNREACHABLE":
                            reason = "Source absence cannot exclude calls inside dependencies."
                        if reason:
                            verdict = CVEReachabilityFinding.VERDICT_UNVERIFIED
                            l3_status = "UNVERIFIED"
                            call_chain, call_chain_string = [], ""
                            evidence = reason
                        l2_metadata["sink_precision"] = ("JVM_DESCRIPTOR" if targets and not reason else
                            "SOURCE_SYMBOL" if verdict == "REACHABLE" else "UNCONFIRMED")
                    if verdict == CVEReachabilityFinding.VERDICT_REACHABLE:
                        reachable_count += 1
                    elif verdict == CVEReachabilityFinding.VERDICT_UNREACHABLE:
                        unreachable_count += 1
                    elif verdict == CVEReachabilityFinding.VERDICT_DEAD_CODE:
                        dead_code_pruned_count += 1
                    else:
                        verdict = CVEReachabilityFinding.VERDICT_UNVERIFIED
                        unverified_count += 1
                        if eco_upper == "MAVEN" and not can_exclude_at_l1:
                            l2_metadata["reason_code"] = _reason_code(
                                item, l1_metadata, compiled, targets, path, has_local_ambiguity)

                    evaluated_findings.append({
                        "cve_id": item["cve_id"],
                        "package_name": pkg,
                        "package_version": pkg_ver or l1.get("resolved_version", ""),
                        "vulnerable_symbol": symbol,
                        "layer1_scope": l1["status"],
                        "layer1_metadata": l1_metadata,
                        "layer2_import": l2_status,
                        "layer2_metadata": l2_metadata,
                        "layer3_call": l3_status,
                        "verdict": verdict,
                        "evidence": evidence,
                        "call_chain": call_chain,
                        "call_chain_string": call_chain_string,
                    })
                self.workspace_manager.save_layer_checkpoint_data(ws_dir, "layer3_findings", evaluated_findings)

            cg_parse_failed = list(getattr(call_graph, "parse_failed_files", []) or []) if call_graph else []
            l3_complete = not cg_parse_failed and (
                not isinstance(compiled, ReactorGraph) or compiled.status == "MODULES_INDEXED")
            ws_state["layer_statuses"]["layer3"]["parse_failed_files"] = cg_parse_failed
            self.workspace_manager.mark_layer_status(
                ws_dir,
                ws_state,
                "layer3",
                "COMPLETED" if l3_complete else "PARTIAL",
                f"findings={len(evaluated_findings)}, cg_parse_failed={len(cg_parse_failed)}",
            )
            ep_count = len(getattr(call_graph, "entry_points", []) or []) if call_graph else 0
            self.workspace_manager.mark_layer_status(
                ws_dir,
                ws_state,
                "layer4",
                "COMPLETED" if l3_complete else "PARTIAL",
                f"sinks_extracted={cves_with_sinks}/{len(cve_items)}, proven_entry_points={ep_count}, "
                f"reachable={reachable_count}, unreachable={unreachable_count}, "
                f"dead_code_pruned={dead_code_pruned_count}, unverified={unverified_count}",
            )
        except KeyboardInterrupt:
            layer_exception = True
            ws_state["errors"].append("Analysis interrupted cleanly via KeyboardInterrupt; workspace retained for resume.")
            for st_key in ("layer1", "layer2", "layer3", "layer4"):
                if ws_state.get("layer_statuses", {}).get(st_key, {}).get("status") == "RUNNING":
                    self.workspace_manager.mark_layer_status(ws_dir, ws_state, st_key, "INTERRUPTED")
            try:
                ProjectReachabilityReport.objects.create(
                    project=project,
                    status=ProjectReachabilityReport.STATUS_INTERRUPTED,
                    total_cves=total_cves_count,
                    workspace_id=snapshot.workspace_id,
                    workspace_path=str(ws_dir),
                    workspace_retained=True,
                    commit_sha=snapshot.commit_sha,
                    snapshot_checksum=snapshot.snapshot_checksum,
                    scan_completeness=snapshot.scan_completeness,
                    file_inventory_summary=snapshot.inventory_summary,
                    layer_status_metadata=ws_state.get("layer_statuses", {}),
                    error_message="Analysis interrupted before completion; workspace retained.",
                )
            except Exception:
                pass
            raise
        except Exception as exc:
            layer_exception = True
            ws_state["errors"].append(f"Pipeline stage failure: {exc}")
            for st_key in ("layer1", "layer2", "layer3", "layer4"):
                if ws_state.get("layer_statuses", {}).get(st_key, {}).get("status") == "RUNNING":
                    self.workspace_manager.mark_layer_status(ws_dir, ws_state, st_key, "FAILED", str(exc))
            raise

        self.stage_starts["persistence"] = round(time.perf_counter() - started_at, 3)
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability {time.perf_counter() - started_at:.1f}s] START persistence", flush=True)
        ordered = sorted(self.stage_starts.items(), key=lambda pair: pair[1])
        timings = {name: round(end - start, 3)
                   for (name, start), (_, end) in zip(ordered, ordered[1:])}
        reasons = Counter(f["layer2_metadata"].get("reason_code", "OTHER")
                          for f in evaluated_findings if f["verdict"] == "UNVERIFIED")
        ws_state["layer_statuses"]["layer4"].update(
            stage_seconds=timings, resolved_osv=self.lookup_stats, unverified_reasons=dict(reasons))
        if os.environ.get("REACHABILITY_TRACE") == "1":
            print(f"[Reachability] seconds={timings} OSV={self.lookup_stats} unverified={dict(reasons)}", flush=True)
        # 6. Save Report and Findings to DB Cache inside an atomic transaction
        all_layers_complete = bool(
            not layer_exception
            and is_source_scan_complete
            and ws_state.get("layer_statuses", {}).get("layer1", {}).get("status") == "COMPLETED"
            and ws_state.get("layer_statuses", {}).get("layer2", {}).get("status") == "COMPLETED"
            and ws_state.get("layer_statuses", {}).get("layer3", {}).get("status") == "COMPLETED"
            and ws_state.get("layer_statuses", {}).get("layer4", {}).get("status") == "COMPLETED"
        )
        final_status = (
            ProjectReachabilityReport.STATUS_COMPLETED
            if all_layers_complete
            else ProjectReachabilityReport.STATUS_PARTIAL
        )

        self._set_progress(
            project.id,
            "Completed" if all_layers_complete else "Partial",
            "Saving reachability report...",
            100,
            started_at,
            current=total_cves_count,
            total=total_cves_count,
        )
        total = len(evaluated_findings)
        proven_pruned_count = unreachable_count + dead_code_pruned_count
        pruning_ratio = round((proven_pruned_count / total) * 100, 1) if total > 0 else 0.0

        self.workspace_manager.mark_layer_status(ws_dir, ws_state, "persistence", "RUNNING")
        ws_state.setdefault("layer_statuses", {})["persistence"] = {
            "status": "COMPLETED",
            "updated_at": ws_state.get("updated_at", ""),
        }
        will_retain_workspace = not all_layers_complete

        report = None
        try:
            with transaction.atomic():
                report = ProjectReachabilityReport.objects.create(
                    project=project,
                    status=final_status,
                    total_cves=total,
                    reachable_cves=reachable_count,
                    unreachable_cves=unreachable_count,
                    dead_code_pruned_cves=dead_code_pruned_count,
                    unverified_cves=unverified_count,
                    pruning_ratio=pruning_ratio,
                    scanned_files_count=len(source_files_content),
                    workspace_id=snapshot.workspace_id,
                    workspace_path=str(ws_dir),
                    workspace_retained=will_retain_workspace,
                    commit_sha=snapshot.commit_sha,
                    snapshot_checksum=snapshot.snapshot_checksum,
                    scan_completeness=snapshot.scan_completeness,
                    file_inventory_summary=snapshot.inventory_summary,
                    layer_status_metadata=ws_state.get("layer_statuses", {}),
                    error_message="; ".join(scan_gaps[:5]) if (not all_layers_complete and scan_gaps) else "",
                )

                db_findings = [
                    CVEReachabilityFinding(
                        report=report,
                        cve_id=f["cve_id"],
                        package_name=f["package_name"],
                        package_version=f["package_version"],
                        vulnerable_symbol=f["vulnerable_symbol"],
                        layer1_scope=f["layer1_scope"],
                        layer1_metadata=f.get("layer1_metadata", {}),
                        layer2_import=f["layer2_import"],
                        layer2_metadata=f.get("layer2_metadata", {}),
                        layer3_call=f["layer3_call"],
                        verdict=f["verdict"],
                        evidence=f["evidence"],
                        call_chain=f.get("call_chain", []),
                        call_chain_string=f.get("call_chain_string", ""),
                    )
                    for f in evaluated_findings
                ]
                CVEReachabilityFinding.objects.bulk_create(db_findings)
        except Exception as persist_exc:
            ws_state["errors"].append(f"Report persistence failed: {persist_exc}")
            self.workspace_manager.mark_layer_status(
                ws_dir, ws_state, "persistence", "FAILED", str(persist_exc)
            )
            self.workspace_manager.finalize_and_cleanup(
                ws_dir,
                ws_state,
                all_layers_complete=all_layers_complete,
                report_persisted=False,
            )
            raise

        cleanup_start = time.perf_counter()
        self.stage_seconds = dict(timings, persistence=max(0, round(
            cleanup_start - started_at - self.stage_starts["persistence"], 3)))
        # 7. Delete workspace strictly AFTER report persistence commits AND all 4 layers are complete
        self.workspace_manager.mark_layer_status(ws_dir, ws_state, "persistence", "COMPLETED")
        retained_after_cleanup = self.workspace_manager.finalize_and_cleanup(
            ws_dir,
            ws_state,
            all_layers_complete=all_layers_complete,
            report_persisted=True,
        )
        if report.workspace_retained != retained_after_cleanup:
            report.workspace_retained = retained_after_cleanup
            report.save(update_fields=["workspace_retained"])

        self.stage_seconds["cleanup"] = round(time.perf_counter() - cleanup_start, 3)
        return self._serialize_report(report, is_cached=False)

    @staticmethod
    def _discover_maven_repo_dirs(snapshot_dir: Any, snapshot_root: Optional[Any] = None) -> Optional[List[Any]]:
        """Discover any `.m2` or vendored local Maven repositories inside snapshot plus default `~/.m2`."""
        from pathlib import Path
        dirs = []
        bases = [snapshot_dir]
        if snapshot_root:
            sr_path = Path(snapshot_root)
            if sr_path != snapshot_dir:
                bases.append(sr_path)
        try:
            for base in bases:
                for candidate in (base / ".m2" / "repository", base / "local-repo", base / "repo"):
                    if candidate.is_dir() and candidate not in dirs:
                        dirs.append(candidate)
        except Exception:
            pass
        default_m2 = Path.home() / ".m2" / "repository"
        if dirs:
            if default_m2 not in dirs:
                dirs.append(default_m2)
            return dirs
        return None

    @staticmethod
    def _classify_dependency_type(
        item: Dict[str, Any],
        manifests_content: Dict[str, str],
        ecosystem: str,
        l1_result: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Determines whether a package is DIRECT, TRANSITIVE, or UNKNOWN based on manifests and graph provenance."""
        pkg = item.get("package_name", "")
        eco = (ecosystem or "PYPI").upper()
        rel = (item.get("graph_relation") or "").upper()
        depth = item.get("graph_depth") if item.get("graph_depth") is not None else 0

        if eco == "MAVEN":
            l1 = l1_result or Layer1ScopeFilter.evaluate_scope(
                pkg, manifests_content, ecosystem="MAVEN"
            )
            prov = (l1.get("provenance") or "").upper()
            if prov == "DIRECT":
                return "DIRECT"
            if prov == "TRANSITIVE":
                return "TRANSITIVE"
            if rel == "INDIRECT" or depth >= 2:
                return "TRANSITIVE"
            return "UNKNOWN"

        in_manifests = False
        norm_pkg = Layer1ScopeFilter._normalize_name(pkg)
        for content in (manifests_content or {}).values():
            if content and Layer1ScopeFilter._manifest_declares_package(content, norm_pkg):
                in_manifests = True
                break

        is_orig = bool(item.get("is_original_project_package"))

        if in_manifests or is_orig or rel in ("DIRECT", "ROOT", "SELF") or depth == 1:
            return "DIRECT"
        if rel == "INDIRECT" or depth >= 2:
            return "TRANSITIVE"
        return "UNKNOWN"

    @staticmethod
    def _verified_bytecode(snapshot, state, resolution, source_graph, items, stage):
        stage["reader_mode"] = "verified_build"
        build = None
        def progress(message):
            logger.info("Maven bytecode %s", message)
            if os.environ.get("REACHABILITY_TRACE") == "1":
                print(f"[Maven bytecode] {message}", flush=True)
        try:
            progress("Checking pinned reactor")
            build = build_verified_reactor(snapshot, state, resolution, trusted_build=True)
            outputs, resolver, root = build
            stage.update(build_commit=outputs.commit_sha, build_checksum=outputs.snapshot_checksum,
                         build_image=outputs.image_digest, build_seconds=outputs.elapsed_seconds,
                         java_targets=outputs.java_targets, class_digests=outputs.artifact_digests)
            return verified_graph(snapshot, resolution, source_graph, build, progress,
                                  {s for item in items for s in item.get("symbols", [])})
        except (MavenBuildError, OSError, ValueError) as exc:
            graph = ReactorGraph()
            graph.first_failure = {"stage": "verified_build", "error": str(exc)}
            graph.gaps.add(str(exc))
            return graph
        finally:
            if build:
                shutil.rmtree(root, ignore_errors=True)
                shutil.rmtree(root.parent / (root.name + "_repository"), ignore_errors=True)

    def _resolved_maven_findings(self, project, selected, refresh):
        states, errors, requests = statuses(selected, refresh)
        self.lookup_stats = dict(coordinates=len(selected), requested=requests, errors=len(errors))
        nodes, gaps = [], []
        for (ga, version), consumers in sorted(selected.items()):
            status = states.get((ga, version))
            if (ga, version) in errors:
                gaps.append(ga + ":" + version)
            if status == PackageVulnerabilityCache.STATUS_VULNERABLE:
                depth = min(c["depth"] for c in consumers)
                nodes.append(dict(system="MAVEN", name=ga, version=version, depth=depth,
                                  relation="DIRECT" if depth == 1 else "INDIRECT"))
            elif (ga, version) not in errors and status != PackageVulnerabilityCache.STATUS_NO_KNOWN_VULNERABILITY:
                gaps.append(ga + ":" + version)
        return self._findings_for_nodes(project, nodes), gaps

    def _get_project_cves(self, project: Project) -> List[Dict[str, Any]]:
        """Collects distinct CVE findings associated with the project's dependency graph."""
        latest_graph = (
            ProjectGraph.objects.filter(project=project)
            .order_by("-updated_at")
            .first()
        )
        if not latest_graph:
            return []

        nodes = (
            ProjectGraphNode.objects.filter(project_graph=latest_graph)
            .exclude(version="")
            .values("system", "name", "version", "is_original_project_package", "relation", "depth")
        )
        return self._findings_for_nodes(project, nodes)

    def _findings_for_nodes(self, project, nodes):
        original_pkg_names = {
            p.strip().lower()
            for p in project.packages.values_list("package_name", flat=True)
        }

        cves = []
        seen = set()

        nodes = list(nodes)
        maven = cache_rows(((n["name"], n["version"]) for n in nodes
                            if n["system"].upper() == "MAVEN"), findings=True)
        for n in nodes:
            eco = n["system"].upper()
            cache = maven.get((n["name"], n["version"])) if eco == "MAVEN" else (
                PackageVulnerabilityCache.objects.filter(
                    ecosystem=eco,
                    package_name=n["name"],
                    package_version=n["version"],
                    check_status=PackageVulnerabilityCache.STATUS_VULNERABLE,
                )
                .prefetch_related("findings")
                .first()
            )
            if not cache and eco == "PYPI":
                cache = (
                    PackageVulnerabilityCache.objects.filter(
                        ecosystem="PYPI",
                        package_name__iexact=n["name"],
                        package_version=n["version"],
                        check_status=PackageVulnerabilityCache.STATUS_VULNERABLE,
                    )
                    .prefetch_related("findings")
                    .first()
                )

            if cache:
                is_orig = bool(
                    n.get("is_original_project_package")
                    or n["name"].strip().lower() in original_pkg_names
                )
                for finding in cache.findings.all():
                    cve_key = (finding.vulnerability_id, n["name"], n["version"])
                    if cve_key not in seen:
                        seen.add(cve_key)
                        raw = finding.raw_data if isinstance(finding.raw_data, dict) else {}
                        if eco == "MAVEN" and isinstance(raw.get("affected"), list):
                            raw = dict(raw, affected=[
                                a for a in raw["affected"] if isinstance(a, dict)
                                and (a.get("package") or {}).get("name", n["name"]) == n["name"]
                                and (a.get("package") or {}).get("ecosystem", "Maven").upper() == "MAVEN"
                            ])
                        sink_info = VulnerabilitySinkExtractor.extract_sinks(
                            cve_id=finding.vulnerability_id,
                            advisory_summary=finding.summary or "",
                            advisory_details=raw.get("details", ""),
                            raw_data=raw,
                        )
                        symbols = sink_info.qualified_symbols or sink_info.primary_symbols
                        if not symbols and eco != "MAVEN":
                            symbols = self.extract_vulnerable_symbols(finding)
                        # Benchmark graph versions identify advisory cache entries only.
                        # Layer 1 resolves the installed version from the pinned POM.
                        advisory_only = eco == "MAVEN" and project.source_type == "VEX_BENCH"
                        cves.append({
                            "cve_id": finding.vulnerability_id,
                            "package_name": n["name"],
                            "package_version": "" if advisory_only else n["version"],
                            "symbols": symbols,
                            "sink_source": sink_info.extraction_source,
                            "symbol": ", ".join(symbols[:3]) if symbols else "",
                            "raw_data": raw,
                            "is_original_project_package": is_orig,
                            "graph_relation": (n.get("relation") or "").upper(),
                            "graph_depth": n.get("depth") if n.get("depth") is not None else 0,
                        })
        return cves

    @classmethod
    def extract_vulnerable_symbols(cls, finding) -> List[str]:
        """Extracts proven vulnerable class names, methods, or symbols from CVE advisory text or metadata."""
        symbols = set()
        raw = finding.raw_data if isinstance(finding.raw_data, dict) else {}

        # 1. Explicit symbol in raw_data (e.g. from tests or enriched records)
        if "symbol" in raw and isinstance(raw["symbol"], str) and raw["symbol"].strip():
            symbols.add(raw["symbol"].strip())

        if "symbols" in raw and isinstance(raw["symbols"], list):
            for s in raw["symbols"]:
                if isinstance(s, str) and s.strip():
                    symbols.add(s.strip())

        # Check ecosystem_specific or database_specific in raw
        for aff in raw.get("affected", []):
            if isinstance(aff, dict):
                eco_spec = aff.get("ecosystem_specific", {})
                if isinstance(eco_spec, dict) and "imports" in eco_spec:
                    for imp in eco_spec.get("imports", []):
                        if isinstance(imp, dict) and "symbols" in imp:
                            symbols.update(imp["symbols"])

        # 2. Extract from summary and details
        text_corpus = f"{finding.summary or ''}\n{raw.get('details', '')}"
        if text_corpus.strip():
            # A. Backticked tokens: `ClassName`, `methodName()`, `package.Class`
            backticked = re.findall(r"`([a-zA-Z_][a-zA-Z0-9_\.]*(?:\(\))?)`", text_corpus)
            ignore_tokens = {
                "cve", "true", "false", "null", "none", "maven", "pypi", "github",
                "http", "https", "string", "int", "boolean", "void", "public",
                "private", "protected", "class", "return", "import", "package",
                "build", "builder", "close", "get", "set", "read", "write", "equals",
                "hashcode", "tostring", "getclass", "getmessage", "getbytes", "nexttoken",
                "types", "core", "offset", "length", "value", "key", "entry", "iterator",
                "hasnext", "next", "init", "start", "stop", "reset", "run", "call", "apply",
                "accept", "test", "main", "create", "new", "format", "parse", "dump",
                "readvalue", "writevalue", "readtree", "astext", "asint", "java", "python",
                "object", "exception", "integer", "list", "map", "finddeserializer",
                "getbyname", "isunresolved", "objectmapper", "put", "putall", "add", "addall",
                "remove", "clear", "size", "isempty", "contains", "containskey", "containsvalue",
                "readint", "readobject", "table"
            }
            for token in backticked:
                clean = token.rstrip("()")
                parts = clean.split(".")
                simple_sym = parts[-1]
                if len(simple_sym) >= 3 and simple_sym.lower() not in ignore_tokens:
                    symbols.add(simple_sym)

            # B. Function / method invocations: method()
            func_calls = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]{3,})\(\)", text_corpus)
            for fc in func_calls:
                if fc.lower() not in ignore_tokens:
                    symbols.add(fc)

        return sorted(list(symbols))

    @staticmethod
    def _select_priority_source_files(
        source_files: List[str],
        cve_items: List[Dict[str, Any]],
        owner: str,
        repo_name: str,
        max_files: int = 75,
    ) -> List[str]:
        """Intelligently prioritizes source files relevant to target packages and entry points.
        
        Prevents blind slicing ([:50]) in large repositories (e.g., Apache Hadoop with 7,000+ files),
        ensuring modules actually importing vulnerable dependencies and entry point files are analyzed.
        """
        if len(source_files) <= max_files:
            return source_files

        # 1. Extract package keywords
        stopwords = {
            "org", "com", "io", "net", "java", "py", "python", "pkg", "src", "main", "test",
            owner.lower(), repo_name.lower(),
        }
        keywords = set()
        for item in cve_items:
            pkg = item.get("package_name", "")
            raw = pkg.split(":")[-1]
            if len(raw) >= 3 and raw.lower() not in stopwords:
                keywords.add(raw.lower())
            for chunk in pkg.replace(":", ".").split("."):
                if len(chunk) >= 3 and chunk.lower() not in stopwords:
                    keywords.add(chunk.lower())

        # 2. Score and categorize files
        entrypoint_indicators = {"main", "app", "server", "service", "client", "controller", "endpoint", "handler", "api"}

        target_files = []
        entrypoint_files = []
        other_files = []

        for fpath in source_files:
            f_lower = fpath.lower()
            if any(k in f_lower for k in keywords):
                target_files.append(fpath)
            elif any(ep in f_lower for ep in entrypoint_indicators):
                entrypoint_files.append(fpath)
            else:
                other_files.append(fpath)

        selected = []
        selected.extend(target_files[:40])
        remaining = max_files - len(selected)
        selected.extend(entrypoint_files[:min(25, remaining)])
        remaining = max_files - len(selected)
        if remaining > 0 and other_files:
            step = max(1, len(other_files) // remaining)
            selected.extend(other_files[::step][:remaining])

        return selected[:max_files]

    @staticmethod
    def _serialize_report(report: ProjectReachabilityReport, is_cached: bool = False) -> Dict[str, Any]:
        """Serializes report and per-CVE findings to JSON dict with historical report compatibility."""
        findings_qs = list(report.findings.all())
        findings_data = [
            {
                "cve_id": f.cve_id,
                "package_name": f.package_name,
                "package_version": f.package_version,
                "vulnerable_symbol": f.vulnerable_symbol,
                "layer1_scope": f.layer1_scope,
                "layer1_metadata": getattr(f, "layer1_metadata", None) or {},
                "layer2_import": f.layer2_import,
                "layer2_metadata": getattr(f, "layer2_metadata", None) or {},
                "layer3_call": f.layer3_call,
                "verdict": f.verdict,
                "evidence": f.evidence,
                "call_chain": f.call_chain,
                "call_chain_string": f.call_chain_string,
            }
            for f in findings_qs
        ]

        total_cves = report.total_cves
        reachable_cves = report.reachable_cves
        unreachable_cves = report.unreachable_cves
        dead_code_pruned_cves = getattr(report, "dead_code_pruned_cves", 0) or 0
        unverified_cves = getattr(report, "unverified_cves", 0) or 0

        # Preserve historical report compatibility: pre-migration reports stored DEAD_CODE_PRUNED /
        # UNVERIFIED findings inside `unreachable_cves`. Reconcile from child findings if present.
        if findings_data and (
            dead_code_pruned_cves == 0
            and unverified_cves == 0
            and any(f["verdict"] in ("DEAD_CODE_PRUNED", "UNVERIFIED") for f in findings_data)
        ):
            reachable_cves = sum(1 for f in findings_data if f["verdict"] == "REACHABLE")
            unreachable_cves = sum(1 for f in findings_data if f["verdict"] == "UNREACHABLE")
            dead_code_pruned_cves = sum(1 for f in findings_data if f["verdict"] == "DEAD_CODE_PRUNED")
            unverified_cves = sum(
                1 for f in findings_data
                if f["verdict"] not in ("REACHABLE", "UNREACHABLE", "DEAD_CODE_PRUNED")
            )
            total_cves = len(findings_data)

        proven_pruned_cves = unreachable_cves + dead_code_pruned_cves
        pruning_ratio = round((proven_pruned_cves / total_cves) * 100, 1) if total_cves > 0 else 0.0
        unverified_rate = round((unverified_cves / total_cves) * 100, 1) if total_cves > 0 else 0.0

        return {
            "report_id": report.id,
            "project_id": report.project_id,
            "status": report.status,
            "total_cves": total_cves,
            "reachable_cves": reachable_cves,
            "unreachable_cves": unreachable_cves,
            "dead_code_pruned_cves": dead_code_pruned_cves,
            "unverified_cves": unverified_cves,
            "proven_pruned_cves": proven_pruned_cves,
            "pruning_ratio": pruning_ratio,
            "proven_pruning_ratio": pruning_ratio,
            "unverified_rate": unverified_rate,
            "scanned_files_count": report.scanned_files_count,
            "workspace_id": getattr(report, "workspace_id", "") or "",
            "workspace_retained": bool(getattr(report, "workspace_retained", False)),
            "commit_sha": getattr(report, "commit_sha", "") or "",
            "snapshot_checksum": getattr(report, "snapshot_checksum", "") or "",
            "scan_completeness": getattr(report, "scan_completeness", "COMPLETE") or "COMPLETE",
            "file_inventory_summary": getattr(report, "file_inventory_summary", None) or {},
            "layer_status_metadata": getattr(report, "layer_status_metadata", None) or {},
            "error_message": report.error_message,
            "is_cached": is_cached,
            "created_at": report.created_at.isoformat() if report.created_at else None,
            "findings": findings_data,
        }
