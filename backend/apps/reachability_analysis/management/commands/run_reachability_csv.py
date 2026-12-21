"""Django management command to run end-to-end graph, OSV, and 4-layer reachability evaluation from a headerless CSV of GitHub URLs."""

import csv
import cProfile
import pstats
from contextlib import contextmanager
import hashlib
import json
import time
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from apps.dependency_graph.models import (
    PackageVulnerabilityCache,
    Project,
    ProjectGraph,
    ProjectGraphEdge,
    ProjectGraphNode,
)
from apps.dependency_graph.services.github_manifest_importer import (
    GitHubManifestImporter,
    parse_github_url,
)
from apps.dependency_graph.services.graph_builder import GraphBuilder
from apps.dependency_graph.services.vulnerability_service import VulnerabilityService
from apps.reachability_analysis.models import ProjectReachabilityReport
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator


PROJECT_SUMMARY_FIELDS = [
    "repository_url",
    "commit_sha",
    "scan_status",
    "scan_completeness",
    "total_dependencies",
    "graph_nodes",
    "graph_edges",
    "total_cves",
    "layer1_in_scope",
    "layer2_imported",
    "layer3_matched",
    "reachable",
    "unreachable",
    "dead_code_pruned",
    "unverified",
    "baseline_flagged",
    "proposed_flagged",
    "pruning_ratio",
    "execution_time_seconds",
]

CVE_DETAILS_FIELDS = [
    "repository_url",
    "commit_sha",
    "cve_id",
    "package_name",
    "package_version",
    "osv_id",
    "layer1_verdict",
    "layer2_verdict",
    "layer3_verdict",
    "layer4_verdict",
    "final_verdict",
    "call_chain",
    "evidence",
    "baseline_verdict",
    "proposed_verdict",
    "ground_truth",
]


IN_SCOPE = {"RUNTIME", "PROVIDED", "SYSTEM"}
SCOPE_SKIPS = {"SKIPPED_TEST_SCOPE", "SKIPPED_BUILD_SCOPE", "SKIPPED_NOT_IN_GRAPH"}


def compute_pipeline_code_hash() -> str:
    """Compute a deterministic SHA-256 digest of graph, OSV, and 4-layer reachability service files."""
    apps_dir = Path(__file__).resolve().parents[3]
    service_dirs = [
        apps_dir / "reachability_analysis" / "services",
        apps_dir / "dependency_graph" / "services",
    ]
    h = hashlib.sha256()
    for sdir in service_dirs:
        if not sdir.is_dir():
            raise CommandError(f"Missing pipeline service directory: {sdir}")
        for py_file in sorted([*sdir.glob("*.py"), *sdir.glob("*.java")]):
            h.update(py_file.name.encode("utf-8"))
            h.update(py_file.read_bytes())
    return h.hexdigest()[:16]


def read_headerless_github_csv(csv_path: Path) -> List[str]:
    """Read GitHub repository URLs from a headerless CSV (one link per row)."""
    if not csv_path.is_file():
        raise CommandError(f"Input CSV file not found: {csv_path}")

    urls: List[str] = []
    seen: set[str] = set()
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if not row:
                continue
            raw = (row[0] or "").strip()
            if not raw or raw.startswith("#"):
                continue
            # Gracefully skip accidental header row if present, while supporting pure headerless input
            if raw.lower() in ("github_links", "github_link", "repository_url", "repo_url", "url"):
                continue
            if raw not in seen:
                seen.add(raw)
                urls.append(raw)
    return urls


def load_ground_truth_map(gt_path: Optional[Path]) -> Dict[Tuple[str, str], str]:
    """Optionally load `(normalized_repo_url, cve_id_upper) -> label` from CSV."""
    if not gt_path or not gt_path.is_file():
        return {}
    gt_map: Dict[Tuple[str, str], str] = {}
    with gt_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            repo_raw = (row.get("repository_url") or row.get("repo_url") or row.get("url") or "").strip()
            cve_raw = (row.get("cve_id") or row.get("osv_id") or "").strip().upper()
            label_raw = (row.get("ground_truth") or row.get("label") or "").strip().upper()
            if not repo_raw or not cve_raw or not label_raw:
                continue
            try:
                _, _, canon = parse_github_url(repo_raw)
                repo_key = canon.lower()
            except ValueError:
                repo_key = repo_raw.rstrip("/").lower()
            gt_map[(repo_key, cve_raw)] = label_raw
    return gt_map


def _normalize_gt_positive(label: str) -> Optional[bool]:
    up = (label or "").strip().upper()
    if up in ("REACHABLE", "EXPLOITABLE", "TRUE_POSITIVE", "TP", "POSITIVE", "1", "TRUE", "VULNERABLE"):
        return True
    if up in ("UNREACHABLE", "NOT_EXPLOITABLE", "DEAD_CODE_PRUNED", "FALSE_POSITIVE", "FP", "NEGATIVE", "0", "FALSE", "SAFE"):
        return False
    return None


def _resolve_cve_alias(osv_id: str, pkg_name: str, pkg_ver: str) -> str:
    """Return CVE alias if OSV advisory is e.g. GHSA-... with a CVE-... alias, else osv_id."""
    if not osv_id or osv_id.upper().startswith("CVE-"):
        return osv_id
    cache = (
        PackageVulnerabilityCache.objects.filter(
            package_name=pkg_name,
            package_version=pkg_ver,
        )
        .prefetch_related("findings")
        .first()
    )
    if cache:
        for f in cache.findings.all():
            if f.vulnerability_id == osv_id and isinstance(f.raw_data, dict):
                for alias in f.raw_data.get("aliases") or []:
                    if isinstance(alias, str) and alias.upper().startswith("CVE-"):
                        return alias.upper()
    return osv_id


def _find_existing_projects(canonical_url: str, owner: str, repo: str) -> List[Project]:
    """Locate existing non-benchmark Project rows matching a GitHub repository."""
    qs = Project.objects.filter(is_benchmark=False, homepage__iexact=canonical_url).order_by("id")
    if qs.exists():
        return list(qs)
    slug = f"{owner}/{repo}"
    qs2 = Project.objects.filter(is_benchmark=False, project_name__iexact=slug).order_by("id")
    if qs2.exists():
        return list(qs2)
    return list(
        Project.objects.filter(is_benchmark=False, project_name__istartswith=f"{slug} (").order_by("id")
    )


def compute_evaluation_metrics(
    *,
    project_rows: List[Dict[str, Any]],
    cve_rows: List[Dict[str, Any]],
    graph_attempted: int,
    graph_succeeded: int,
    code_hash: str,
    force_refresh: bool,
    input_csv: str,
    output_dir: str,
) -> Dict[str, Any]:
    """Compute aggregate research metrics while keeping UNVERIFIED strictly separate from UNREACHABLE."""
    total_repos = len(project_rows)
    completed = sum(1 for r in project_rows if r["scan_status"] == "SUCCESS")
    partial = sum(1 for r in project_rows if r["scan_status"] == "PARTIAL")
    failed = sum(1 for r in project_rows if r["scan_status"] == "FAILED")

    total_graph_nodes = sum(int(r["graph_nodes"]) for r in project_rows)
    total_graph_edges = sum(int(r["graph_edges"]) for r in project_rows)
    projects_with_cves = sum(1 for r in project_rows if int(r["total_cves"]) > 0)

    total_cves = len(cve_rows)
    reachable_cnt = sum(1 for c in cve_rows if c["final_verdict"] == "REACHABLE")
    unreachable_cnt = sum(1 for c in cve_rows if c["final_verdict"] == "UNREACHABLE")
    dead_pruned_cnt = sum(1 for c in cve_rows if c["final_verdict"] == "DEAD_CODE_PRUNED")
    unverified_cnt = sum(1 for c in cve_rows if c["final_verdict"] == "UNVERIFIED")
    proven_pruned_cnt = unreachable_cnt + dead_pruned_cnt

    # Layer-wise counts across all CVE findings
    l1_in_scope = sum(c["layer1_verdict"] in IN_SCOPE for c in cve_rows)
    l1_pruned = sum(c["layer2_verdict"] in SCOPE_SKIPS and c["final_verdict"] == "UNREACHABLE"
                    for c in cve_rows)
    l2_imported = sum(1 for c in cve_rows if c["layer2_verdict"] == "IMPORTED")
    l2_not_imported = sum(1 for c in cve_rows if c["layer2_verdict"] == "NOT_IMPORTED")
    l2_unverified = sum(1 for c in cve_rows if c["layer2_verdict"] == "UNVERIFIED")
    l3_called = sum(1 for c in cve_rows if c["layer3_verdict"] == "CALLED")
    l3_not_called = sum(1 for c in cve_rows if c["layer3_verdict"] == "NOT_CALLED")
    l3_unverified = sum(1 for c in cve_rows if c["layer3_verdict"] == "UNVERIFIED")

    pruning_ratio_pct = round((proven_pruned_cnt / total_cves) * 100.0, 2) if total_cves > 0 else 0.0
    unverified_rate_pct = round((unverified_cnt / total_cves) * 100.0, 2) if total_cves > 0 else 0.0

    # Ground-truth binary classification metrics:
    # CRITICAL: Never count UNVERIFIED as UNREACHABLE; exclude UNVERIFIED cases from binary accuracy unless independently labelled.
    tp = fp = tn = fn = 0
    unverified_with_gt = 0
    labelled_total = 0
    base_tp = base_fp = base_tn = base_fn = 0

    for c in cve_rows:
        gt_bool = _normalize_gt_positive(c.get("ground_truth", ""))
        if gt_bool is None:
            continue
        labelled_total += 1
        verdict = c["final_verdict"]
        if verdict not in ("REACHABLE", "UNREACHABLE", "DEAD_CODE_PRUNED"):
            unverified_with_gt += 1
            continue

        pred_pos = verdict == "REACHABLE"
        if pred_pos and gt_bool:
            tp += 1
        elif pred_pos and not gt_bool:
            fp += 1
        elif (not pred_pos) and (not gt_bool):
            tn += 1
        else:
            fn += 1

        # Baseline flags every OSV-detected CVE in dependency graph as positive
        if gt_bool:
            base_tp += 1
        else:
            base_fp += 1

    evaluated_binary = tp + fp + tn + fn
    if evaluated_binary > 0:
        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
        f1 = round(2 * tp / (2 * tp + fp + fn), 4) if tp + fp + fn else None
        accuracy = round((tp + tn) / evaluated_binary, 4)
        fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else None
        base_fpr = round(base_fp / (base_fp + base_tn), 4) if (base_fp + base_tn) > 0 else None
        fp_reduction = (
            round(((base_fp - fp) / base_fp) * 100.0, 2)
            if base_fp > 0
            else None
        )
    else:
        precision = recall = f1 = accuracy = fpr = base_fpr = fp_reduction = None

    db_engine = settings.DATABASES.get("default", {}).get("ENGINE", "")
    unique_cves = {c["cve_id"] for c in cve_rows if c["cve_id"]}
    unique_pkgs = {(c["package_name"], c["package_version"]) for c in cve_rows if c["package_name"]}

    return {
        "evaluation_timestamp": datetime.now(dt_timezone.utc).isoformat(),
        "configuration": {
            "input_csv": input_csv,
            "output_dir": output_dir,
            "database_engine": db_engine,
            "pipeline_code_hash": code_hash,
            "force_refresh": force_refresh,
            "unverified_excluded_from_binary_metrics": True,
        },
        "dataset_summary": {
            "total_repositories": total_repos,
            "completed_projects": completed,
            "partial_projects": partial,
            "failed_projects": failed,
            "total_cve_findings": total_cves,
        },
        "dependency_graph_metrics": {
            "graph_build_attempted": graph_attempted,
            "graph_build_succeeded": graph_succeeded,
            "graph_construction_success_rate_pct": (
                round((graph_succeeded / graph_attempted) * 100.0, 2) if graph_attempted > 0 else 0.0
            ),
            "total_graph_nodes": total_graph_nodes,
            "total_graph_edges": total_graph_edges,
        },
        "osv_detection_metrics": {
            "projects_with_cves": projects_with_cves,
            "total_cves_detected": total_cves,
            "unique_cve_ids": len(unique_cves),
            "unique_vulnerable_package_versions": len(unique_pkgs),
        },
        "verdict_counts": {
            "reachable": reachable_cnt,
            "unreachable": unreachable_cnt,
            "dead_code_pruned": dead_pruned_cnt,
            "proven_pruned": proven_pruned_cnt,
            "unverified": unverified_cnt,
            "pruning_ratio_pct": pruning_ratio_pct,
            "unverified_rate_pct": unverified_rate_pct,
        },
        "layer_wise_metrics": {
            "layer1": {
                "in_scope": l1_in_scope,
                "pruned_out_of_scope": l1_pruned,
            },
            "layer2": {
                "imported": l2_imported,
                "not_imported": l2_not_imported,
                "unverified": l2_unverified,
            },
            "layer3": {
                "called": l3_called,
                "not_called": l3_not_called,
                "unverified": l3_unverified,
            },
            "layer4": {
                "reachable": reachable_cnt,
                "unreachable": unreachable_cnt,
                "dead_code_pruned": dead_pruned_cnt,
                "unverified": unverified_cnt,
            },
        },
        "baseline_vs_proposed": {
            "baseline_flagged": total_cves,
            "proposed_flagged": reachable_cnt,
            "proposed_proven_pruned": proven_pruned_cnt,
            "proposed_unverified": unverified_cnt,
            "pruning_ratio_pct": pruning_ratio_pct,
        },
        "classification_metrics": {
            "ground_truth_labelled_total": labelled_total,
            "evaluated_binary_cases": evaluated_binary,
            "binary_coverage_pct": round(100 * evaluated_binary / labelled_total, 2) if labelled_total else None,
            "unverified_excluded_count": unverified_with_gt,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "accuracy": accuracy,
            "false_positive_rate": fpr,
            "baseline_false_positive_rate": base_fpr,
            "false_positive_reduction_pct": fp_reduction,
        },
    }


class Command(BaseCommand):
    help = "Run full end-to-end GitHub -> Dependency Graph -> OSV -> 4-Layer Reachability pipeline from a headerless CSV of GitHub links."

    def add_arguments(self, parser):
        parser.add_argument(
            "--input",
            required=True,
            type=str,
            help="Path to headerless CSV file with one GitHub repository URL per row.",
        )
        parser.add_argument(
            "--out",
            type=str,
            default="",
            help="Output directory for project_summary.csv, cve_details.csv, and evaluation_metrics.json.",
        )
        parser.add_argument(
            "--force-refresh",
            action="store_true",
            default=False,
            help="Force rebuilding graphs and re-running reachability even if code hash matches cached DB results.",
        )
        parser.add_argument(
            "--ground-truth",
            type=str,
            default="",
            help="Optional CSV mapping repository_url,cve_id,ground_truth for precision/recall/F1 metrics.",
        )

        parser.add_argument("--limit", type=int, default=0, help="Limit repositories (0 = all).")
        parser.add_argument("--profile", action="store_true", help="Save function-level profiling results.")
        parser.add_argument("--trusted-maven-build", action="store_true",
                            help="Allow the pinned Docker build for explicitly trusted Maven inputs.")

    @contextmanager
    def _timed(self, label):
        start = time.perf_counter()
        self.stdout.write(f"    [START] {label}")
        self.stdout.flush()
        try:
            yield
        except BaseException:
            self.stdout.write(f"    [FAILED] {label}: {time.perf_counter() - start:.3f}s")
            self.stdout.flush()
            raise
        else:
            self.stdout.write(f"    [DONE] {label}: {time.perf_counter() - start:.3f}s")
            self.stdout.flush()

    def handle(self, *args, **options):
        if not options.get("profile"):
            return self._run(*args, **options)
        profiler = cProfile.Profile()
        try:
            profiler.enable()
            return self._run(*args, **options)
        finally:
            profiler.disable()
            profile_dir = self._profile_dir
            profiler.dump_stats(str(profile_dir / "reachability.prof"))
            with (profile_dir / "profile_top.txt").open("w", encoding="utf-8") as fh:
                stats = pstats.Stats(profiler, stream=fh).strip_dirs()
                stats.sort_stats("cumulative").print_stats(60)
                stats.sort_stats("tottime").print_stats(60)
            self.stdout.write(f"Profile saved to {profile_dir}")

    _profile_dir = Path.cwd()

    def _run(self, *args, **options):
        input_path = Path(options["input"]).resolve()
        urls = read_headerless_github_csv(input_path)
        limit = options.get("limit", 0)
        if limit < 0:
            raise CommandError("--limit must be non-negative")
        if limit:
            urls = urls[:limit]
        if not urls:
            raise CommandError(f"No GitHub URLs found in {input_path}")

        out_opt = (options.get("out") or "").strip()
        if out_opt:
            out_dir = Path(out_opt).resolve()
        else:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_dir = Path.cwd() / "evaluation_results" / f"run_{ts}"
        out_dir.mkdir(parents=True, exist_ok=True)
        self._profile_dir = out_dir

        gt_opt = (options.get("ground_truth") or "").strip()
        gt_map = load_ground_truth_map(Path(gt_opt).resolve() if gt_opt else None)
        code_hash = compute_pipeline_code_hash()
        cli_force_refresh = bool(options.get("force_refresh"))

        importer = GitHubManifestImporter()
        graph_builder = GraphBuilder()
        vuln_service = VulnerabilityService()
        coordinator = ReachabilityCoordinator()

        project_rows: List[Dict[str, Any]] = []
        cve_rows: List[Dict[str, Any]] = []
        graph_attempted = 0
        graph_succeeded = 0

        self.stdout.write(
            self.style.NOTICE(
                f"Processing {len(urls)} repository URL(s) | code_hash={code_hash} | out={out_dir}"
            )
        )

        for idx, raw_url in enumerate(urls, start=1):
            t0 = time.perf_counter()
            self.stdout.write(f"[{idx}/{len(urls)}] {raw_url}")
            self.stdout.flush()
            canonical_url = raw_url
            try:
                owner, repo, canonical_url = parse_github_url(raw_url)
            except ValueError as exc:
                elapsed = round(time.perf_counter() - t0, 3)
                self.stderr.write(f"  FAILED invalid URL: {exc}")
                self.stderr.flush()
                project_rows.append(
                    self._failed_project_row(canonical_url, elapsed)
                )
                with self._timed('CSV and metrics export'):
                    self._write_outputs(
                        out_dir=out_dir,
                        project_rows=project_rows,
                        cve_rows=cve_rows,
                        graph_attempted=graph_attempted,
                        graph_succeeded=graph_succeeded,
                        code_hash=code_hash,
                        cli_force_refresh=cli_force_refresh,
                        input_path=input_path,
                    )
                continue

            try:
                self.stdout.write("  -> [1/4] Importing repository manifests...")
                self.stdout.flush()
                with self._timed('Manifest import'):
                    imp_res = importer.import_repository(canonical_url)
                if imp_res.get("status") == "skipped_duplicate":
                    projects = _find_existing_projects(canonical_url, owner, repo)
                else:
                    projects = list(imp_res.get("projects") or [])
                if not projects:
                    raise RuntimeError("No projects imported or matched for repository.")
            except Exception as exc:
                elapsed = round(time.perf_counter() - t0, 3)
                self.stderr.write(f"  FAILED import: {exc}")
                self.stderr.flush()
                project_rows.append(
                    self._failed_project_row(canonical_url, elapsed)
                )
                with self._timed('CSV and metrics export'):
                    self._write_outputs(
                        out_dir=out_dir,
                        project_rows=project_rows,
                        cve_rows=cve_rows,
                        graph_attempted=graph_attempted,
                        graph_succeeded=graph_succeeded,
                        code_hash=code_hash,
                        cli_force_refresh=cli_force_refresh,
                        input_path=input_path,
                    )
                continue

            # Evaluate each imported/discovered project (usually 1 per repo, or per ecosystem)
            for proj in projects:
                proj_t0 = time.perf_counter() if len(projects) > 1 else t0
                metrics = dict(proj.run_metrics or {})
                cached_hash = metrics.get("pipeline_code_hash", "")
                code_changed = (cached_hash != code_hash)
                should_refresh = cli_force_refresh or code_changed

                graph_attempted += 1
                try:
                    self.stdout.write(
                        f"  -> [2/4] Building dependency graph ({proj.project_name}, refresh={should_refresh})..."
                    )
                    self.stdout.flush()
                    with self._timed('Dependency graph construction'):
                        project_graph, _, _ = graph_builder.build_project_graph(
                            proj, force_rebuild=should_refresh
                        )
                    graph_nodes = ProjectGraphNode.objects.filter(project_graph=project_graph).count()
                    graph_edges = ProjectGraphEdge.objects.filter(project_graph=project_graph).count()
                    if project_graph.status in (ProjectGraph.STATUS_COMPLETE, ProjectGraph.STATUS_PARTIAL):
                        graph_succeeded += 1
                except Exception as exc:
                    elapsed = round(time.perf_counter() - proj_t0, 3)
                    self.stderr.write(f"  FAILED graph build ({proj.project_name}): {exc}")
                    self.stderr.flush()
                    project_rows.append(self._failed_project_row(canonical_url, elapsed))
                    with self._timed('CSV and metrics export'):
                        self._write_outputs(
                            out_dir=out_dir,
                            project_rows=project_rows,
                            cve_rows=cve_rows,
                            graph_attempted=graph_attempted,
                            graph_succeeded=graph_succeeded,
                            code_hash=code_hash,
                            cli_force_refresh=cli_force_refresh,
                            input_path=input_path,
                        )
                    continue

                try:
                    self.stdout.write(f"  -> [3/4] Scanning OSV vulnerabilities (nodes={graph_nodes})...")
                    self.stdout.flush()
                    with self._timed('OSV vulnerability scan'):
                        vuln_service.analyze_project_graph(proj.id)
                except Exception as exc:
                    elapsed = round(time.perf_counter() - proj_t0, 3)
                    self.stderr.write(f"  FAILED OSV scan ({proj.project_name}): {exc}")
                    self.stderr.flush()
                    project_rows.append(
                        self._failed_project_row(
                            canonical_url,
                            elapsed,
                            total_deps=proj.packages.count(),
                            graph_nodes=graph_nodes,
                            graph_edges=graph_edges,
                        )
                    )
                    with self._timed('CSV and metrics export'):
                        self._write_outputs(
                            out_dir=out_dir,
                            project_rows=project_rows,
                            cve_rows=cve_rows,
                            graph_attempted=graph_attempted,
                            graph_succeeded=graph_succeeded,
                            code_hash=code_hash,
                            cli_force_refresh=cli_force_refresh,
                            input_path=input_path,
                        )
                    continue

                try:
                    self.stdout.write("  -> [4/4] Running 4-layer reachability analysis...")
                    self.stdout.flush()
                    with self._timed('Four-layer reachability'):
                        report = coordinator.analyze_project(
                            proj, force_refresh=should_refresh,
                            trusted_maven_build=options.get("trusted_maven_build", False),
                            scan_resolved_maven=True,
                        )
                except Exception as exc:
                    elapsed = round(time.perf_counter() - proj_t0, 3)
                    self.stderr.write(f"  FAILED reachability ({proj.project_name}): {exc}")
                    self.stderr.flush()
                    project_rows.append(
                        self._failed_project_row(
                            canonical_url,
                            elapsed,
                            total_deps=proj.packages.count(),
                            graph_nodes=graph_nodes,
                            graph_edges=graph_edges,
                        )
                    )
                    with self._timed('CSV and metrics export'):
                        self._write_outputs(
                            out_dir=out_dir,
                            project_rows=project_rows,
                            cve_rows=cve_rows,
                            graph_attempted=graph_attempted,
                            graph_succeeded=graph_succeeded,
                            code_hash=code_hash,
                            cli_force_refresh=cli_force_refresh,
                            input_path=input_path,
                        )
                    continue

                detail = (report.get("layer_status_metadata") or {}).get("layer4", {})
                if detail.get("stage_seconds"):
                    self.stdout.write(f"  Stage seconds: {getattr(coordinator, 'stage_seconds', {})}")
                    self.stdout.write(f"  Resolved OSV: {detail.get('resolved_osv', {})}")
                    self.stdout.write(f"  UNVERIFIED reasons: {detail.get('unverified_reasons', {})}")
                    bytecode = report["layer_status_metadata"].get("layer3", {})
                    self.stdout.write(f"  Bytecode: {bytecode.get('bytecode_status', 'not run')}")
                    if bytecode.get("first_failure"):
                        self.stdout.write(f"  First failure: {str(bytecode['first_failure'])[:400]}")
                # Persist pipeline_code_hash so subsequent runs reuse cached results unless code changes
                metrics["pipeline_code_hash"] = code_hash
                proj.run_metrics = metrics
                proj.save(update_fields=["run_metrics", "updated_at"])

                elapsed = round(time.perf_counter() - proj_t0, 3)
                findings = list(report.get("findings") or [])
                rep_status = (report.get("status") or "FAILED").upper()
                scan_status = (
                    "SUCCESS"
                    if rep_status == ProjectReachabilityReport.STATUS_COMPLETED
                    else ("PARTIAL" if rep_status == ProjectReachabilityReport.STATUS_PARTIAL else "FAILED")
                )
                comp_raw = (report.get("scan_completeness") or "").upper()
                scan_completeness = "Complete" if (comp_raw == "COMPLETE" and scan_status == "SUCCESS") else "Incomplete"

                l1_in_scope = sum(f.get("layer1_scope") in IN_SCOPE for f in findings)
                l2_imported = sum(1 for f in findings if f.get("layer2_import") == "IMPORTED")
                l3_matched = sum(1 for f in findings if f.get("layer3_call") == "CALLED")

                total_cves = int(report.get("total_cves", len(findings)))
                reachable_cves = int(report.get("reachable_cves", 0))
                unreachable_cves = int(report.get("unreachable_cves", 0))
                dead_code_cves = int(report.get("dead_code_pruned_cves", 0))
                unverified_cves = int(report.get("unverified_cves", 0))
                pruning_ratio = float(report.get("pruning_ratio", 0.0))
                commit_sha = report.get("commit_sha", "") or ""
                total_deps = max(proj.packages.count(), graph_nodes)

                project_rows.append({
                    "repository_url": canonical_url,
                    "commit_sha": commit_sha,
                    "scan_status": scan_status,
                    "scan_completeness": scan_completeness,
                    "total_dependencies": total_deps,
                    "graph_nodes": graph_nodes,
                    "graph_edges": graph_edges,
                    "total_cves": total_cves,
                    "layer1_in_scope": l1_in_scope,
                    "layer2_imported": l2_imported,
                    "layer3_matched": l3_matched,
                    "reachable": reachable_cves,
                    "unreachable": unreachable_cves,
                    "dead_code_pruned": dead_code_cves,
                    "unverified": unverified_cves,
                    "baseline_flagged": total_cves,
                    "proposed_flagged": reachable_cves,
                    "pruning_ratio": pruning_ratio,
                    "execution_time_seconds": elapsed,
                })

                repo_gt_key = canonical_url.rstrip("/").lower()
                for f in findings:
                    osv_id = f.get("cve_id", "")
                    pkg_name = f.get("package_name", "")
                    pkg_ver = f.get("package_version", "")
                    cve_alias = _resolve_cve_alias(osv_id, pkg_name, pkg_ver)
                    gt_val = gt_map.get((repo_gt_key, cve_alias.upper())) or gt_map.get((repo_gt_key, osv_id.upper())) or ""
                    verdict = f.get("verdict", "UNVERIFIED")
                    cve_rows.append({
                        "repository_url": canonical_url,
                        "commit_sha": commit_sha,
                        "cve_id": cve_alias,
                        "package_name": pkg_name,
                        "package_version": pkg_ver,
                        "osv_id": osv_id,
                        "layer1_verdict": f.get("layer1_scope", "UNKNOWN"),
                        "layer2_verdict": f.get("layer2_import", "UNKNOWN"),
                        "layer3_verdict": f.get("layer3_call", "UNKNOWN"),
                        "layer4_verdict": verdict,
                        "final_verdict": verdict,
                        "call_chain": f.get("call_chain_string", ""),
                        "evidence": f.get("evidence", ""),
                        "baseline_verdict": "FLAGGED",
                        "proposed_verdict": verdict,
                        "ground_truth": gt_val,
                    })

                self.stdout.write(
                    f"  -> Completed in {elapsed}s | status={scan_status} | CVEs={total_cves} | "
                    f"REACHABLE={reachable_cves} | UNREACHABLE={unreachable_cves} | "
                    f"DEAD_CODE={dead_code_cves} | UNVERIFIED={unverified_cves}"
                )
                self.stdout.flush()
                with self._timed('CSV and metrics export'):
                    self._write_outputs(
                        out_dir=out_dir,
                        project_rows=project_rows,
                        cve_rows=cve_rows,
                        graph_attempted=graph_attempted,
                        graph_succeeded=graph_succeeded,
                        code_hash=code_hash,
                        cli_force_refresh=cli_force_refresh,
                        input_path=input_path,
                    )

        with self._timed('CSV and metrics export'):
            summary_csv, details_csv, metrics_json = self._write_outputs(
                out_dir=out_dir,
                project_rows=project_rows,
                cve_rows=cve_rows,
                graph_attempted=graph_attempted,
                graph_succeeded=graph_succeeded,
                code_hash=code_hash,
                cli_force_refresh=cli_force_refresh,
                input_path=input_path,
            )

        self.stdout.write(
            self.style.SUCCESS(
                f"Done! Wrote:\n"
                f"  - {summary_csv}\n"
                f"  - {details_csv}\n"
                f"  - {metrics_json}"
            )
        )

    @staticmethod
    def _write_outputs(
        *,
        out_dir: Path,
        project_rows: List[Dict[str, Any]],
        cve_rows: List[Dict[str, Any]],
        graph_attempted: int,
        graph_succeeded: int,
        code_hash: str,
        cli_force_refresh: bool,
        input_path: Path,
    ) -> Tuple[Path, Path, Path]:
        summary_csv = out_dir / "project_summary.csv"
        with summary_csv.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=PROJECT_SUMMARY_FIELDS)
            writer.writeheader()
            writer.writerows(project_rows)

        details_csv = out_dir / "cve_details.csv"
        with details_csv.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=CVE_DETAILS_FIELDS)
            writer.writeheader()
            writer.writerows(cve_rows)

        eval_metrics = compute_evaluation_metrics(
            project_rows=project_rows,
            cve_rows=cve_rows,
            graph_attempted=graph_attempted,
            graph_succeeded=graph_succeeded,
            code_hash=code_hash,
            force_refresh=cli_force_refresh,
            input_csv=str(input_path),
            output_dir=str(out_dir),
        )
        metrics_json = out_dir / "evaluation_metrics.json"
        metrics_json.write_text(json.dumps(eval_metrics, indent=2), encoding="utf-8")
        return summary_csv, details_csv, metrics_json

    @staticmethod
    def _failed_project_row(
        repo_url: str,
        elapsed: float,
        *,
        total_deps: int = 0,
        graph_nodes: int = 0,
        graph_edges: int = 0,
    ) -> Dict[str, Any]:
        return {
            "repository_url": repo_url,
            "commit_sha": "",
            "scan_status": "FAILED",
            "scan_completeness": "Incomplete",
            "total_dependencies": total_deps,
            "graph_nodes": graph_nodes,
            "graph_edges": graph_edges,
            "total_cves": 0,
            "layer1_in_scope": 0,
            "layer2_imported": 0,
            "layer3_matched": 0,
            "reachable": 0,
            "unreachable": 0,
            "dead_code_pruned": 0,
            "unverified": 0,
            "baseline_flagged": 0,
            "proposed_flagged": 0,
            "pruning_ratio": 0.0,
            "execution_time_seconds": elapsed,
        }
