"""REST API views for dependency graph backend."""

import logging
import time
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404
from rest_framework import generics, status
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Project, ProjectGraph, ProjectGraphNode, ProjectGraphEdge
from .serializers import (
    ProjectListSerializer,
    ProjectDetailSerializer,
    ProjectGraphSummarySerializer,
    ProjectGraphNodeSerializer,
    ProjectGraphEdgeSerializer,
)
from .services.graph_builder import GraphBuilder
from .services.cache_manager import CacheManager
from .services.github_manifest_importer import GitHubManifestImporter
from .services.project_importer import ProjectImporterService
from .services.vulnerability_service import VulnerabilityService

logger = logging.getLogger(__name__)


class ProjectListPagination(PageNumberPagination):
    page_size = 20
    page_size_query_param = "page_size"
    max_page_size = 200


class ProjectListAPIView(generics.ListAPIView):
    """GET /api/projects/ - Paginated project listing with search and ecosystem filtering."""

    serializer_class = ProjectListSerializer
    pagination_class = ProjectListPagination

    def get_queryset(self):
        include_benchmark = self.request.query_params.get("include_benchmark", "false").lower() in ("true", "1")
        queryset = Project.objects.all() if include_benchmark else Project.objects.filter(is_benchmark=False)
        queryset = queryset.order_by("id")
        ecosystem = self.request.query_params.get("ecosystem")
        if ecosystem:
            queryset = queryset.filter(ecosystem__iexact=ecosystem.strip())

        search = self.request.query_params.get("search")
        if search:
            queryset = queryset.filter(project_name__icontains=search.strip())

        return queryset

    def list(self, request, *args, **kwargs):
        queryset = self.filter_queryset(self.get_queryset())

        # Collect candidate project IDs to fetch vulnerability summaries
        project_ids = list(queryset.values_list("id", flat=True))
        vuln_summaries = VulnerabilityService.get_projects_vulnerability_summary(project_ids)

        # Sort order:
        # Analyzed projects first:
        #   - 'vulnerable' (priority 0, highest findings first)
        #   - 'safe' (priority 1)
        # Followed by unanalyzed projects:
        #   - 'not_analyzed' (priority 2)
        # Within each tier, order by project.id ascending
        def sort_key(p):
            summary = vuln_summaries.get(p.id, {})
            status = summary.get("vulnerability_status", "not_analyzed")
            findings = summary.get("findings_count", 0)
            if status == "vulnerable":
                return (0, -findings, p.id)
            elif status == "safe":
                return (1, 0, p.id)
            else:
                return (2, 0, p.id)

        sorted_projects = sorted(queryset, key=sort_key)

        page = self.paginate_queryset(sorted_projects)
        if page is not None:
            serializer = self.get_serializer(page, many=True, context={"vulnerability_summaries": vuln_summaries})
            return self.get_paginated_response(serializer.data)

        serializer = self.get_serializer(sorted_projects, many=True, context={"vulnerability_summaries": vuln_summaries})
        return Response(serializer.data)


class ProjectDetailAPIView(generics.RetrieveDestroyAPIView):
    """GET /api/projects/{id}/ - Project metadata and original packages list.
    DELETE /api/projects/{id}/ - Remove a non-benchmark project from the database.
    """

    queryset = Project.objects.prefetch_related("packages").all()
    serializer_class = ProjectDetailSerializer
    lookup_field = "id"

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        vuln_summaries = VulnerabilityService.get_projects_vulnerability_summary([instance.id])
        serializer = self.get_serializer(instance, context={"vulnerability_summaries": vuln_summaries})
        return Response(serializer.data)

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        if instance.is_benchmark:
            return Response(
                {"error": "Benchmark projects (VEX-Bench) are protected and cannot be deleted."},
                status=status.HTTP_403_FORBIDDEN,
            )
        project_id = instance.id
        project_name = instance.project_name
        instance.delete()
        return Response(
            {"message": f"Removed project '{project_name}' from database.", "id": project_id},
            status=status.HTTP_200_OK,
        )


class ProjectDependencyGraphAPIView(APIView):
    """Endpoints for constructing and retrieving project dependency graphs.

    POST /api/projects/{id}/dependency-graph/ - Build or retrieve cached graph
    GET  /api/projects/{id}/dependency-graph/ - Retrieve graph summary and paginated nodes/edges
    """

    def post(self, request, id: int):
        project = get_object_or_404(Project, id=id)

        # Check for force_rebuild option
        force_rebuild = False
        if request.data and isinstance(request.data, dict):
            force_rebuild = bool(request.data.get("force_rebuild", False))
        if not force_rebuild:
            force_rebuild = request.query_params.get("force_rebuild", "false").lower() in ("true", "1")

        builder = GraphBuilder()
        start_ts = time.perf_counter()
        try:
            graph, was_cached, stats = builder.build_project_graph(
                project=project,
                force_rebuild=force_rebuild,
            )
        except Exception as e:
            logger.exception("Failed to build dependency graph for project %s", id)
            return Response(
                {"error": f"Failed to build graph: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        graph_elapsed_ms = round((time.perf_counter() - start_ts) * 1000, 2)
        metrics = dict(project.run_metrics or {})
        metrics["nodes_count"] = graph.total_node_count
        metrics["edges_count"] = graph.edge_count
        metrics["graph_elapsed_ms"] = graph_elapsed_ms
        metrics["elapsed_ms"] = round(
            metrics.get("graph_elapsed_ms", 0)
            + metrics.get("vuln_elapsed_ms", 0)
            + metrics.get("reachability_elapsed_ms", 0),
            2,
        )
        project.run_metrics = metrics
        project.save(update_fields=["run_metrics", "updated_at"])

        summary_data = ProjectGraphSummarySerializer(graph).data
        response_payload = {
            "graph": summary_data,
            "was_cached": was_cached,
            "stats": stats,
        }

        # Return appropriate status code
        if graph.status == ProjectGraph.STATUS_FAILED:
            return Response(response_payload, status=status.HTTP_424_FAILED_DEPENDENCY)

        return Response(response_payload, status=status.HTTP_200_OK if was_cached else status.HTTP_201_CREATED)

    def get(self, request, id: int):
        project = get_object_or_404(Project, id=id)
        graph = (
            ProjectGraph.objects.filter(project=project)
            .order_by("-updated_at")
            .first()
        )

        if not graph:
            return Response(
                {
                    "detail": "No dependency graph has been built for this project yet. Trigger POST /api/projects/{id}/dependency-graph/ first."
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        # Pagination for nodes
        try:
            nodes_page_num = int(request.query_params.get("nodes_page", 1))
            nodes_page_size = min(int(request.query_params.get("nodes_page_size", 50)), 200)
        except ValueError:
            nodes_page_num = 1
            nodes_page_size = 50

        # Pagination for edges
        try:
            edges_page_num = int(request.query_params.get("edges_page", 1))
            edges_page_size = min(int(request.query_params.get("edges_page_size", 50)), 200)
        except ValueError:
            edges_page_num = 1
            edges_page_size = 50

        nodes_qs = graph.nodes.order_by("depth", "name", "version")
        edges_qs = graph.edges.order_by("source_name", "target_name")

        nodes_paginator = Paginator(nodes_qs, nodes_page_size)
        edges_paginator = Paginator(edges_qs, edges_page_size)

        nodes_page = nodes_paginator.get_page(nodes_page_num)
        edges_page = edges_paginator.get_page(edges_page_num)

        summary = ProjectGraphSummarySerializer(graph).data

        return Response({
            "graph": summary,
            "nodes": {
                "total_count": nodes_paginator.count,
                "total_pages": nodes_paginator.num_pages,
                "current_page": nodes_page.number,
                "page_size": nodes_page_size,
                "results": ProjectGraphNodeSerializer(nodes_page.object_list, many=True).data,
            },
            "edges": {
                "total_count": edges_paginator.count,
                "total_pages": edges_paginator.num_pages,
                "current_page": edges_page.number,
                "page_size": edges_page_size,
                "results": ProjectGraphEdgeSerializer(edges_page.object_list, many=True).data,
            },
        })


class CacheStatsAPIView(APIView):
    """GET /api/dependency-graph/cache-stats/ - Retrieve package graph cache statistics."""

    def get(self, request):
        stats = CacheManager.get_cache_statistics()
        return Response(stats, status=status.HTTP_200_OK)


class ImportBatchProjectsAPIView(APIView):
    """POST /api/projects/import-batch/ or /api/projects/import-next/
    
    Accepts:
        count: integer (number of projects to import, default 1)
        ecosystem: string ('MAVEN', 'PYPI', or 'ALL', default 'ALL')
    """

    def post(self, request):
        raw_count = request.data.get("count", 1)
        try:
            count = max(1, min(int(raw_count), 100))
        except (ValueError, TypeError):
            count = 1

        ecosystem = request.data.get("ecosystem", "ALL")
        if isinstance(ecosystem, str):
            ecosystem = ecosystem.strip().upper()
        else:
            ecosystem = "ALL"

        default_auto_build = False if "import-next" in request.path else True
        auto_build = request.data.get("auto_build", default_auto_build)
        if isinstance(auto_build, str):
            auto_build = auto_build.lower() in ("true", "1")
        else:
            auto_build = bool(auto_build)

        importer = ProjectImporterService()
        try:
            projects, is_end, info = importer.import_batch_projects(
                count=count, ecosystem=ecosystem, auto_build=auto_build
            )
        except FileNotFoundError as e:
            logger.error("Dataset file error: %s", e)
            return Response(
                {"error": str(e)},
                status=status.HTTP_404_NOT_FOUND,
            )
        except Exception as e:
            logger.exception("Failed to import projects: %s", e)
            return Response(
                {"error": f"Failed to import projects: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        serialized_projects = [ProjectListSerializer(p).data for p in projects]
        first_proj = serialized_projects[0] if serialized_projects else None

        msg = info.get("message")
        if not msg:
            eco_label = f" {ecosystem}" if ecosystem != "ALL" else ""
            if projects:
                msg = f"Successfully imported {len(projects)}{eco_label} project{'s' if len(projects) != 1 else ''}."
            else:
                msg = f"No new unimported{eco_label} projects found in dataset."

        return Response(
            {
                "message": msg,
                "project": first_proj,
                "projects": serialized_projects,
                "imported_count": len(projects),
                "requested_count": count,
                "ecosystem": ecosystem,
                "rows_scanned": info.get("rows_scanned", 0),
                "skipped_existing": info.get("skipped_existing", 0),
                "is_end_of_dataset": is_end,
            },
            status=status.HTTP_201_CREATED if projects else status.HTTP_200_OK,
        )


ImportNextProjectAPIView = ImportBatchProjectsAPIView


class ProjectVulnerabilityAnalysisAPIView(APIView):
    """POST /api/projects/{id}/vulnerabilities/analyze/

    Runs cache-first vulnerability analysis on package versions in the project's
    existing dependency graph. Does not modify or rebuild any dependency graph data.
    """

    def post(self, request, id: int):
        project = get_object_or_404(Project, id=id)

        start_ts = time.perf_counter()
        vuln_service = VulnerabilityService()
        result = vuln_service.analyze_project_graph(project.id)

        if result.get("status_code") == 404 or (result.get("error") and not result.get("summary")):
            return Response(
                {"error": result["error"]},
                status=status.HTTP_404_NOT_FOUND,
            )

        vuln_elapsed_ms = round((time.perf_counter() - start_ts) * 1000, 2)
        summary = result.get("summary") or {}
        metrics = dict(project.run_metrics or {})
        metrics["baseline_vuln_count"] = summary.get("total_advisories", len(result.get("findings") or []))
        metrics["vuln_elapsed_ms"] = vuln_elapsed_ms
        metrics["elapsed_ms"] = round(
            metrics.get("graph_elapsed_ms", 0)
            + metrics.get("vuln_elapsed_ms", 0)
            + metrics.get("reachability_elapsed_ms", 0),
            2,
        )
        project.run_metrics = metrics
        project.save(update_fields=["run_metrics", "updated_at"])

        return Response(
            {
                "project_id": project.id,
                "project_name": project.project_name,
                "summary": result["summary"],
                "packages": result["packages"],
                "findings": result["findings"],
                "run_metrics": metrics,
            },
            status=status.HTTP_200_OK,
        )


class ImportGitHubProjectAPIView(APIView):
    """POST /api/projects/import-github/ - Import a single project from a GitHub repo URL."""

    def post(self, request):
        repo_url = (request.data.get("repo_url") or request.data.get("url") or "").strip()
        if not repo_url:
            return Response(
                {"error": "Please provide a GitHub repository URL ('repo_url')."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        importer = GitHubManifestImporter()
        try:
            res = importer.import_repository(repo_url)
        except ValueError as e:
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)
        except RuntimeError as e:
            return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)
        except Exception as e:
            logger.exception("Failed to import GitHub repo %s", repo_url)
            return Response({"error": f"Import failed: {str(e)}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        if res["status"] == "skipped_duplicate":
            return Response(
                {
                    "message": res.get("reason", "Skipped duplicate repository."),
                    "status": "skipped_duplicate",
                    "url": res["url"],
                    "projects": [],
                },
                status=status.HTTP_200_OK,
            )

        serialized = [ProjectListSerializer(p).data for p in res["projects"]]
        return Response(
            {
                "message": f"Successfully imported {len(serialized)} project(s) from {res['url']}.",
                "status": "imported",
                "url": res["url"],
                "manifests_found": res.get("manifests_found", []),
                "projects": serialized,
                "project": serialized[0] if serialized else None,
            },
            status=status.HTTP_201_CREATED,
        )


class ParseExcelProjectsAPIView(APIView):
    """POST /api/projects/parse-excel/ - Fast local parse & validation of .xlsx/.csv URLs."""

    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        uploaded_file = request.FILES.get("file")
        if not uploaded_file:
            return Response(
                {"error": "Please upload an .xlsx or .csv file under the 'file' field."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            res = GitHubManifestImporter.preview_spreadsheet_urls(uploaded_file, uploaded_file.name)
            return Response(res, status=status.HTTP_200_OK)
        except ValueError as e:
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)
        except Exception as e:
            logger.exception("Failed to parse spreadsheet %s", uploaded_file.name)
            return Response({"error": f"Failed to parse file: {str(e)}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


class ImportExcelProjectsAPIView(APIView):
    """POST /api/projects/import-excel/ - Batch-import GitHub repos from an .xlsx or .csv file."""

    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        uploaded_file = request.FILES.get("file")
        if not uploaded_file:
            return Response(
                {"error": "Please upload an .xlsx or .csv file under the 'file' field."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        importer = GitHubManifestImporter()
        try:
            res = importer.import_from_spreadsheet(uploaded_file, uploaded_file.name)
        except ValueError as e:
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)
        except Exception as e:
            logger.exception("Failed to import spreadsheet %s", uploaded_file.name)
            return Response({"error": f"Spreadsheet import failed: {str(e)}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        serialized = [ProjectListSerializer(p).data for p in res["projects"]]
        summary = res["summary"]
        return Response(
            {
                "message": (
                    f"Processed {summary['total_rows']} rows: "
                    f"{summary['imported']} imported, "
                    f"{summary['skipped_duplicate']} skipped/duplicate, "
                    f"{summary['failed']} failed."
                ),
                "summary": summary,
                "projects": serialized,
                "results": res["results"],
            },
            status=status.HTTP_201_CREATED if summary["imported"] > 0 else status.HTTP_200_OK,
        )


class VulnerabilityDashboardStatsAPIView(APIView):
    """GET /api/vulnerabilities/dashboard-stats/

    Aggregates global vulnerability metrics and returns the 10 most recent
    stored vulnerability findings across analyzed projects purely from database records.
    Never calls OSV.dev or network APIs.
    """

    def get(self, request):
        # 1. Analyzed projects from project vulnerability summary
        summaries = VulnerabilityService.get_projects_vulnerability_summary()
        analyzed_projects_count = sum(
            1 for v in summaries.values() if v["vulnerability_status"] in ("vulnerable", "safe")
        )

        # 2. Total checked packages recorded in cache
        from .models import PackageVulnerabilityCache, VulnerabilityFinding
        total_checked_packages = PackageVulnerabilityCache.objects.count()

        # 3. Unique package versions confirmed vulnerable
        vulnerable_packages_count = PackageVulnerabilityCache.objects.filter(
            check_status=PackageVulnerabilityCache.STATUS_VULNERABLE
        ).count()

        # 4. Total distinct vulnerability advisory findings
        total_advisory_findings = VulnerabilityFinding.objects.count()

        # 5. Critical findings
        critical_findings_count = VulnerabilityFinding.objects.filter(
            severity__icontains="CRITICAL"
        ).count()

        # 6. Map package versions to their associated projects
        recent_findings_qs = (
            VulnerabilityFinding.objects.select_related("cache")
            .order_by("-created_at")[:10]
        )

        node_projects = (
            ProjectGraphNode.objects.select_related("project_graph__project")
            .exclude(version="")
            .values(
                "system",
                "name",
                "version",
                "project_graph__project__id",
                "project_graph__project__project_name",
            )
            .distinct()
        )

        pkg_to_projects = {}
        for row in node_projects:
            eco = row["system"].upper()
            name = row["name"].lower() if eco == "PYPI" else row["name"]
            key = (eco, name, row["version"])
            if key not in pkg_to_projects:
                pkg_to_projects[key] = []
            proj_info = {
                "id": row["project_graph__project__id"],
                "project_name": row["project_graph__project__project_name"],
            }
            if proj_info not in pkg_to_projects[key]:
                pkg_to_projects[key].append(proj_info)

        recent_findings = []
        for f in recent_findings_qs:
            cache = f.cache
            key = (cache.ecosystem, cache.package_name, cache.package_version)
            associated = pkg_to_projects.get(key, [])
            primary_project = associated[0] if associated else None

            recent_findings.append({
                "id": f.id,
                "vulnerability_id": f.vulnerability_id,
                "package_name": cache.package_name,
                "package_version": cache.package_version,
                "ecosystem": cache.ecosystem,
                "severity": f.severity,
                "summary": f.summary,
                "fixed_version": f.fixed_version,
                "advisory_url": f.advisory_url,
                "project": primary_project,
                "associated_projects": associated,
            })

        return Response(
            {
                "summary": {
                    "analyzed_projects_count": analyzed_projects_count,
                    "checked_packages_count": total_checked_packages,
                    "vulnerable_packages_count": vulnerable_packages_count,
                    "advisory_findings_count": total_advisory_findings,
                    "critical_findings_count": critical_findings_count,
                    "cache_hits_count": None,  # Explicitly omitted/null since per-request cache hit counters are transient
                },
                "recent_findings": recent_findings,
            },
            status=status.HTTP_200_OK,
        )

