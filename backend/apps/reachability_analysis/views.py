"""REST API views for project CVE reachability analysis."""

import logging
import time
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.dependency_graph.models import Project
from apps.reachability_analysis.models import ProjectReachabilityReport
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator

logger = logging.getLogger(__name__)


class ProjectReachabilityAPIView(APIView):
    """Endpoints for retrieving and triggering project CVE reachability analysis.

    GET  /api/projects/{id}/reachability/ - Retrieve latest cached reachability report
    POST /api/projects/{id}/reachability/analyze/ - Run or refresh 3-layer analysis
    """

    def get(self, request, id: int):
        project = get_object_or_404(Project, id=id)

        report = (
            ProjectReachabilityReport.objects.filter(project=project)
            .order_by("-updated_at")
            .first()
        )
        if not report:
            return Response(
                {"error": f"No reachability analysis found for project {id}. Please run analysis first."},
                status=status.HTTP_404_NOT_FOUND,
            )

        data = ReachabilityCoordinator._serialize_report(report, is_cached=True)
        return Response(data, status=status.HTTP_200_OK)

    def post(self, request, id: int):
        project = get_object_or_404(Project, id=id)

        raw_refresh = request.data.get("force_refresh", request.query_params.get("force_refresh", False))
        if isinstance(raw_refresh, str):
            force_refresh = raw_refresh.lower() in ("true", "1", "yes")
        else:
            force_refresh = bool(raw_refresh)

        try:
            start_ts = time.perf_counter()
            coordinator = ReachabilityCoordinator()
            result = coordinator.analyze_project(project=project, force_refresh=force_refresh)
            reach_elapsed_ms = round((time.perf_counter() - start_ts) * 1000, 2)

            summary = result.get("summary") if isinstance(result.get("summary"), dict) else result
            metrics = dict(project.run_metrics or {})
            metrics["reachable_count"] = summary.get("reachable_cves", 0)
            metrics["unreachable_count"] = summary.get("unreachable_cves", 0)
            metrics["dead_code_pruned_count"] = summary.get("dead_code_pruned_cves", 0)
            metrics["unverified_count"] = summary.get("unverified_cves", 0)
            metrics["proven_pruned_count"] = summary.get(
                "proven_pruned_cves",
                summary.get("unreachable_cves", 0) + summary.get("dead_code_pruned_cves", 0),
            )
            metrics["reachability_elapsed_ms"] = reach_elapsed_ms
            metrics["elapsed_ms"] = round(
                metrics.get("graph_elapsed_ms", 0)
                + metrics.get("vuln_elapsed_ms", 0)
                + metrics.get("reachability_elapsed_ms", 0),
                2,
            )
            project.run_metrics = metrics
            project.save(update_fields=["run_metrics", "updated_at"])
            result["run_metrics"] = metrics

            return Response(result, status=status.HTTP_200_OK)
        except Exception as e:
            logger.exception("Reachability analysis failed for project %s: %s", id, e)
            return Response(
                {"error": f"Reachability analysis failed: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class ProjectReachabilityStatusAPIView(APIView):
    """GET /api/projects/{id}/reachability/status/ - Live progress & ETA for ongoing scan."""

    def get(self, request, id: int):
        return Response(ReachabilityCoordinator.get_progress(id), status=status.HTTP_200_OK)
