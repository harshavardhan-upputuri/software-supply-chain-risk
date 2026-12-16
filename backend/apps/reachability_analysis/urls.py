"""URL routes for reachability analysis endpoints."""

from django.urls import path
from .views import ProjectReachabilityAPIView, ProjectReachabilityStatusAPIView

urlpatterns = [
    path("projects/<int:id>/reachability/", ProjectReachabilityAPIView.as_view(), name="project-reachability"),
    path("projects/<int:id>/reachability/analyze/", ProjectReachabilityAPIView.as_view(), name="project-reachability-analyze"),
    path("projects/<int:id>/reachability/status/", ProjectReachabilityStatusAPIView.as_view(), name="project-reachability-status"),
]
