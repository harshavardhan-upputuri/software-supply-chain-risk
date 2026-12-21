"""URL configuration for config project."""

from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/sootup/", include("apps.sootup_analysis.urls")),
    path("api/", include("apps.dependency_graph.urls")),
    path("api/", include("apps.reachability_analysis.urls")),
]
