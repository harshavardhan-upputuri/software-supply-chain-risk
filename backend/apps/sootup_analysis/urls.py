from django.urls import path

from .views import Analyze

app_name = "sootup_analysis"
urlpatterns = [path("projects/<int:id>/analyze/", Analyze.as_view(), name="analyze")]
