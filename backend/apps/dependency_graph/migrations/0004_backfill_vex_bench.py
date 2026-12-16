from django.db import migrations


def mark_vex_bench_projects(apps, schema_editor):
    Project = apps.get_model("dependency_graph", "Project")
    Project.objects.filter(
        id__gte=21, id__lte=65, description__startswith="VEX-Bench"
    ).update(is_benchmark=True, source_type="VEX_BENCH")


def unmark_vex_bench_projects(apps, schema_editor):
    Project = apps.get_model("dependency_graph", "Project")
    Project.objects.filter(
        id__gte=21, id__lte=65, source_type="VEX_BENCH"
    ).update(is_benchmark=False, source_type="DATASET")


class Migration(migrations.Migration):

    dependencies = [
        ("dependency_graph", "0003_project_is_benchmark_project_run_metrics_and_more"),
    ]

    operations = [
        migrations.RunPython(mark_vex_bench_projects, unmark_vex_bench_projects),
    ]
