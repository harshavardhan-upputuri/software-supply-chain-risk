"""Django management command to import VEX-Bench cases."""

from django.core.management.base import BaseCommand
from apps.reachability_analysis.services.vex_bench_importer import VexBenchImporter


class Command(BaseCommand):
    help = "Imports Java and Python benchmark cases from VEX-Bench."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=None,
            help="Limit number of tasks to import (e.g. 10)",
        )
        parser.add_argument(
            "--lang",
            type=str,
            default="java,python",
            help="Comma-separated languages to import (default: 'java,python')",
        )

    def handle(self, *args, **options):
        limit = options.get("limit")
        langs = tuple(l.strip() for l in options.get("lang", "java,python").split(","))

        self.stdout.write(self.style.NOTICE(f"Importing VEX-Bench tasks (limit={limit}, langs={langs})..."))
        results = VexBenchImporter.import_tasks(limit=limit, languages=langs)

        self.stdout.write(
            self.style.SUCCESS(f"Successfully imported {len(results)} VEX-Bench benchmark projects into database!")
        )
        for r in results[:10]:
            self.stdout.write(
                f" - Project {r['project_id']}: {r['project_name']} ({r['ecosystem']}) | "
                f"{r['cve_id']} [{r['category']} -> {r['ground_truth']}]"
            )
