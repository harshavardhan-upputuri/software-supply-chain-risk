"""Service for streaming and importing individual projects from project_level_dataset.csv."""

import csv
import io
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.db import IntegrityError, transaction

from ..models import Project, ProjectPackage

logger = logging.getLogger(__name__)

CHECKPOINT_FILENAME = ".import_checkpoint.json"


def _configure_csv_field_size_limit():
    """Ensure safe csv field size limit across Windows and POSIX."""
    max_int = sys.maxsize
    while True:
        try:
            csv.field_size_limit(max_int)
            break
        except OverflowError:
            max_int = int(max_int / 10)


_configure_csv_field_size_limit()


class ProjectImporterService:
    """Manages memory-efficient, resumable one-by-one project imports from the large dataset CSV."""

    def __init__(self, csv_path: Optional[Path] = None, checkpoint_path: Optional[Path] = None):
        if csv_path is None:
            # Default dataset path relative to repository root
            csv_path = settings.REPO_ROOT / "data" / "processed" / "project_level_dataset.csv"
        self.csv_path = Path(csv_path).resolve()

        if checkpoint_path is None:
            self.checkpoint_path = self.csv_path.parent / CHECKPOINT_FILENAME
        else:
            self.checkpoint_path = Path(checkpoint_path).resolve()

    def get_checkpoint(self, ecosystem: Optional[str] = None) -> Dict[str, Any]:
        """Read the persistent byte offset and row index checkpoint for a given ecosystem (or ALL)."""
        eco_key = (ecosystem or "ALL").strip().upper()
        default_state = {"byte_offset": 0, "rows_scanned": 0, "projects_imported": 0}
        if not self.checkpoint_path.exists():
            return default_state
        try:
            with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                ecosystems = data.get("ecosystems", {})
                if isinstance(ecosystems, dict) and eco_key in ecosystems:
                    eco_data = ecosystems[eco_key]
                    return {
                        "byte_offset": int(eco_data.get("byte_offset", 0)),
                        "rows_scanned": int(eco_data.get("rows_scanned", 0)),
                        "projects_imported": int(eco_data.get("projects_imported", 0)),
                    }
                # Check top-level if eco_key == "ALL" or legacy checkpoint
                if "byte_offset" in data:
                    return {
                        "byte_offset": int(data.get("byte_offset", 0)),
                        "rows_scanned": int(data.get("rows_scanned", 0)),
                        "projects_imported": int(data.get("projects_imported", 0)),
                    }
                return default_state
        except Exception as e:
            logger.warning("Failed to read checkpoint at %s, resetting: %s", self.checkpoint_path, e)
            return default_state

    def save_checkpoint(
        self,
        byte_offset: int,
        rows_scanned: int,
        projects_imported: int,
        ecosystem: Optional[str] = None,
    ):
        """Atomically persist checkpoint to disk, supporting per-ecosystem and global offsets."""
        eco_key = (ecosystem or "ALL").strip().upper()
        existing_data = {}
        if self.checkpoint_path.exists():
            try:
                with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                    existing_data = json.load(f)
            except Exception:
                existing_data = {}

        ecosystems = existing_data.get("ecosystems")
        if not isinstance(ecosystems, dict):
            ecosystems = {}

        ecosystems[eco_key] = {
            "byte_offset": byte_offset,
            "rows_scanned": rows_scanned,
            "projects_imported": projects_imported,
        }

        data = {
            "byte_offset": byte_offset,
            "rows_scanned": rows_scanned,
            "projects_imported": projects_imported,
            "ecosystems": ecosystems,
        }
        temp_file = self.checkpoint_path.with_suffix(".tmp")
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            temp_file.replace(self.checkpoint_path)
        except Exception as e:
            logger.error("Failed to save checkpoint to %s: %s", self.checkpoint_path, e)
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass

    def import_batch_projects(
        self,
        count: int = 1,
        ecosystem: Optional[str] = None,
        auto_build: bool = True,
    ) -> Tuple[List[Project], bool, Dict[str, Any]]:
        """Find and import up to `count` eligible unimported projects from the CSV.

        Guarantees:
            - Duplicates are never inserted into the database.
            - Filters by ecosystem if specified (e.g. MAVEN or PYPI).
            - Tracks per-ecosystem checkpoint offsets.

        Returns:
            (imported_projects_list, is_end_of_dataset, info_dict)
        """
        if not self.csv_path.exists():
            raise FileNotFoundError(f"Dataset CSV not found at: {self.csv_path}")

        try:
            target_count = max(1, min(int(count), 100))
        except (ValueError, TypeError):
            target_count = 1

        eco_filter = (ecosystem or "").strip().upper()
        if eco_filter in ("", "ALL"):
            eco_filter = None

        eco_key = eco_filter or "ALL"
        checkpoint = self.get_checkpoint(eco_key)
        byte_offset = checkpoint["byte_offset"]
        rows_scanned = checkpoint["rows_scanned"]
        projects_imported = checkpoint["projects_imported"]

        file_size = self.csv_path.stat().st_size
        if byte_offset >= file_size:
            eco_name = f" {eco_filter}" if eco_filter else ""
            return [], True, {
                "message": f"All eligible{eco_name} projects in the dataset have already been scanned.",
                "rows_scanned": rows_scanned,
                "projects_imported": projects_imported,
                "imported_count": 0,
                "skipped_existing": 0,
            }

        imported_projects: List[Project] = []
        skipped_existing = 0
        skipped_ecosystem = 0

        with open(self.csv_path, "r", encoding="utf-8", newline="") as f:
            # 1. Read header line
            header_line = f.readline()
            header = list(csv.reader(io.StringIO(header_line)))[0]
            header_end_pos = f.tell()

            # Ensure seek position is at least after the header
            current_pos = max(byte_offset, header_end_pos)
            f.seek(current_pos)

            # Pre-load existing (ecosystem, project_name) pairs from DB for fast in-memory check
            existing_identities = set(
                Project.objects.values_list("ecosystem", "project_name")
            )

            is_eof = False
            last_valid_offset = current_pos

            while len(imported_projects) < target_count:
                row_start_offset = f.tell()
                if row_start_offset >= file_size:
                    is_eof = True
                    break

                # Read multi-line record safely chunk by chunk
                record_buffer = ""
                record_row = None
                while True:
                    chunk = f.readline()
                    if not chunk:
                        break
                    record_buffer += chunk
                    try:
                        parsed = list(csv.reader(io.StringIO(record_buffer)))
                        if parsed and len(parsed[0]) == len(header):
                            record_row = parsed[0]
                            break
                    except Exception:
                        continue

                row_end_offset = f.tell()
                if record_row is None:
                    is_eof = True
                    break

                rows_scanned += 1
                row_data = dict(zip(header, record_row))

                # Validate identity fields
                system = (row_data.get("System") or "").strip().upper()
                project_name = (row_data.get("ProjectName") or "").strip()
                project_type = (row_data.get("ProjectType") or "").strip()

                if not system or not project_name:
                    last_valid_offset = row_end_offset
                    continue

                # Ecosystem filter check
                if eco_filter and system != eco_filter:
                    skipped_ecosystem += 1
                    last_valid_offset = row_end_offset
                    continue

                # Check if already present in database (duplicate prevention)
                if (system, project_name) in existing_identities:
                    skipped_existing += 1
                    last_valid_offset = row_end_offset
                    continue

                # Validate packages requirement: project must have at least 1 valid package
                packages_raw = row_data.get("Packages") or "[]"
                try:
                    packages_data = json.loads(packages_raw)
                except Exception:
                    packages_data = []

                valid_packages = [
                    p for p in packages_data
                    if isinstance(p, dict) and p.get("Name", "").strip() and p.get("Version", "").strip()
                ]

                # Project must have valid packages to be eligible
                if not valid_packages:
                    last_valid_offset = row_end_offset
                    continue

                # Parse numeric fields safely
                def parse_int(val):
                    val = (val or "").strip()
                    return int(val) if val.isdigit() else None

                open_issues = parse_int(row_data.get("OpenIssuesCount"))
                stars = parse_int(row_data.get("StarsCount"))
                forks = parse_int(row_data.get("ForksCount"))
                pkg_count = len(valid_packages)
                ver_count = parse_int(row_data.get("VersionCount")) or len(set(p.get("Version") for p in valid_packages))
                rel_count = parse_int(row_data.get("RelationshipCount")) or len(packages_data)

                match_status = (row_data.get("ProjectMatchStatus") or "").strip()
                licenses = (row_data.get("Licenses") or "").strip()
                description = (row_data.get("Description") or "").strip()
                homepage = (row_data.get("Homepage") or "").strip()

                # Attempt atomic ingestion
                try:
                    with transaction.atomic():
                        # Concurrency protection: check or create
                        if Project.objects.filter(ecosystem=system, project_name=project_name).exists():
                            existing_identities.add((system, project_name))
                            skipped_existing += 1
                            last_valid_offset = row_end_offset
                            continue

                        project = Project.objects.create(
                            ecosystem=system,
                            project_type=project_type,
                            project_name=project_name,
                            project_match_status=match_status,
                            open_issues_count=open_issues,
                            stars_count=stars,
                            forks_count=forks,
                            licenses=licenses,
                            description=description,
                            homepage=homepage,
                            package_count=pkg_count,
                            version_count=ver_count,
                            relationship_count=rel_count,
                        )

                        pkg_objs = [
                            ProjectPackage(
                                project=project,
                                package_name=p["Name"].strip(),
                                version=p["Version"].strip(),
                                relation_type=p.get("RelationType", "").strip(),
                                relation_provenance=p.get("RelationProvenance", "").strip(),
                            )
                            for p in valid_packages
                        ]
                        ProjectPackage.objects.bulk_create(pkg_objs, ignore_conflicts=True)

                    imported_projects.append(project)
                    existing_identities.add((system, project_name))
                    projects_imported += 1
                    last_valid_offset = row_end_offset
                    self.save_checkpoint(row_end_offset, rows_scanned, projects_imported, eco_key)

                    # Automatically build dependency graph and analyze OSV vulnerabilities
                    if auto_build:
                        try:
                            from .graph_builder import GraphBuilder
                            from .vulnerability_service import VulnerabilityService
                            builder = GraphBuilder()
                            builder.build_project_graph(project=project, force_rebuild=False)
                            vuln_service = VulnerabilityService()
                            vuln_service.analyze_project_graph(project_id=project.id)
                        except Exception as auto_err:
                            logger.warning(
                                "Auto-build / OSV scan failed for imported project %s: %s",
                                project.project_name,
                                auto_err,
                            )

                except IntegrityError as ie:
                    logger.info("Project %s:%s already exists (concurrent insert): %s", system, project_name, ie)
                    existing_identities.add((system, project_name))
                    skipped_existing += 1
                    last_valid_offset = row_end_offset
                    continue
                except Exception as e:
                    logger.error("Failed to import project %s:%s: %s", system, project_name, e)
                    raise e

            if is_eof:
                self.save_checkpoint(file_size, rows_scanned, projects_imported, eco_key)
            else:
                self.save_checkpoint(last_valid_offset, rows_scanned, projects_imported, eco_key)

            eco_label = f" {eco_filter}" if eco_filter else ""
            if imported_projects:
                msg = f"Successfully imported {len(imported_projects)}{eco_label} project{'s' if len(imported_projects) != 1 else ''}."
            elif is_eof:
                msg = f"All eligible{eco_label} projects in the dataset have been scanned."
            else:
                msg = f"No new unimported{eco_label} projects found in scanned range."

            return imported_projects, is_eof, {
                "message": msg,
                "rows_scanned": rows_scanned,
                "projects_imported": projects_imported,
                "imported_count": len(imported_projects),
                "skipped_existing": skipped_existing,
                "skipped_ecosystem": skipped_ecosystem,
            }

    def import_next_project(self, auto_build: bool = False) -> Tuple[Optional[Project], bool, Dict[str, Any]]:
        """Find and import exactly one eligible unimported project from the CSV.

        Returns:
            (project_instance, is_end_of_dataset, info_dict)
        """
        projects, is_end, info = self.import_batch_projects(count=1, ecosystem=None, auto_build=auto_build)
        proj = projects[0] if projects else None
        return proj, is_end, info
