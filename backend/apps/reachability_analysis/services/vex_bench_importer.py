"""Service for importing VEX-Bench benchmark tasks into the Software Supply Chain database.

Imports real-world GitHub projects (Maven & PyPI) pre-annotated with ground-truth
exploitability/reachability labels (e.g. 'exploitable' vs 'code_not_reachable').
"""

import json
import logging
import os
import urllib.request
from typing import Dict, List, Any, Optional, Tuple
from django.db import transaction
from django.utils import timezone

from apps.dependency_graph.models import (
    Project,
    ProjectPackage,
    ProjectGraph,
    ProjectGraphNode,
    PackageVulnerabilityCache,
    VulnerabilityFinding,
)

logger = logging.getLogger(__name__)


class VexBenchImporter:
    """Imports VEX-Bench cases into Project, ProjectGraph, and VulnerabilityCache models."""

    DATA_PATH = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
        "data",
        "vex_bench.jsonl",
    )

    @classmethod
    def load_raw_records(cls) -> List[Dict[str, Any]]:
        """Reads raw JSONL records from the downloaded dataset."""
        if not os.path.exists(cls.DATA_PATH):
            raise FileNotFoundError(f"VEX-Bench dataset not found at {cls.DATA_PATH}")

        records = []
        with open(cls.DATA_PATH, "r", encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if clean:
                    try:
                        records.append(json.loads(clean))
                    except json.JSONDecodeError:
                        continue
        return records

    @classmethod
    def import_tasks(
        cls,
        limit: Optional[int] = None,
        languages: Tuple[str, ...] = ("java", "python"),
    ) -> List[Dict[str, Any]]:
        """Imports and links VEX-Bench cases into database models."""
        raw_records = cls.load_raw_records()

        # Filter by language
        filtered = [
            r for r in raw_records
            if r.get("metadata", {}).get("language", "").lower() in [l.lower() for l in languages]
        ]

        if limit:
            filtered = filtered[:limit]

        results = []
        for idx, task in enumerate(filtered, start=1):
            try:
                imported_info = cls._import_single_task(task)
                results.append(imported_info)
                logger.info(
                    "[%d/%d] Imported VEX-Bench task: %s (%s)",
                    idx,
                    len(filtered),
                    task.get("task_id"),
                    task.get("ground_truth"),
                )
            except Exception as e:
                logger.error("Failed importing task %s: %s", task.get("task_id"), e)

        return results

    @classmethod
    def _import_single_task(cls, task: Dict[str, Any]) -> Dict[str, Any]:
        repo_url = task["repo_url"]
        owner_repo = repo_url.replace("https://github.com/", "").strip("/")
        commit_sha = task.get("commit_sha", "")
        cve_id = task["cve_id"]
        ground_truth = task.get("ground_truth", "unknown")
        category = task.get("ground_truth_category", "unknown")
        lang = task.get("metadata", {}).get("language", "python").lower()

        ecosystem = "MAVEN" if lang == "java" else "PYPI"
        # Unique project identity per benchmark case
        project_name = f"{owner_repo} [{cve_id}]"
        pkg_name, version, summary, raw_osv = cls._resolve_package_from_osv(cve_id, ecosystem)
        if ecosystem == "MAVEN":
            # This is an advisory cache key, never a version from the project POM.
            version = f"vex-advisory-{cve_id}"
        relation = "UNKNOWN" if ecosystem == "MAVEN" else "DIRECT"

        with transaction.atomic():
            # 1. Create or get Project
            project, created = Project.objects.get_or_create(
                ecosystem=ecosystem,
                project_name=project_name,
                defaults={
                    "project_type": "GITHUB",
                    "is_benchmark": True,
                    "source_type": "VEX_BENCH",
                    "homepage": repo_url,
                    "description": (
                        f"VEX-Bench [{category}] -> {ground_truth.upper()} | "
                        f"Target: {cve_id} (Commit: {commit_sha})"
                    ),
                    "package_count": 1,
                },
            )

            if not created:
                project.homepage = repo_url
                project.description = (
                    f"VEX-Bench [{category}] -> {ground_truth.upper()} | "
                    f"Target: {cve_id} (Commit: {commit_sha})"
                )
                project.is_benchmark = True
                project.source_type = "VEX_BENCH"
                project.save(update_fields=["homepage", "description", "is_benchmark", "source_type"])

            # 3. Create ProjectPackage
            upsert_package = (ProjectPackage.objects.update_or_create if ecosystem == "MAVEN"
                              else ProjectPackage.objects.get_or_create)
            upsert_package(
                project=project,
                package_name=pkg_name,
                defaults={
                    "version": version or "latest",
                    "relation_type": relation,
                    "relation_provenance": f"VEX-Bench advisory candidate for {cve_id}",
                },
            )

            # 4. Create ProjectGraph and GraphNode
            graph, _ = ProjectGraph.objects.get_or_create(
                project=project,
                defaults={
                    "status": ProjectGraph.STATUS_COMPLETE,
                    "input_fingerprint": f"vex-{project.id}-{commit_sha[:8]}",
                },
            )

            upsert_node = (ProjectGraphNode.objects.update_or_create if ecosystem == "MAVEN"
                           else ProjectGraphNode.objects.get_or_create)
            upsert_node(
                project_graph=graph,
                name=pkg_name,
                defaults={
                    "system": ecosystem,
                    "version": version or "latest",
                    "depth": 0 if ecosystem == "MAVEN" else 1,
                    "relation": relation,
                },
            )

            # 5. Cache Vulnerability in PackageVulnerabilityCache
            now = timezone.now()
            cache, _ = PackageVulnerabilityCache.objects.get_or_create(
                ecosystem=ecosystem,
                package_name=pkg_name,
                package_version=version or "latest",
                defaults={
                    "check_status": PackageVulnerabilityCache.STATUS_VULNERABLE,
                    "last_checked_at": now,
                    "next_check_at": now + timezone.timedelta(days=7),
                },
            )

            # 6. Create VulnerabilityFinding
            finding, _ = VulnerabilityFinding.objects.get_or_create(
                cache=cache,
                vulnerability_id=cve_id,
                defaults={
                    "summary": summary,
                    "severity": "HIGH",
                    "advisory_url": f"https://osv.dev/vulnerability/{cve_id}",
                    "raw_data": raw_osv,
                },
            )

        return {
            "project_id": project.id,
            "project_name": project.project_name,
            "ecosystem": project.ecosystem,
            "cve_id": cve_id,
            "package_name": pkg_name,
            "ground_truth": ground_truth,
            "category": category,
        }

    @classmethod
    def _resolve_package_from_osv(
        cls, cve_id: str, ecosystem: str
    ) -> Tuple[str, str, str, Dict[str, Any]]:
        """Queries OSV.dev to extract affected package name and version for a CVE."""
        url = f"https://api.osv.dev/v1/vulns/{cve_id}"
        pkg_name = "unknown-package"
        version = "1.0.0"
        summary = ""
        raw_osv: Dict[str, Any] = {}

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw_osv = json.loads(resp.read().decode())
                summary = raw_osv.get("summary", "") or raw_osv.get("details", "")[:100]

                if ecosystem == "MAVEN":
                    return cls._maven_advisory(raw_osv, summary)

                # Check affected list
                for aff in raw_osv.get("affected", []):
                    pkg = aff.get("package", {})
                    name = pkg.get("name")
                    if name:
                        pkg_name = name
                        # Try to find a version
                        for r in aff.get("ranges", []):
                            for ev in r.get("events", []):
                                if "introduced" in ev and ev["introduced"] not in ("0", ""):
                                    version = ev["introduced"]
                                    break
                        break

                # If package name is empty, check aliases (e.g. GHSA-...)
                if pkg_name == "unknown-package":
                    for alias in raw_osv.get("aliases", []):
                        if alias.startswith("GHSA-"):
                            alias_url = f"https://api.osv.dev/v1/vulns/{alias}"
                            req2 = urllib.request.Request(alias_url, headers={"User-Agent": "Mozilla/5.0"})
                            with urllib.request.urlopen(req2, timeout=5) as resp2:
                                alias_data = json.loads(resp2.read().decode())
                                for aff in alias_data.get("affected", []):
                                    pkg = aff.get("package", {})
                                    if pkg.get("name"):
                                        pkg_name = pkg["name"]
                                        raw_osv = alias_data
                                        break
                            if pkg_name != "unknown-package":
                                break

        except Exception as e:
            if ecosystem == "MAVEN":
                raise ValueError(f"Cannot establish Maven target for {cve_id}: {e}") from e
            logger.debug("OSV lookup for %s failed: %s", cve_id, e)

        # Fallback if package is still unknown
        if pkg_name == "unknown-package":
            # Infer package name from summary or CVE ID
            pkg_name = f"dependency-{cve_id.lower()}"

        return pkg_name, version, summary, raw_osv

    @staticmethod
    def _maven_advisory(raw, summary):
        def coordinates(advisory):
            packages = (entry.get("package") or {} for entry in advisory.get("affected", []))
            return {p["name"] for p in packages
                    if (p.get("ecosystem") or "").lower() == "maven"
                    and (p.get("name") or "").count(":") == 1 and all(p["name"].split(":"))}

        names = coordinates(raw)
        if not names:
            for alias in raw.get("aliases", []):
                if alias.startswith("GHSA-"):
                    with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{alias}", timeout=5) as response:
                        advisory = json.loads(response.read().decode())
                    candidates = coordinates(advisory)
                    if candidates:
                        names.update(candidates)
                        raw = advisory
        if len(names) != 1:
            raise ValueError(f"Expected one Maven coordinate, found {sorted(names)}")
        return next(iter(names)), "", summary, raw
