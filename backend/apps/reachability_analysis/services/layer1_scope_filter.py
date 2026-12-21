"""Layer 1: Scope and Role Filter.

Determines dependency scope, role, and provenance for PyPI and Maven projects.
For Maven, delegates POM/model/dependency-graph resolution to
`MavenDependencyResolver` (authoritative Maven CLI with conservative XML
fallback) and preserves independent scope/role vs provenance evidence without
relying on unverified package-name heuristics or regex POM scraping.
"""

import os
from pathlib import Path
import re
from typing import Dict, Any, List, Optional

from .maven_resolver import MavenDependencyResolver, MavenProjectResolution

# Common packages that are exclusively test, linting, docs, or dev tooling (PyPI)
KNOWN_DEV_PACKAGES_PYPI = {
    "pytest", "pytest-cov", "pytest-mock", "pytest-xdist", "pytest-asyncio",
    "tox", "coverage", "coveralls", "codecov",
    "flake8", "pylint", "mypy", "black", "isort", "autopep8", "ruff",
    "mock", "unittest-xml-reporting", "freezegun", "responses",
    "sphinx", "mkdocs", "sphinx-rtd-theme",
    "bandit", "safety", "pre-commit", "twine", "wheel",
}


class Layer1ScopeFilter:
    """Evaluates dependency role, scope, and provenance for Layer 1."""

    DEV_MANIFEST_PATTERNS = [
        r"requirements[-_]?dev.*\.txt",
        r"requirements[-_]?test.*\.txt",
        r"test[-_]?requirements.*\.txt",
        r"dev[-_]?requirements.*\.txt",
        r"tox\.ini",
    ]

    @classmethod
    def analyze_maven_project(
        cls,
        manifests: Dict[str, str],
        active_profiles: Optional[List[str]] = None,
        extra_properties: Optional[Dict[str, str]] = None,
        local_repo_dirs: Optional[List[Path]] = None,
        allow_maven_cli: bool = True,
        offline: Optional[bool] = None,
    ) -> MavenProjectResolution:
        """Resolve a Maven repository's POMs and dependency graph once for project-level reuse."""
        # Keep offline the default. A caller can explicitly override the existing
        # Maven cache-fill switch for reproducible, network-free replay.
        if offline is None:
            offline = os.getenv("REACHABILITY_ALLOW_MAVEN_DOWNLOAD", "").strip().lower() not in {"1", "true", "yes"}
        resolver = MavenDependencyResolver(
            local_repo_dirs=local_repo_dirs,
            allow_maven_cli=allow_maven_cli,
            offline=offline,
        )
        return resolver.resolve_project(
            manifests=manifests,
            active_profiles=active_profiles,
            extra_properties=extra_properties,
        )

    @classmethod
    def evaluate_scope(
        cls,
        package_name: str,
        manifests: Dict[str, str],
        ecosystem: str = "PYPI",
        package_version: str = "",
        maven_resolution: Optional[MavenProjectResolution] = None,
        graph_context: Optional[Dict[str, Any]] = None,
        active_profiles: Optional[List[str]] = None,
        extra_properties: Optional[Dict[str, str]] = None,
        local_repo_dirs: Optional[List[Path]] = None,
        allow_maven_cli: bool = True,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Evaluates dependency role, scope, provenance, and evidence for a package."""
        eco = (ecosystem or "PYPI").upper()

        if eco == "MAVEN":
            return cls._evaluate_maven(
                package_name=package_name,
                manifests=manifests,
                package_version=package_version,
                maven_resolution=maven_resolution,
                graph_context=graph_context,
                active_profiles=active_profiles,
                extra_properties=extra_properties,
                local_repo_dirs=local_repo_dirs,
                allow_maven_cli=allow_maven_cli,
                offline=offline,
            )
        return cls._evaluate_pypi(package_name, manifests)

    @classmethod
    def _evaluate_pypi(cls, package_name: str, manifests: Dict[str, str]) -> Dict[str, Any]:
        pkg_normalized = cls._normalize_name(package_name)

        # 1. Fast check: is this a known dev/test package?
        if pkg_normalized in KNOWN_DEV_PACKAGES_PYPI:
            return {
                "status": "DEV_ONLY" if "lint" in pkg_normalized or "sphinx" in pkg_normalized else "TEST_ONLY",
                "is_production": False,
                "is_production_scope_confirmed": False,
                "should_continue_pipeline": False,
                "is_scope_verified": True,
                "evidence": f"Package '{package_name}' is a recognized test/development tool.",
            }

        # 2. Inspect manifest files
        in_dev_manifest = False
        dev_manifest_name = ""
        in_runtime_manifest = False
        runtime_manifest_name = ""

        for file_path, content in manifests.items():
            fname = file_path.split("/")[-1].lower()
            is_dev_file = any(re.match(pat, fname) for pat in cls.DEV_MANIFEST_PATTERNS)

            if cls._manifest_declares_package(content, pkg_normalized):
                if is_dev_file:
                    in_dev_manifest = True
                    dev_manifest_name = file_path
                else:
                    in_runtime_manifest = True
                    runtime_manifest_name = file_path

        if in_dev_manifest and not in_runtime_manifest:
            return {
                "status": "DEV_ONLY",
                "is_production": False,
                "is_production_scope_confirmed": False,
                "should_continue_pipeline": False,
                "is_scope_verified": True,
                "evidence": f"Declared exclusively in dev/test manifest '{dev_manifest_name}'.",
            }

        if in_runtime_manifest:
            return {
                "status": "RUNTIME",
                "is_production": True,
                "is_production_scope_confirmed": True,
                "should_continue_pipeline": True,
                "is_scope_verified": True,
                "evidence": f"Declared in runtime manifest '{runtime_manifest_name}'.",
            }

        # Scope is unknown (transitive dependency or missing manifests): mark L1 as UNVERIFIED
        # while keeping should_continue_pipeline/is_production=True as a conservative continuation signal only.
        return {
            "status": "UNVERIFIED",
            "is_production": True,
            "is_production_scope_confirmed": False,
            "should_continue_pipeline": True,
            "is_scope_verified": False,
            "evidence": (
                f"Package '{package_name}' not declared in parsed manifests; scope is unverified "
                "(proceeding conservatively to Layer 2/3)."
                if manifests
                else "No manifests available to verify dependency scope; proceeding conservatively to Layer 2/3."
            ),
        }

    @classmethod
    def _evaluate_maven(
        cls,
        package_name: str,
        manifests: Dict[str, str],
        package_version: str = "",
        maven_resolution: Optional[MavenProjectResolution] = None,
        graph_context: Optional[Dict[str, Any]] = None,
        active_profiles: Optional[List[str]] = None,
        extra_properties: Optional[Dict[str, str]] = None,
        local_repo_dirs: Optional[List[Path]] = None,
        allow_maven_cli: bool = True,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Evaluate Maven dependency scope and role using Maven model/graph resolution."""
        resolution = maven_resolution or cls.analyze_maven_project(
            manifests=manifests,
            active_profiles=active_profiles,
            extra_properties=extra_properties,
            local_repo_dirs=local_repo_dirs,
            allow_maven_cli=allow_maven_cli,
            offline=offline,
        )
        return resolution.classify_package(
            package_name=package_name,
            package_version=package_version,
            graph_context=graph_context,
        )

    @staticmethod
    def _normalize_name(name: str) -> str:
        if not name:
            return ""
        return re.sub(r"[-_.]+", "-", name.strip().lower())

    @classmethod
    def _manifest_declares_package(cls, content: str, normalized_pkg: str) -> bool:
        if not content:
            return False

        for line in content.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue

            match = re.match(r"^([a-zA-Z0-9_\-\.]+)", clean)
            if match:
                dep_name = cls._normalize_name(match.group(1))
                if dep_name == normalized_pkg:
                    return True

        return False
