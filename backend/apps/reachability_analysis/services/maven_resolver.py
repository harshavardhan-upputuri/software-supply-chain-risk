"""Maven POM and Dependency Graph Resolver for Layer 1 Scope and Role Analysis.

Resolution strategy:
1. Authoritative Maven CLI (`mvn help:effective-pom`, `mvn help:active-profiles`,
   and `mvn dependency:tree`) when Maven is available and succeeds.
2. Explicit `xml.etree.ElementTree` POM model builder and transitive path resolver
   fallback (never regex scraping of `<dependency>` blocks), honoring parent POM
   inheritance, BOM imports, property interpolation, profile activations,
   multi-module reactors, optional flags, path-based exclusions, mediation,
   classifiers/types, and scope propagation.

Conservative completeness guarantee:
- XML fallback NEVER claims `COMPLETE` resolution when full Maven semantics
  cannot be established.
- Partial Maven CLI failures preserve successfully resolved evidence while
  marking overall `resolution_completeness = "PARTIAL"`.
- Unresolved parents, BOM imports, properties, unknown profiles, malformed POMs,
  and missing transitive POMs are tracked explicitly in `completeness_issues`.
"""

from __future__ import annotations

import hashlib
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_PROP_RE = re.compile(r"\$\{([^{}]+)\}")
_ENV_TOOL_CACHE: Optional[Tuple[Optional[str], Optional[str], Optional[str]]] = None

VALID_SCOPES = {"compile", "runtime", "provided", "test", "system"}

# Precedence when aggregating across multiple valid transitive paths (depth >= 2),
# matching org.eclipse.aether.util.graph.transformer.JavaScopeSelector.
TRANSITIVE_SCOPE_PRECEDENCE = {
    "compile": 4,
    "runtime": 3,
    "provided": 2,
    "test": 1,
    "system": 0,
}

# Precedence when aggregating across multiple modules / variants in a repository
ROLE_PRECEDENCE = {
    "PRODUCTION_COMPILE": 6,
    "PRODUCTION_RUNTIME": 5,
    "PROVIDED": 4,
    "SYSTEM": 3,
    "TEST_ONLY": 2,
    "BUILD_PLUGIN": 1,
    "MANAGED_ONLY": 0,
    "EXCLUDED": 0,
    "OPTIONAL_OMITTED": 0,
    "UNVERIFIED": 7,  # Unresolved/ambiguous active declarations stay visible
}

SCOPE_TO_ROLE = {
    "compile": "PRODUCTION_COMPILE",
    "runtime": "PRODUCTION_RUNTIME",
    "provided": "PROVIDED",
    "test": "TEST_ONLY",
    "system": "SYSTEM",
}

ROLE_TO_LAYER1_STATUS = {
    "PRODUCTION_COMPILE": "RUNTIME",
    "PRODUCTION_RUNTIME": "RUNTIME",
    "PROVIDED": "PROVIDED",
    "SYSTEM": "SYSTEM",
    "TEST_ONLY": "TEST_ONLY",
    "BUILD_PLUGIN": "BUILD_ONLY",
    "MANAGED_ONLY": "MANAGED_ONLY",
    "EXCLUDED": "EXCLUDED",
    "OPTIONAL_OMITTED": "OPTIONAL_OMITTED",
    "ABSENT": "NOT_IN_GRAPH",
    "UNVERIFIED": "UNVERIFIED",
}


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _child(elem: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    if elem is None:
        return None
    for ch in elem:
        if _strip_ns(ch.tag) == name:
            return ch
    return None


def _children(elem: Optional[ET.Element], name: str) -> List[ET.Element]:
    if elem is None:
        return []
    return [ch for ch in elem if _strip_ns(ch.tag) == name]


def _child_text(elem: Optional[ET.Element], name: str) -> str:
    ch = _child(elem, name)
    if ch is not None and ch.text:
        return ch.text.strip()
    return ""


def _parse_bool(val: str) -> bool:
    return (val or "").strip().lower() == "true"


def _sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _detect_maven_and_java() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return (mvn_executable, maven_version, java_version), cached per process."""
    global _ENV_TOOL_CACHE
    if _ENV_TOOL_CACHE is not None:
        return _ENV_TOOL_CACHE

    mvn_bin = shutil.which("mvn")
    maven_ver: Optional[str] = None
    java_ver: Optional[str] = None

    if mvn_bin:
        try:
            proc = subprocess.run(
                [mvn_bin, "-version"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            m_mvn = re.search(r"Apache Maven\s+([0-9A-Za-z._\-]+)", output)
            if m_mvn:
                maven_ver = m_mvn.group(1)
            m_java = re.search(r"Java version:\s*([0-9A-Za-z._\-+]+)", output)
            if m_java:
                java_ver = m_java.group(1)
        except Exception as exc:
            logger.debug("mvn -version probe failed: %s", exc)

    if not java_ver:
        java_bin = shutil.which("java")
        if java_bin:
            try:
                proc = subprocess.run(
                    [java_bin, "-version"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
                m_java = re.search(r'version\s+"([^"]+)"', output)
                if m_java:
                    java_ver = m_java.group(1)
            except Exception:
                pass

    _ENV_TOOL_CACHE = (mvn_bin, maven_ver, java_ver)
    return _ENV_TOOL_CACHE


def parse_maven_package_name(package_name: str) -> Dict[str, Optional[str]]:
    """Parse Maven package string (`g:a`, `g:a:classifier`, or `g:a:type:classifier[:ver]`)."""
    raw = (package_name or "").strip()
    parts = [p.strip() for p in raw.split(":")]
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return {
            "group_id": raw,
            "artifact_id": "",
            "dep_type": None,
            "classifier": None,
            "extra_token": None,
            "valid_coordinate": False,
        }

    group_id = parts[0]
    artifact_id = parts[1]
    dep_type: Optional[str] = None
    classifier: Optional[str] = None
    extra_token: Optional[str] = None

    if len(parts) == 3:
        extra_token = parts[2] or None
    elif len(parts) >= 4:
        dep_type = parts[2] or None
        classifier = parts[3] or None

    return {
        "group_id": group_id,
        "artifact_id": artifact_id,
        "dep_type": dep_type,
        "classifier": classifier,
        "extra_token": extra_token,
        "valid_coordinate": True,
    }


def _interpolate_str(value: str, props: Dict[str, str]) -> Tuple[str, List[str]]:
    """Interpolate `${key}` placeholders iteratively with cycle detection."""
    if not value:
        return "", []
    resolved = value.strip()
    seen_states: Set[str] = {resolved}
    for _ in range(12):
        matches = _PROP_RE.findall(resolved)
        if not matches:
            break
        changed = False
        next_val = resolved
        for key in matches:
            if key in props and props[key] is not None and props[key] != "":
                placeholder = f"${{{key}}}"
                if placeholder in props[key]:
                    continue
                next_val = next_val.replace(placeholder, props[key])
                changed = True
        if not changed or next_val in seen_states:
            break
        seen_states.add(next_val)
        resolved = next_val

    unresolved = sorted(set(_PROP_RE.findall(resolved)))
    return resolved, unresolved


def _normalize_pom_path(path: str) -> str:
    return (path or "").replace("\\", "/").lstrip("./")


def _is_pom_path(path: str) -> bool:
    norm = _normalize_pom_path(path).lower()
    return norm == "pom.xml" or norm.endswith("/pom.xml")


def _derive_transitive_scope(parent_eff_scope: str, child_decl_scope: str) -> Optional[str]:
    """Derive effective transitive scope using Maven's dependency scope matrix.

    Returns None when the transitive dependency is not propagated (e.g. child is
    `provided` or `test` at depth >= 2).
    """
    p = (parent_eff_scope or "compile").lower()
    c = (child_decl_scope or "compile").lower()

    if c in ("provided", "test", "system"):
        return None
    if p == "compile":
        return "runtime" if c == "runtime" else "compile"
    if p == "runtime":
        return "runtime"
    if p == "provided":
        return "provided"
    if p == "test":
        return "test"
    if p == "system":
        return "system"
    return None


def _matches_exclusion(excl: Tuple[str, str], group_id: str, artifact_id: str) -> bool:
    eg, ea = excl[0].lower(), excl[1].lower()
    g, a = group_id.lower(), artifact_id.lower()
    g_match = eg == "*" or eg == g
    a_match = ea == "*" or ea == a
    return g_match and a_match


def _parse_jdk_match(jdk_spec: str, java_version: Optional[str]) -> Optional[bool]:
    """Evaluate simple Maven JDK activation specs (`17`, `!1.8`, `[17,)`). Returns None if uncertain."""
    if not jdk_spec or not java_version:
        return None
    spec = jdk_spec.strip()
    neg = False
    if spec.startswith("!"):
        neg = True
        spec = spec[1:].strip()

    if spec.startswith(("[", "(")):
        return None  # Complex version range: mark uncertain rather than guessing

    matched = java_version == spec or java_version.startswith(spec + ".")
    return (not matched) if neg else matched


@dataclass
class _RawDependencyDecl:
    group_id: str
    artifact_id: str
    version: str = ""
    dep_type: str = "jar"
    classifier: str = ""
    declared_scope: Optional[str] = None
    effective_scope_override: Optional[str] = None
    optional: bool = False
    optional_raw: str = ""
    system_path: str = ""
    exclusions: List[Tuple[str, str]] = field(default_factory=list)
    source_pom: str = ""
    source_module: str = ""
    profile_id: Optional[str] = None
    plugin_coord: Optional[str] = None
    unresolved_placeholders: List[str] = field(default_factory=list)

    @property
    def ga_key(self) -> Tuple[str, str]:
        return (self.group_id.lower(), self.artifact_id.lower())

    @property
    def gatc_key(self) -> Tuple[str, str, str, str]:
        return (
            self.group_id.lower(),
            self.artifact_id.lower(),
            (self.dep_type or "jar").lower(),
            (self.classifier or "").lower(),
        )


@dataclass
class _ResolvedPomModel:
    source_pom: str
    group_id: str
    artifact_id: str
    version: str
    packaging: str = "jar"
    parent_coords: Optional[Tuple[str, str, str, str]] = None
    modules: List[str] = field(default_factory=list)
    properties: Dict[str, str] = field(default_factory=dict)
    managed_deps: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = field(default_factory=dict)
    direct_deps: List[_RawDependencyDecl] = field(default_factory=list)
    duplicate_decls: Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]] = field(default_factory=dict)
    plugin_deps: List[_RawDependencyDecl] = field(default_factory=list)
    profile_conditional_deps: List[_RawDependencyDecl] = field(default_factory=list)
    active_profiles: List[str] = field(default_factory=list)
    inactive_profiles: List[str] = field(default_factory=list)
    unknown_condition_profiles: List[str] = field(default_factory=list)
    unresolved_parent: Optional[Dict[str, str]] = None
    unresolved_boms: List[Dict[str, str]] = field(default_factory=list)
    unresolved_properties: List[Dict[str, str]] = field(default_factory=list)
    effective_pom_used: bool = False
    has_missing_coordinates: bool = False

    @property
    def module_coord(self) -> str:
        return f"{self.group_id or '?'}:{self.artifact_id or '?'}:{self.version or '?'}"


@dataclass
class MavenDependencyRecord:
    """Resolved or observed dependency entry separated by role vs provenance."""

    group_id: str
    artifact_id: str
    resolved_version: str = ""
    dep_type: str = "jar"
    classifier: str = ""
    declared_scope: Optional[str] = None
    effective_scope: Optional[str] = None
    dependency_role: str = "UNVERIFIED"
    provenance: str = "UNKNOWN"
    is_direct: bool = False
    is_transitive: bool = False
    in_resolved_graph: bool = False
    dependency_paths: List[List[str]] = field(default_factory=list)
    excluded_paths: List[Dict[str, Any]] = field(default_factory=list)
    optional_omitted_paths: List[List[str]] = field(default_factory=list)
    is_optional: bool = False
    optional_direct: bool = False
    optional_omitted: bool = False
    exclusions: List[Dict[str, str]] = field(default_factory=list)
    system_path: str = ""
    source_pom: str = ""
    source_module: str = ""
    managed_by: str = ""
    version_conflicts: List[Dict[str, Any]] = field(default_factory=list)
    duplicate_declarations: List[Dict[str, Any]] = field(default_factory=list)
    profile_ids: List[str] = field(default_factory=list)
    plugin_coords: List[str] = field(default_factory=list)
    unresolved_placeholders: List[str] = field(default_factory=list)
    completeness_issues: List[str] = field(default_factory=list)
    module_occurrences: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def canonical_ga(self) -> str:
        return f"{self.group_id}:{self.artifact_id}"

    @property
    def coordinates(self) -> str:
        base = f"{self.group_id}:{self.artifact_id}"
        if self.classifier or (self.dep_type and self.dep_type != "jar"):
            return f"{base}:{self.dep_type}:{self.classifier}" if self.classifier else f"{base}:{self.dep_type}"
        return base

    def to_metadata_dict(self) -> Dict[str, Any]:
        return {
            "coordinates": self.coordinates,
            "group_id": self.group_id,
            "artifact_id": self.artifact_id,
            "resolved_version": self.resolved_version,
            "dependency_type_packaging": self.dep_type,
            "classifier": self.classifier,
            "declared_scope": self.declared_scope,
            "effective_scope": self.effective_scope,
            "dependency_role": self.dependency_role,
            "provenance": self.provenance,
            "is_direct": self.is_direct,
            "is_transitive": self.is_transitive,
            "in_resolved_graph": self.in_resolved_graph,
            "dependency_paths": self.dependency_paths,
            "excluded_paths": self.excluded_paths,
            "optional_omitted_paths": self.optional_omitted_paths,
            "is_optional": self.is_optional,
            "optional_direct": self.optional_direct,
            "optional_omitted": self.optional_omitted,
            "exclusions": self.exclusions,
            "system_path": self.system_path,
            "source_pom": self.source_pom,
            "source_module": self.source_module,
            "managed_by": self.managed_by,
            "version_conflicts": self.version_conflicts,
            "duplicate_declarations": self.duplicate_declarations,
            "profile_ids": self.profile_ids,
            "plugin_coords": self.plugin_coords,
            "unresolved_placeholders": self.unresolved_placeholders,
            "completeness_issues": self.completeness_issues,
            "module_occurrences": self.module_occurrences,
        }


@dataclass
class MavenProjectResolution:
    """Complete project-level Maven resolution artifact with reproducibility metadata."""

    resolution_method: str
    resolution_mode: str
    resolution_completeness: str  # COMPLETE, PARTIAL, FAILED
    module_trees: Dict[str, Dict[str, Any]] = field(default_factory=dict, repr=False, init=False)
    maven_version: Optional[str] = None
    java_version: Optional[str] = None
    active_profiles: List[str] = field(default_factory=list)
    inactive_profiles: List[str] = field(default_factory=list)
    unknown_condition_profiles: List[str] = field(default_factory=list)
    resolution_timestamp: str = ""
    effective_pom_sha256: Optional[str] = None
    dependency_tree_sha256: Optional[str] = None
    input_manifests_sha256: str = ""
    completeness_issues: List[str] = field(default_factory=list)
    malformed_poms: List[str] = field(default_factory=list)
    unresolved_parents: List[Dict[str, str]] = field(default_factory=list)
    unresolved_boms: List[Dict[str, str]] = field(default_factory=list)
    unresolved_properties: List[Dict[str, str]] = field(default_factory=list)
    missing_transitive_poms: List[str] = field(default_factory=list)
    modules: List[Dict[str, Any]] = field(default_factory=list)
    application_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    build_plugin_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    managed_only_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    excluded_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    optional_omitted_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    profile_conditional_dependencies: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = field(default_factory=dict)
    has_clean_direct_models: bool = False

    def reproducibility_metadata(self) -> Dict[str, Any]:
        return {
            "maven_version": self.maven_version,
            "java_version": self.java_version,
            "active_profiles": list(self.active_profiles),
            "inactive_profiles": list(self.inactive_profiles),
            "unknown_condition_profiles": list(self.unknown_condition_profiles),
            "resolution_method": self.resolution_method,
            "resolution_mode": self.resolution_mode,
            "resolution_completeness": self.resolution_completeness,
            "resolution_timestamp": self.resolution_timestamp,
            "effective_pom_sha256": self.effective_pom_sha256,
            "dependency_tree_sha256": self.dependency_tree_sha256,
            "input_manifests_sha256": self.input_manifests_sha256,
            "completeness_issues": list(self.completeness_issues),
            "malformed_poms": list(self.malformed_poms),
            "unresolved_parents": list(self.unresolved_parents),
            "unresolved_boms": list(self.unresolved_boms),
            "unresolved_properties": list(self.unresolved_properties),
            "missing_transitive_poms": list(self.missing_transitive_poms),
        }

    def get_application_candidates(self) -> List[Dict[str, Any]]:
        """Return only application dependencies (never build/plugin dependencies)."""
        return [rec.to_metadata_dict() for rec in self.application_dependencies.values()]

    def _find_matching_records(
        self,
        store: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
        parsed_pkg: Dict[str, Optional[str]],
    ) -> List[MavenDependencyRecord]:
        if not parsed_pkg["valid_coordinate"]:
            return []
        tg = (parsed_pkg["group_id"] or "").lower()
        ta = (parsed_pkg["artifact_id"] or "").lower()
        tt = (parsed_pkg["dep_type"] or "").lower() if parsed_pkg["dep_type"] else None
        tc = (parsed_pkg["classifier"] or "").lower() if parsed_pkg["classifier"] else None
        extra = (parsed_pkg["extra_token"] or "").lower() if parsed_pkg["extra_token"] else None

        matches: List[MavenDependencyRecord] = []
        for (g, a, t, c), rec in store.items():
            if g != tg or a != ta:
                continue
            if tt is not None and t != tt:
                continue
            if tc is not None and c != tc:
                continue
            if extra is not None and c != extra and t != extra:
                continue
            matches.append(rec)
        return matches

    def classify_package(
        self,
        package_name: str,
        package_version: str = "",
        graph_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Classify a package coordinate into Layer 1 scope, role, provenance, and evidence."""
        parsed = parse_maven_package_name(package_name)
        repro = self.reproducibility_metadata()

        if not parsed["valid_coordinate"]:
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="UNKNOWN",
                reason=f"Invalid or incomplete Maven coordinate '{package_name}'.",
                repro=repro,
                record=None,
            )

        app_matches = self._find_matching_records(self.application_dependencies, parsed)
        plugin_matches = self._find_matching_records(self.build_plugin_dependencies, parsed)
        managed_matches = self._find_matching_records(self.managed_only_dependencies, parsed)
        excluded_matches = self._find_matching_records(self.excluded_dependencies, parsed)
        optional_omitted_matches = self._find_matching_records(self.optional_omitted_dependencies, parsed)
        profile_cond_matches = self._find_matching_records(self.profile_conditional_dependencies, parsed)

        is_complete = self.resolution_completeness == "COMPLETE"

        # 1. Present in active application dependency graph
        if app_matches:
            # Sort deterministically by role priority, then direct over transitive
            ordered = sorted(
                app_matches,
                key=lambda r: (
                    ROLE_PRECEDENCE.get(r.dependency_role, 0),
                    1 if r.is_direct else 0,
                    r.source_pom,
                    r.classifier,
                ),
                reverse=True,
            )
            primary = ordered[0]
            variants_meta = [r.to_metadata_dict() for r in ordered]
            extra_meta: Dict[str, Any] = {
                "variants": variants_meta,
                "also_in_build_plugins": bool(plugin_matches),
                "requested_version": package_version or "",
                "version_matches_resolved": (
                    not package_version or not primary.resolved_version or package_version == primary.resolved_version
                ),
            }

            if primary.unresolved_placeholders or primary.dependency_role == "UNVERIFIED":
                reason = (
                    f"Coordinate '{package_name}' in '{primary.source_pom}' contains unresolved "
                    f"Maven placeholders {primary.unresolved_placeholders} or incomplete scope metadata."
                )
                return self._build_unverified_result(
                    package_name=package_name,
                    package_version=package_version,
                    provenance=primary.provenance,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )

            # Conservative test-only verification:
            # - Direct depth-1 <scope>test</scope> requires clean module models (no unresolved parent/BOM/property/malformed POM/unknown profile)
            # - Transitive <scope>test</scope> requires COMPLETE graph resolution
            if primary.dependency_role == "TEST_ONLY":
                can_trust_test = (
                    is_complete
                    or (primary.is_direct and len(self.modules) == 1
                        and self.has_clean_direct_models and not self.malformed_poms
                        and not self.unknown_condition_profiles)
                )
                if package_version and primary.resolved_version != package_version:
                    can_trust_test = False
                if not can_trust_test:
                    reason = (
                        f"'{package_name}' observed with effective scope 'test' ({primary.provenance}) "
                        f"in '{primary.source_pom}', but project resolution is {self.resolution_completeness} "
                        "so production usage via unresolved modules/parents/transitives cannot be excluded."
                    )
                    return self._build_unverified_result(
                        package_name=package_name,
                        package_version=package_version,
                        provenance=primary.provenance,
                        reason=reason,
                        repro=repro,
                        record=primary,
                        extra_meta=extra_meta,
                    )

                status = "TEST_ONLY"
                is_production = False
                is_scope_verified = True
                reason = (
                    f"Resolved in '{primary.source_pom}' with effective Maven scope 'test' "
                    f"({primary.provenance}) via {self.resolution_method}."
                )
                return self._build_classified_result(
                    status=status,
                    dependency_role="TEST_ONLY",
                    is_production=is_production,
                    is_scope_verified=is_scope_verified,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )

            role = primary.dependency_role
            status = ROLE_TO_LAYER1_STATUS.get(role, "UNVERIFIED")
            opt_note = " (declared optional by root project; retained for project analysis)" if primary.optional_direct else ""
            path_note = f" Path: {' -> '.join(primary.dependency_paths[0])}." if primary.dependency_paths else ""
            excl_note = (
                f" Excluded on {len(primary.excluded_paths)} path(s) but reachable via active path."
                if primary.excluded_paths
                else ""
            )
            reason = (
                f"Resolved as {role} ({primary.provenance}, effective_scope={primary.effective_scope}) "
                f"in '{primary.source_pom}' via {self.resolution_method}.{opt_note}{path_note}{excl_note}"
            )
            return self._build_classified_result(
                status=status,
                dependency_role=role,
                is_production=True,
                is_scope_verified=True,
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta=extra_meta,
            )

        # 2. Declared ONLY in conditional / inactive profile
        if profile_cond_matches:
            primary = profile_cond_matches[0]
            reason = (
                f"'{package_name}' is declared only inside conditional/inactive Maven profile(s) "
                f"{primary.profile_ids} in '{primary.source_pom}'; deployment profile activation cannot be ruled out."
            )
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="PROFILE_CONDITIONAL",
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta={"variants": [r.to_metadata_dict() for r in profile_cond_matches]},
            )

        # 3. Build / Plugin dependency only
        if plugin_matches:
            primary = plugin_matches[0]
            extra_meta = {"variants": [r.to_metadata_dict() for r in plugin_matches]}
            if is_complete:
                reason = (
                    f"'{package_name}' is declared only as a Maven build/plugin dependency "
                    f"(plugins: {', '.join(primary.plugin_coords) or primary.source_pom}) and is absent from "
                    "the complete resolved application dependency graph."
                )
                return self._build_classified_result(
                    status="BUILD_ONLY",
                    dependency_role="BUILD_PLUGIN",
                    is_production=False,
                    is_scope_verified=True,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )
            reason = (
                f"'{package_name}' is declared as a build/plugin dependency in '{primary.source_pom}', "
                f"but application resolution is {self.resolution_completeness} so transitive application inclusion cannot be excluded."
            )
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="BUILD_ONLY",
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta=extra_meta,
            )

        # 4. Excluded along all inspected paths
        if excluded_matches:
            primary = excluded_matches[0]
            extra_meta = {"variants": [r.to_metadata_dict() for r in excluded_matches]}
            if is_complete:
                reason = (
                    f"'{package_name}' is excluded along all transitive path(s) in the complete resolved dependency graph."
                )
                return self._build_classified_result(
                    status="EXCLUDED",
                    dependency_role="EXCLUDED",
                    is_production=False,
                    is_scope_verified=True,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )
            reason = (
                f"'{package_name}' was excluded along inspected path(s), but dependency resolution is "
                f"{self.resolution_completeness}; alternate transitive paths cannot be ruled out."
            )
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="EXCLUDED",
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta=extra_meta,
            )

        # 5. Transitive optional omitted along all inspected paths
        if optional_omitted_matches:
            primary = optional_omitted_matches[0]
            extra_meta = {"variants": [r.to_metadata_dict() for r in optional_omitted_matches]}
            if is_complete:
                reason = (
                    f"'{package_name}' is reachable only via transitive optional dependency path(s) and is "
                    "omitted from the complete resolved dependency graph."
                )
                return self._build_classified_result(
                    status="OPTIONAL_OMITTED",
                    dependency_role="OPTIONAL_OMITTED",
                    is_production=False,
                    is_scope_verified=True,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )
            reason = (
                f"'{package_name}' was marked optional on inspected transitive path(s), but dependency resolution is "
                f"{self.resolution_completeness}; non-optional paths cannot be ruled out."
            )
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="OPTIONAL_OMITTED",
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta=extra_meta,
            )

        # 6. Declared ONLY in dependencyManagement
        if managed_matches:
            primary = managed_matches[0]
            extra_meta = {"variants": [r.to_metadata_dict() for r in managed_matches]}
            if is_complete:
                reason = (
                    f"'{package_name}' appears only in <dependencyManagement> in '{primary.source_pom}' and is not "
                    "present in the complete resolved dependency graph (dependencyManagement alone does not add a dependency)."
                )
                return self._build_classified_result(
                    status="MANAGED_ONLY",
                    dependency_role="MANAGED_ONLY",
                    is_production=False,
                    is_scope_verified=True,
                    reason=reason,
                    repro=repro,
                    record=primary,
                    extra_meta=extra_meta,
                )
            reason = (
                f"'{package_name}' is declared only in <dependencyManagement> (not as a direct dependency), "
                f"but dependency graph resolution is {self.resolution_completeness} so transitive inclusion cannot be excluded."
            )
            return self._build_unverified_result(
                package_name=package_name,
                package_version=package_version,
                provenance="MANAGED_ONLY",
                reason=reason,
                repro=repro,
                record=primary,
                extra_meta=extra_meta,
            )

        # 7. Absent from POMs / unresolved graph
        graph_rel = ((graph_context or {}).get("graph_relation") or "").upper()
        graph_depth = (graph_context or {}).get("graph_depth")
        inferred_prov = "TRANSITIVE" if (graph_rel == "INDIRECT" or (isinstance(graph_depth, int) and graph_depth >= 2)) else "UNKNOWN"

        if is_complete and self.resolution_method != "NO_POM_MANIFEST":
            reason = (
                f"'{package_name}' does not exist in the complete resolved Maven dependency graph "
                f"(verified via {self.resolution_method})."
            )
            synthetic = MavenDependencyRecord(
                group_id=parsed["group_id"] or "",
                artifact_id=parsed["artifact_id"] or "",
                resolved_version="",
                dep_type=parsed["dep_type"] or "jar",
                classifier=parsed["classifier"] or "",
                dependency_role="ABSENT",
                provenance="ABSENT",
                in_resolved_graph=False,
            )
            return self._build_classified_result(
                status="NOT_IN_GRAPH",
                dependency_role="ABSENT",
                is_production=False,
                is_scope_verified=True,
                reason=reason,
                repro=repro,
                record=synthetic,
                extra_meta={"requested_version": package_version or ""},
            )

        reason = (
            f"'{package_name}' could not be verified in project Maven manifests "
            f"(resolution_method={self.resolution_method}, completeness={self.resolution_completeness}); "
            "proceeding conservatively as UNVERIFIED."
        )
        return self._build_unverified_result(
            package_name=package_name,
            package_version=package_version,
            provenance=inferred_prov,
            reason=reason,
            repro=repro,
            record=None,
            extra_meta={"requested_version": package_version or ""},
        )

    @staticmethod
    def _build_classified_result(
        status: str,
        dependency_role: str,
        is_production: bool,
        is_scope_verified: bool,
        reason: str,
        repro: Dict[str, Any],
        record: MavenDependencyRecord,
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        meta = record.to_metadata_dict()
        is_prod_confirmed = bool(is_production and is_scope_verified and status != "UNVERIFIED")
        should_continue = True if status == "UNVERIFIED" else bool(is_production)
        meta["classification_reason"] = reason
        meta["is_production_scope_confirmed"] = is_prod_confirmed
        meta["should_continue_pipeline"] = should_continue
        meta.update(repro)
        if extra_meta:
            meta.update(extra_meta)
        return {
            "status": status,
            "dependency_role": dependency_role,
            "provenance": record.provenance,
            "is_production": is_production,
            "is_production_scope_confirmed": is_prod_confirmed,
            "should_continue_pipeline": should_continue,
            "is_scope_verified": is_scope_verified,
            "in_resolved_graph": record.in_resolved_graph,
            "declared_scope": record.declared_scope,
            "effective_scope": record.effective_scope,
            "resolved_version": record.resolved_version,
            "is_direct": record.is_direct,
            "is_transitive": record.is_transitive,
            "is_optional": record.is_optional,
            "source_pom": record.source_pom,
            "source_module": record.source_module,
            "resolution_method": repro["resolution_method"],
            "resolution_completeness": repro["resolution_completeness"],
            "evidence": reason,
            "metadata": meta,
        }

    @staticmethod
    def _build_unverified_result(
        package_name: str,
        package_version: str,
        provenance: str,
        reason: str,
        repro: Dict[str, Any],
        record: Optional[MavenDependencyRecord],
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        parsed = parse_maven_package_name(package_name)
        if record is not None:
            meta = record.to_metadata_dict()
        else:
            meta = MavenDependencyRecord(
                group_id=parsed["group_id"] or package_name,
                artifact_id=parsed["artifact_id"] or "",
                resolved_version="",
                dep_type=parsed["dep_type"] or "jar",
                classifier=parsed["classifier"] or "",
                dependency_role="UNVERIFIED",
                provenance=provenance,
                in_resolved_graph=False,
            ).to_metadata_dict()

        meta["dependency_role"] = "UNVERIFIED"
        meta["provenance"] = provenance
        meta["classification_reason"] = reason
        meta["requested_version"] = package_version or ""
        # Conservative continuation signal only: production scope is NOT confirmed.
        meta["is_production_scope_confirmed"] = False
        meta["should_continue_pipeline"] = True
        meta.update(repro)
        if extra_meta:
            meta.update(extra_meta)

        return {
            "status": "UNVERIFIED",
            "dependency_role": "UNVERIFIED",
            "provenance": provenance,
            "is_production": True,  # Legacy backward-compatible continuation flag; see is_production_scope_confirmed=False
            "is_production_scope_confirmed": False,
            "should_continue_pipeline": True,
            "is_scope_verified": False,
            "in_resolved_graph": bool(record.in_resolved_graph) if record else False,
            "declared_scope": record.declared_scope if record else None,
            "effective_scope": record.effective_scope if record else None,
            "resolved_version": record.resolved_version if record else "",
            "is_direct": bool(record.is_direct) if record else False,
            "is_transitive": bool(record.is_transitive) if record else (provenance == "TRANSITIVE"),
            "is_optional": bool(record.is_optional) if record else False,
            "source_pom": record.source_pom if record else "",
            "source_module": record.source_module if record else "",
            "resolution_method": repro["resolution_method"],
            "resolution_completeness": repro["resolution_completeness"],
            "evidence": reason,
            "metadata": meta,
        }


class MavenDependencyResolver:
    """Resolves Maven POMs and dependency graphs via Maven CLI + strict XML fallback."""

    def __init__(
        self,
        local_repo_dirs: Optional[List[Path]] = None,
        allow_maven_cli: bool = True,
        offline: bool = True,
        timeout_seconds: int = 30,
    ):
        if local_repo_dirs is None:
            default_repo = Path.home() / ".m2" / "repository"
            self.local_repo_dirs = [default_repo] if default_repo.exists() else []
        else:
            self.local_repo_dirs = [Path(p) for p in local_repo_dirs]
        self.allow_maven_cli = allow_maven_cli
        self.offline = offline
        self.timeout_seconds = timeout_seconds

    def resolve_project(
        self,
        manifests: Dict[str, str],
        active_profiles: Optional[List[str]] = None,
        extra_properties: Optional[Dict[str, str]] = None,
    ) -> MavenProjectResolution:
        """Resolve all Maven POM manifests in a repository into a unified resolution model."""
        now_iso = datetime.now(timezone.utc).isoformat()
        pom_manifests = {
            _normalize_pom_path(k): v
            for k, v in (manifests or {}).items()
            if _is_pom_path(k) and v is not None
        }
        canonical_manifest_blob = "\n".join(
            f"=== {k} ===\n{pom_manifests[k]}" for k in sorted(pom_manifests.keys())
        )
        input_hash = _sha256_text(canonical_manifest_blob)

        mvn_bin, maven_ver, java_ver = _detect_maven_and_java() if self.allow_maven_cli else (None, None, None)

        if not pom_manifests:
            return MavenProjectResolution(
                resolution_method="NO_POM_MANIFEST",
                resolution_mode="NO_POM",
                resolution_completeness="FAILED",
                maven_version=maven_ver,
                java_version=java_ver,
                resolution_timestamp=now_iso,
                input_manifests_sha256=input_hash,
                completeness_issues=["No pom.xml manifest available to resolve Maven dependencies."],
            )

        # 1. Pre-parse all raw POMs using ElementTree (detect malformed XML upfront)
        raw_trees: Dict[str, ET.Element] = {}
        malformed_poms: List[str] = []
        completeness_issues: List[str] = []

        for pom_path, xml_text in sorted(pom_manifests.items()):
            if not xml_text or not xml_text.strip():
                malformed_poms.append(pom_path)
                completeness_issues.append(f"Empty pom.xml manifest at '{pom_path}'.")
                continue
            try:
                raw_trees[pom_path] = ET.fromstring(xml_text)
            except ET.ParseError as exc:
                malformed_poms.append(pom_path)
                completeness_issues.append(f"Malformed POM XML at '{pom_path}': {exc}")

        if not raw_trees:
            return MavenProjectResolution(
                resolution_method="XML_POM_FALLBACK",
                resolution_mode="XML_FALLBACK",
                resolution_completeness="FAILED",
                maven_version=maven_ver,
                java_version=java_ver,
                resolution_timestamp=now_iso,
                input_manifests_sha256=input_hash,
                completeness_issues=completeness_issues,
                malformed_poms=malformed_poms,
            )

        # 2. Attempt authoritative Maven CLI execution on valid POMs
        cli_eff_poms: Dict[str, ET.Element] = {}
        cli_tree_roots: List[Dict[str, Any]] = []
        cli_active_profiles: List[str] = []
        eff_hash: Optional[str] = None
        tree_hash: Optional[str] = None
        cli_eff_ok = False
        cli_tree_ok = False
        cli_attempted = False
        cli_missing_poms: List[str] = []

        # A fragment lacking project coordinates cannot yield an effective Maven
        # model. Preserve its XML evidence without spawning a doomed JVM.
        has_full_pom = any(self._is_full_maven_pom(r) for r in raw_trees.values())
        if mvn_bin and self.allow_maven_cli and has_full_pom:
            cli_attempted = True
            cli_res = self._run_maven_cli(
                mvn_bin=mvn_bin,
                pom_manifests={k: pom_manifests[k] for k in raw_trees.keys()},
                raw_trees=raw_trees,
                active_profiles=active_profiles or [],
                extra_properties=extra_properties or {},
            )
            cli_eff_poms = cli_res["effective_poms"]
            cli_tree_roots = cli_res["tree_roots"]
            cli_active_profiles = cli_res["active_profiles"]
            eff_hash = cli_res["effective_pom_sha256"]
            tree_hash = cli_res["dependency_tree_sha256"]
            cli_eff_ok = cli_res["effective_pom_ok"]
            cli_tree_ok = cli_res["dependency_tree_ok"]
            cli_missing_poms = cli_res.get("missing_poms", [])
            completeness_issues.extend(cli_res["issues"])

        # 3. Build resolved module models (combining authoritative Maven effective-pom with raw POM inspection)
        module_models: Dict[str, _ResolvedPomModel] = {}
        repo_pom_cache: Dict[Tuple[str, str, str], Optional[_ResolvedPomModel]] = {}

        # Index raw POMs by (groupId, artifactId, version) for parent/sibling/BOM lookup
        workspace_index = self._index_raw_poms(raw_trees)

        for pom_path in sorted(raw_trees.keys()):
            raw_root = raw_trees[pom_path]
            eff_root = cli_eff_poms.get(pom_path)
            model = self._build_module_model(
                pom_path=pom_path,
                raw_root=raw_root,
                eff_root=eff_root,
                raw_trees=raw_trees,
                workspace_index=workspace_index,
                repo_pom_cache=repo_pom_cache,
                active_profiles=active_profiles or [],
                extra_properties=extra_properties or {},
                java_version=java_ver,
            )
            module_models[pom_path] = model

        # Aggregate structural diagnostics across modules
        all_active_profiles: Set[str] = set(cli_active_profiles)
        all_inactive_profiles: Set[str] = set()
        all_unknown_profiles: Set[str] = set()
        unresolved_parents: List[Dict[str, str]] = []
        unresolved_boms: List[Dict[str, str]] = []
        unresolved_properties: List[Dict[str, str]] = []

        for m in module_models.values():
            all_active_profiles.update(m.active_profiles)
            all_inactive_profiles.update(m.inactive_profiles)
            all_unknown_profiles.update(m.unknown_condition_profiles)
            if m.unresolved_parent:
                unresolved_parents.append(m.unresolved_parent)
                completeness_issues.append(
                    f"Unresolved parent POM {m.unresolved_parent['groupId']}:{m.unresolved_parent['artifactId']}:"
                    f"{m.unresolved_parent['version']} in '{m.source_pom}'."
                )
            for b in m.unresolved_boms:
                unresolved_boms.append(b)
                completeness_issues.append(
                    f"Unresolved BOM import {b['groupId']}:{b['artifactId']}:{b['version']} in '{m.source_pom}'."
                )
            for p in m.unresolved_properties:
                unresolved_properties.append(p)
                completeness_issues.append(
                    f"Unresolved property {p['placeholder']} in '{m.source_pom}' ({p['location']})."
                )
            if m.unknown_condition_profiles:
                completeness_issues.append(
                    f"Profile(s) with unverified activation conditions in '{m.source_pom}': "
                    f"{', '.join(m.unknown_condition_profiles)}."
                )

        # 4. Build dependency records (authoritative CLI tree if available, plus XML/POM path resolver)
        app_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        plugin_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        managed_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        excluded_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        optional_omitted_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        profile_cond_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        missing_transitive_poms: Set[str] = set()

        # Always collect build/plugin and profile-conditional declarations
        self._collect_plugin_and_profile_deps(module_models, plugin_deps, profile_cond_only)

        # Always compute XML/local-repo transitive path analysis (captures exclusions, optional paths, and fallback)
        xml_graph = self._resolve_xml_dependency_graph(
            module_models=module_models,
            raw_trees=raw_trees,
            workspace_index=workspace_index,
            repo_pom_cache=repo_pom_cache,
            active_profiles=active_profiles or [],
            extra_properties=extra_properties or {},
            java_version=java_ver,
        )
        missing_transitive_poms.update(xml_graph["missing_poms"])
        missing_transitive_poms.update(cli_missing_poms)

        if cli_tree_roots and (cli_tree_ok or cli_eff_ok):
            # Authoritative Maven dependency:tree output (full or partial CLI evidence)
            app_deps = self._build_records_from_cli_tree(
                cli_tree_roots=cli_tree_roots,
                module_models=module_models,
                xml_graph=xml_graph,
            )
            # Supplement exclusions/optional omitted records that CLI tree omitted
            self._populate_non_active_records(
                app_deps=app_deps,
                module_models=module_models,
                xml_graph=xml_graph,
                managed_only=managed_only,
                excluded_only=excluded_only,
                optional_omitted_only=optional_omitted_only,
            )
        else:
            # Use resolved direct + local-POM transitive records
            app_deps = xml_graph["app_deps"]
            if xml_graph["missing_poms"]:
                completeness_issues.append(
                    f"Missing {len(xml_graph['missing_poms'])} transitive POM(s) in local repository: "
                    f"{', '.join(sorted(xml_graph['missing_poms'])[:5])}."
                )
            self._populate_non_active_records(
                app_deps=app_deps,
                module_models=module_models,
                xml_graph=xml_graph,
                managed_only=managed_only,
                excluded_only=excluded_only,
                optional_omitted_only=optional_omitted_only,
            )

        # 5. Determine resolution_method, resolution_mode, and resolution_completeness strictly
        any_direct_deps = any(len(m.direct_deps) > 0 for m in module_models.values())
        all_modules_eff_ok = cli_eff_ok and len(cli_eff_poms) >= len(raw_trees) and not malformed_poms
        no_structural_gaps = (
            not malformed_poms
            and not unresolved_parents
            and not unresolved_boms
            and not unresolved_properties
            and not all_unknown_profiles
        )
        cli_rejected_full_pom = cli_attempted and has_full_pom and not all_modules_eff_ok
        has_clean_direct_models = (
            no_structural_gaps
            and not cli_rejected_full_pom
            and all(
                not m.unresolved_parent and not m.unresolved_boms and not m.unresolved_properties
                for m in module_models.values()
            )
        )

        if cli_tree_ok and all_modules_eff_ok:
            resolution_method = "MAVEN_CLI_TREE"
            resolution_completeness = "COMPLETE" if no_structural_gaps else "PARTIAL"
        elif all_modules_eff_ok and no_structural_gaps and not any_direct_deps:
            # Maven effective-pom authoritatively proved zero active <dependencies> across all modules
            resolution_method = "MAVEN_CLI_EFFECTIVE_POM"
            resolution_completeness = "COMPLETE"
        elif cli_eff_ok or cli_tree_ok:
            resolution_method = (
                "MAVEN_CLI_EFFECTIVE_POM_AND_XML_FALLBACK"
                if cli_eff_ok
                else "MAVEN_CLI_PARTIAL_PLUS_XML_FALLBACK"
            )
            resolution_completeness = "PARTIAL"
        else:
            resolution_method = "XML_POM_FALLBACK"
            # Rule: XML fallback must NEVER claim COMPLETE when it cannot establish full Maven semantics
            resolution_completeness = "PARTIAL" if module_models else "FAILED"

        if cli_attempted and (cli_eff_ok or cli_tree_ok):
            resolution_mode = "MAVEN_OFFLINE" if self.offline else "MAVEN_ONLINE"
        else:
            resolution_mode = "XML_FALLBACK"

        # Deduplicate completeness issues preserving order
        dedup_issues = list(dict.fromkeys(completeness_issues))

        def compiler_target(model):
            root = cli_eff_poms.get(model.source_pom)
            plugins = _child(_child(root, "build"), "plugins")
            config = execution = None
            for plugin in _children(plugins, "plugin"):
                if _child_text(plugin, "artifactId") != "maven-compiler-plugin":
                    continue
                config = _child(plugin, "configuration")
                for item in _children(_child(plugin, "executions"), "execution"):
                    if _child_text(item, "id") == "default-compile":
                        execution = _child(item, "configuration")
            for name in ("release", "target"):
                value = (_child_text(execution, name) or _child_text(config, name)
                         or model.properties.get("maven.compiler." + name))
                if value:
                    value, unresolved = _interpolate_str(value, model.properties)
                    value = value.removeprefix("1.")
                    return int(value) if not unresolved and value.isdecimal() else -1
            return None

        modules_summary = [
            {
                "source_pom": m.source_pom,
                "module": m.module_coord,
                "java_target": compiler_target(m),
                "packaging": m.packaging,
                "effective_pom_used": m.effective_pom_used,
                "direct_dependencies_count": len(m.direct_deps),
                "plugin_dependencies_count": len(m.plugin_deps),
                "active_profiles": list(m.active_profiles),
            }
            for m in module_models.values()
        ]

        result = MavenProjectResolution(
            resolution_method=resolution_method,
            resolution_mode=resolution_mode,
            resolution_completeness=resolution_completeness,
            maven_version=maven_ver,
            java_version=java_ver,
            active_profiles=sorted(all_active_profiles),
            inactive_profiles=sorted(all_inactive_profiles - all_active_profiles),
            unknown_condition_profiles=sorted(all_unknown_profiles),
            resolution_timestamp=now_iso,
            effective_pom_sha256=eff_hash,
            dependency_tree_sha256=tree_hash,
            input_manifests_sha256=input_hash,
            completeness_issues=dedup_issues,
            malformed_poms=malformed_poms,
            unresolved_parents=unresolved_parents,
            unresolved_boms=unresolved_boms,
            unresolved_properties=unresolved_properties,
            missing_transitive_poms=sorted(missing_transitive_poms),
            modules=modules_summary,
            application_dependencies=app_deps,
            build_plugin_dependencies=plugin_deps,
            managed_only_dependencies=managed_only,
            excluded_dependencies=excluded_only,
            optional_omitted_dependencies=optional_omitted_only,
            profile_conditional_dependencies=profile_cond_only,
            has_clean_direct_models=has_clean_direct_models,
        )
        if cli_tree_ok:
            for model in module_models.values():
                matches = [t for t in cli_tree_roots if
                           ":".join(t[k] for k in ("group_id", "artifact_id", "version")) == model.module_coord]
                if model.effective_pom_used and len(matches) == 1:
                    result.module_trees[model.source_pom] = matches[0]
        return result

    # ------------------------------------------------------------------
    # Maven CLI execution
    # ------------------------------------------------------------------

    def _run_maven_cli(
        self,
        mvn_bin: str,
        pom_manifests: Dict[str, str],
        raw_trees: Dict[str, ET.Element],
        active_profiles: List[str],
        extra_properties: Dict[str, str],
    ) -> Dict[str, Any]:
        issues: List[str] = []
        effective_poms: Dict[str, ET.Element] = {}
        tree_roots: List[Dict[str, Any]] = []
        cli_active_profiles: List[str] = []
        eff_contents: List[str] = []
        tree_contents: List[str] = []
        tree_missing_poms: List[str] = []
        eff_ok = True
        tree_ok = True

        with tempfile.TemporaryDirectory(prefix="ssc_mvn_l1_", ignore_cleanup_errors=True) as tmp_dir:
            tmp_path = Path(tmp_dir)
            for rel_pom, content in pom_manifests.items():
                dest = tmp_path / rel_pom
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

            # Determine root POMs to invoke (shallowest first, skipping POMs already covered by a reactor)
            sorted_poms = sorted(pom_manifests.keys(), key=lambda p: (p.count("/"), p))
            covered_poms: Set[str] = set()
            has_any_profiles = any(
                _child(root, "profiles") is not None for root in raw_trees.values()
            )

            common_flags = ["-B"]
            if self.offline:
                common_flags.append("-o")
            if active_profiles:
                common_flags.append(f"-P{','.join(active_profiles)}")
            for k, v in extra_properties.items():
                common_flags.append(f"-D{k}={v}")

            for idx, root_rel in enumerate(sorted_poms):
                if root_rel in covered_poms:
                    continue
                pom_file = tmp_path / root_rel
                eff_file = tmp_path / f"__effective_{idx}.xml"
                tree_file = tmp_path / f"__tree_{idx}.txt"
                root_eff_map: Dict[str, ET.Element] = {}
                root_eff_ok = False

                def _run_mvn_cmd(cmd_args: List[str], timeout_sec: int):
                    if os.name == "nt" and getattr(subprocess.run, "__module__", "") == "subprocess":
                        proc_p = subprocess.Popen(
                            cmd_args,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                        try:
                            out_s, err_s = proc_p.communicate(timeout=timeout_sec)
                            return subprocess.CompletedProcess(cmd_args, proc_p.returncode, out_s, err_s)
                        except subprocess.TimeoutExpired:
                            subprocess.run(
                                ["taskkill", "/F", "/T", "/PID", str(proc_p.pid)],
                                capture_output=True,
                                timeout=10,
                            )
                            try:
                                proc_p.communicate(timeout=3)
                            except Exception:
                                proc_p.kill()
                            raise
                    return subprocess.run(cmd_args, capture_output=True, text=True, timeout=timeout_sec)

                # 1. help:effective-pom
                cmd_eff = [
                    mvn_bin,
                    *common_flags,
                    "-f",
                    str(pom_file),
                    "help:effective-pom",
                    f"-Doutput={eff_file}",
                ]
                try:
                    proc = _run_mvn_cmd(cmd_eff, self.timeout_seconds)
                    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
                    if proc.returncode == 0 and eff_file.exists():
                        eff_text = eff_file.read_text(encoding="utf-8", errors="replace")
                        eff_contents.append(eff_text)
                        root_eff_map = self._map_effective_poms(
                            eff_text, tmp_path, pom_manifests, raw_trees, root_rel
                        )
                        effective_poms.update(root_eff_map)
                        covered_poms.update(root_eff_map.keys())
                        covered_poms.add(root_rel)
                        root_eff_ok = bool(root_eff_map)
                    else:
                        eff_ok = False
                        err_summary = self._extract_mvn_error_summary(combined)
                        issues.append(f"Maven effective-pom failed for '{root_rel}': {err_summary}")
                except subprocess.TimeoutExpired:
                    eff_ok = False
                    issues.append(f"Maven effective-pom timed out after {self.timeout_seconds}s for '{root_rel}'.")
                except Exception as exc:
                    eff_ok = False
                    issues.append(f"Maven effective-pom error for '{root_rel}': {exc}")

                if not root_eff_ok and idx == 0 and len(sorted_poms) > 3:
                    issues.append(
                        f"Skipping remaining {len(sorted_poms) - 1} submodule Maven CLI probes after root reactor '{root_rel}' failed; using XML fallback."
                    )
                    tree_ok = False
                    break

                # 2. help:active-profiles (only when POMs define profiles)
                if has_any_profiles and root_eff_ok:
                    cmd_prof = [mvn_bin, *common_flags, "-f", str(pom_file), "help:active-profiles"]
                    try:
                        proc_p = _run_mvn_cmd(cmd_prof, self.timeout_seconds)
                        if proc_p.returncode == 0:
                            cli_active_profiles.extend(
                                self._parse_active_profiles_output(proc_p.stdout or "")
                            )
                    except Exception:
                        pass

                # 3. dependency:tree (only when effective POMs actually declare active dependencies)
                # Note: invoke without -DoutputFile so multi-module reactors emit all module trees to stdout
                # instead of overwriting a single outputFile across modules.
                has_eff_deps = any(
                    bool(_children(_child(eff_el, "dependencies"), "dependency"))
                    for eff_el in root_eff_map.values()
                )
                if has_eff_deps and root_eff_ok:
                    cmd_tree = [
                        mvn_bin,
                        *common_flags,
                        "-f",
                        str(pom_file),
                        "dependency:tree",
                        "-DoutputType=text",
                    ]
                    try:
                        proc_t = _run_mvn_cmd(cmd_tree, self.timeout_seconds)
                        combined_t = f"{proc_t.stdout or ''}\n{proc_t.stderr or ''}"
                        extracted_tree_text = self._extract_tree_blocks_from_stdout(proc_t.stdout or "")
                        parsed_roots = self._parse_dependency_tree_text(extracted_tree_text) if extracted_tree_text else []
                        # A successful reactor invocation can still yield only a
                        # subset of the expected module trees. Never infer absence
                        # from that subset, even when Maven returned zero.
                        missing = self._missing_tree_modules(root_eff_map, parsed_roots)
                        if missing:
                            tree_ok = False
                            issues.append("Missing dependency tree for: " + ", ".join(missing))
                        tree_warnings = self._extract_tree_warning_gaps(combined_t)
                        if tree_warnings:
                            tree_missing_poms.extend(tree_warnings)
                        if proc_t.returncode == 0 and parsed_roots and not tree_warnings:
                            tree_contents.append(extracted_tree_text)
                            tree_roots.extend(parsed_roots)
                        elif proc_t.returncode == 0 and parsed_roots and tree_warnings:
                            # Maven returned exit code 0 but warned that one or more dependency POMs were missing;
                            # preserve the partial tree while refusing COMPLETE status.
                            tree_ok = False
                            tree_contents.append(extracted_tree_text)
                            tree_roots.extend(parsed_roots)
                            issues.append(
                                f"Maven dependency:tree reported missing/unresolvable POM metadata for '{root_rel}': "
                                f"{', '.join(tree_warnings[:6])}."
                            )
                        elif proc_t.returncode == 0:
                            tree_ok = False
                            issues.append(f"Maven dependency:tree produced empty output for '{root_rel}'.")
                        else:
                            tree_ok = False
                            if parsed_roots:
                                tree_contents.append(extracted_tree_text)
                                tree_roots.extend(parsed_roots)
                            err_summary = self._extract_mvn_error_summary(combined_t)
                            issues.append(f"Maven dependency:tree failed for '{root_rel}': {err_summary}")
                    except subprocess.TimeoutExpired:
                        tree_ok = False
                        issues.append(f"Maven dependency:tree timed out after {self.timeout_seconds}s for '{root_rel}'.")
                    except Exception as exc:
                        tree_ok = False
                        issues.append(f"Maven dependency:tree error for '{root_rel}': {exc}")

        eff_hash = _sha256_text("\n".join(eff_contents)) if eff_contents else None
        tree_hash = _sha256_text("\n".join(tree_contents)) if tree_contents else None
        if not effective_poms:
            eff_ok = False

        return {
            "effective_poms": effective_poms,
            "tree_roots": tree_roots,
            "active_profiles": list(dict.fromkeys(cli_active_profiles)),
            "effective_pom_sha256": eff_hash,
            "dependency_tree_sha256": tree_hash,
            "effective_pom_ok": eff_ok,
            "dependency_tree_ok": tree_ok and bool(tree_roots) and not tree_missing_poms,
            "missing_poms": list(dict.fromkeys(tree_missing_poms)),
            "issues": issues,
        }

    @staticmethod
    def _missing_tree_modules(effective, trees):
        observed = {(t["group_id"], t["artifact_id"], t["version"]) for t in trees if t["nodes"]}
        return sorted(path for path, pom in effective.items()
                      if _children(_child(pom, "dependencies"), "dependency")
                      and tuple(_child_text(pom, k) for k in ("groupId", "artifactId", "version")) not in observed)

    @staticmethod
    def _extract_tree_warning_gaps(output: str) -> List[str]:
        """Detect Maven offline/incomplete dependency resolution warnings even on rc=0."""
        gaps: List[str] = []
        if not output:
            return gaps
        for m in re.finditer(
            r"\[(?:WARNING|ERROR)\]\s+The POM for\s+([^\s]+)\s+is\s+(?:missing|invalid)[^\r\n]*",
            output,
        ):
            gaps.append(m.group(1).strip())
        for m in re.finditer(
            r"\[(?:WARNING|ERROR)\]\s+(?:Failed to collect dependencies|Could not resolve dependencies|Could not find artifact)\b[^\r\n]*",
            output,
        ):
            line = m.group(0).strip()
            if line not in gaps:
                gaps.append(line[:180])
        return list(dict.fromkeys(gaps))

    @staticmethod
    def _extract_mvn_error_summary(output: str) -> str:
        err_lines = [
            ln.replace("[ERROR]", "").strip()
            for ln in (output or "").splitlines()
            if "[ERROR]" in ln or "[FATAL]" in ln
        ]
        meaningful = [ln for ln in err_lines if ln and not ln.startswith(("->", "To see", "Re-run", "For more", "[Help"))]
        if meaningful:
            return " | ".join(meaningful[:4])[:400]
        return "Maven command returned non-zero status."

    @staticmethod
    def _map_effective_poms(
        eff_xml: str,
        tmp_root: Path,
        pom_manifests: Dict[str, str],
        raw_trees: Dict[str, ET.Element],
        fallback_pom_path: str,
    ) -> Dict[str, ET.Element]:
        mapped: Dict[str, ET.Element] = {}
        try:
            root = ET.fromstring(eff_xml)
        except ET.ParseError:
            return mapped

        tag = _strip_ns(root.tag)
        project_elems = _children(root, "project") if tag == "projects" else ([root] if tag == "project" else [])
        tmp_resolved = tmp_root.resolve()

        # Precompute (groupId, artifactId) -> pom_paths from raw_trees for fallback matching
        ga_to_paths: Dict[Tuple[str, str], List[str]] = {}
        for rel_p, raw_r in raw_trees.items():
            raw_parent = _child(raw_r, "parent")
            rg = (_child_text(raw_r, "groupId") or _child_text(raw_parent, "groupId")).lower()
            ra = _child_text(raw_r, "artifactId").lower()
            if rg and ra:
                ga_to_paths.setdefault((rg, ra), []).append(rel_p)

        for proj in project_elems:
            build_el = _child(proj, "build")
            build_dir_str = _child_text(build_el, "directory")
            matched_rel: Optional[str] = None
            if build_dir_str:
                try:
                    mod_dir = Path(build_dir_str).resolve().parent
                    rel_dir = mod_dir.relative_to(tmp_resolved).as_posix()
                    candidate = "pom.xml" if rel_dir in ("", ".") else f"{rel_dir}/pom.xml"
                    if candidate in pom_manifests:
                        matched_rel = candidate
                except Exception:
                    pass

            if not matched_rel:
                if len(project_elems) == 1 and fallback_pom_path in pom_manifests:
                    matched_rel = fallback_pom_path
                else:
                    gid = _child_text(proj, "groupId").lower()
                    aid = _child_text(proj, "artifactId").lower()
                    cands = [p for p in ga_to_paths.get((gid, aid), []) if p not in mapped]
                    if cands:
                        matched_rel = cands[0]

            if matched_rel:
                mapped[matched_rel] = proj

        return mapped

    @staticmethod
    def _parse_active_profiles_output(stdout_text: str) -> List[str]:
        profiles: List[str] = []
        for line in (stdout_text or "").splitlines():
            m = re.match(r"^\s*-\s+([^\s(]+)\s+\(source:", line)
            if m:
                profiles.append(m.group(1).strip())
        return profiles

    @staticmethod
    def _is_full_maven_pom(raw_root: ET.Element) -> bool:
        """Return True if raw POM declares full Maven coordinates (not a bare test snippet)."""
        has_mv = bool(_child_text(raw_root, "modelVersion"))
        has_aid = bool(_child_text(raw_root, "artifactId"))
        parent_el = _child(raw_root, "parent")
        has_gid = bool(_child_text(raw_root, "groupId") or _child_text(parent_el, "groupId"))
        has_ver = bool(_child_text(raw_root, "version") or _child_text(parent_el, "version"))
        return has_mv and has_aid and has_gid and has_ver

    @staticmethod
    def _strip_mvn_info_prefix(raw_line: str) -> str:
        line = raw_line.rstrip("\r\n")
        if line.startswith("[INFO] "):
            return line[7:]
        if line == "[INFO]":
            return ""
        if line.startswith("[INFO]"):
            return line[6:]
        return line

    @staticmethod
    def _is_tree_root_line(line: str) -> bool:
        stripped = line.strip()
        if not stripped or stripped.startswith(("-", "=", "[", "|", "\\", "+")):
            return False
        parts = stripped.split(":")
        return len(parts) in (4, 5) and all(
            p and not any(ch.isspace() for ch in p) and "/" not in p and "[" not in p and "]" not in p
            for p in parts
        )

    @classmethod
    def _extract_tree_blocks_from_stdout(cls, stdout_text: str) -> str:
        """Extract clean dependency:tree blocks for all reactor modules from Maven stdout."""
        blocks: List[str] = []
        in_tree = False
        for raw_line in (stdout_text or "").splitlines():
            line = cls._strip_mvn_info_prefix(raw_line)
            stripped = line.strip()
            if not stripped:
                if in_tree:
                    blocks.append("")
                in_tree = False
                continue
            if stripped.startswith(("---", "===", "Building ", "Skipping ", "[ERROR]", "[WARNING]")):
                if in_tree:
                    blocks.append("")
                in_tree = False
                continue
            if cls._is_tree_root_line(line):
                in_tree = True
                blocks.append(stripped)
                continue
            if in_tree and re.match(r"^([| ]*)(?:\+- |\\- )(.+)$", line):
                blocks.append(line)
                continue
            if in_tree:
                blocks.append("")
                in_tree = False
        return "\n".join(blocks).strip()

    @staticmethod
    def _parse_dependency_tree_text(tree_text: str) -> List[Dict[str, Any]]:
        """Parse Maven `dependency:tree -DoutputType=text` output into root trees."""
        trees: List[Dict[str, Any]] = []
        current_root: Optional[Dict[str, Any]] = None
        stack: List[Tuple[int, Dict[str, Any]]] = []

        for raw_line in (tree_text or "").splitlines():
            line = MavenDependencyResolver._strip_mvn_info_prefix(raw_line)
            stripped = line.strip()
            if not stripped or stripped.startswith(("---", "===", "Building ", "Skipping ")):
                current_root = None
                stack = []
                continue

            branch_match = re.match(r"^([| ]*)(?:\+- |\\- )(.+)$", line)
            if not branch_match:
                if MavenDependencyResolver._is_tree_root_line(line):
                    parts = stripped.split(":")
                    current_root = {
                        "group_id": parts[0],
                        "artifact_id": parts[1],
                        "dep_type": parts[2],
                        "version": parts[3],
                        "nodes": [],
                    }
                    trees.append(current_root)
                    stack = [(0, current_root)]
                else:
                    current_root = None
                    stack = []
                continue

            if current_root is None:
                continue

            prefix = branch_match.group(1)
            payload = branch_match.group(2).strip()
            depth = (len(prefix) // 3) + 1

            is_optional = False
            if payload.endswith("(optional)"):
                is_optional = True
                payload = payload[: -len("(optional)")].strip()
            # Strip optional trailing annotations like `(version managed from ...)`
            if " (" in payload:
                payload = payload.split(" (", 1)[0].strip()

            coords = payload.split(":")
            if len(coords) == 5:
                gid, aid, dtype, ver, scope = coords
                classifier = ""
            elif len(coords) >= 6:
                gid, aid, dtype, classifier, ver, scope = coords[:6]
            else:
                continue

            while stack and stack[-1][0] >= depth:
                stack.pop()

            parent_label = (
                f"{stack[-1][1]['group_id']}:{stack[-1][1]['artifact_id']}:{stack[-1][1]['version']}"
                if stack
                else f"{current_root['group_id']}:{current_root['artifact_id']}:{current_root['version']}"
            )
            parent_path = list(stack[-1][1].get("path", [parent_label])) if stack else [parent_label]
            node_label = f"{gid}:{aid}:{ver} ({scope})"
            node = {
                "group_id": gid,
                "artifact_id": aid,
                "dep_type": dtype or "jar",
                "classifier": classifier or "",
                "version": ver,
                "scope": scope.lower(),
                "depth": depth,
                "optional": is_optional,
                "path": parent_path + [node_label],
            }
            current_root["nodes"].append(node)
            stack.append((depth, node))

        return trees

    # ------------------------------------------------------------------
    # Explicit XML POM Model Builder & Inherited Semantics
    # ------------------------------------------------------------------

    @staticmethod
    def _index_raw_poms(raw_trees: Dict[str, ET.Element]) -> Dict[Tuple[str, str], List[str]]:
        index: Dict[Tuple[str, str], List[str]] = {}
        for path, root in raw_trees.items():
            parent_el = _child(root, "parent")
            gid = _child_text(root, "groupId") or _child_text(parent_el, "groupId")
            aid = _child_text(root, "artifactId")
            if gid and aid:
                index.setdefault((gid.lower(), aid.lower()), []).append(path)
        return index

    def _find_local_repo_pom(self, group_id: str, artifact_id: str, version: str) -> Optional[ET.Element]:
        if not group_id or not artifact_id or not version or "${" in version:
            return None
        group_rel = Path(*group_id.split("."))
        pom_rel = group_rel / artifact_id / version / f"{artifact_id}-{version}.pom"
        for repo_dir in self.local_repo_dirs:
            candidate = repo_dir / pom_rel
            if candidate.is_file():
                try:
                    return ET.fromstring(candidate.read_text(encoding="utf-8", errors="replace"))
                except ET.ParseError:
                    return None
        return None

    def _evaluate_profiles(
        self,
        root: ET.Element,
        raw_pom_path: str,
        explicit_active_profiles: List[str],
        extra_properties: Dict[str, str],
        java_version: Optional[str],
        workspace_paths: Set[str],
    ) -> Tuple[List[str], List[str], List[str], List[ET.Element], List[Tuple[str, ET.Element]]]:
        """Evaluate Maven `<profiles>` returning active profile elements and inactive/conditional elements."""
        profiles_el = _child(root, "profiles")
        if profiles_el is None:
            return [], [], [], [], []

        explicit_set = {p.strip() for p in explicit_active_profiles if p.strip() and not p.strip().startswith("!")}
        negated_set = {p.strip()[1:] for p in explicit_active_profiles if p.strip().startswith("!")}

        active_ids: List[str] = []
        inactive_ids: List[str] = []
        unknown_ids: List[str] = []
        active_elems: List[ET.Element] = []
        conditional_elems: List[Tuple[str, ET.Element]] = []

        for prof in _children(profiles_el, "profile"):
            pid = _child_text(prof, "id") or "<unnamed-profile>"
            act_el = _child(prof, "activation")

            if pid in negated_set:
                inactive_ids.append(pid)
                conditional_elems.append((pid, prof))
                continue

            if pid in explicit_set:
                active_ids.append(pid)
                active_elems.append(prof)
                continue

            if act_el is None:
                inactive_ids.append(pid)
                conditional_elems.append((pid, prof))
                continue

            active_by_default = _parse_bool(_child_text(act_el, "activeByDefault"))
            if active_by_default and not explicit_set:
                active_ids.append(pid)
                active_elems.append(prof)
                continue

            # Check property/jdk/os/file activation conditions
            matched_conditions: List[Optional[bool]] = []
            prop_act = _child(act_el, "property")
            if prop_act is not None:
                pname = _child_text(prop_act, "name")
                pval = _child_text(prop_act, "value")
                if pname.startswith("!"):
                    key = pname[1:]
                    if key in extra_properties:
                        matched_conditions.append(False)
                    else:
                        # Unspecified property means !prop could hold locally unless supplied at build time
                        matched_conditions.append(None)
                elif pname:
                    if pname in extra_properties:
                        actual = extra_properties[pname]
                        matched_conditions.append(actual == pval if pval else True)
                    else:
                        matched_conditions.append(None)

            jdk_text = _child_text(act_el, "jdk")
            if jdk_text:
                matched_conditions.append(_parse_jdk_match(jdk_text, java_version))

            os_act = _child(act_el, "os")
            if os_act is not None:
                os_family = _child_text(os_act, "family").lower()
                if os_family:
                    cur_sys = platform.system().lower()
                    if os_family == "windows":
                        matched_conditions.append(cur_sys == "windows")
                    elif os_family == "unix":
                        matched_conditions.append(cur_sys in ("linux", "darwin"))
                    elif os_family == "mac":
                        matched_conditions.append(cur_sys == "darwin")
                    else:
                        matched_conditions.append(None)
                else:
                    matched_conditions.append(None)

            file_act = _child(act_el, "file")
            if file_act is not None:
                exists_path = _child_text(file_act, "exists")
                missing_path = _child_text(file_act, "missing")
                base_dir = raw_pom_path.rsplit("/", 1)[0] if "/" in raw_pom_path else ""
                if exists_path and not "${" in exists_path:
                    cand = f"{base_dir}/{exists_path}" if base_dir else exists_path
                    matched_conditions.append(_normalize_pom_path(cand) in workspace_paths)
                elif missing_path and not "${" in missing_path:
                    cand = f"{base_dir}/{missing_path}" if base_dir else missing_path
                    matched_conditions.append(_normalize_pom_path(cand) not in workspace_paths)
                else:
                    matched_conditions.append(None)

            if matched_conditions and all(c is True for c in matched_conditions):
                active_ids.append(pid)
                active_elems.append(prof)
            elif any(c is None for c in matched_conditions):
                unknown_ids.append(pid)
                inactive_ids.append(pid)
                conditional_elems.append((pid, prof))
            else:
                inactive_ids.append(pid)
                conditional_elems.append((pid, prof))

        return active_ids, inactive_ids, unknown_ids, active_elems, conditional_elems

    def _build_module_model(
        self,
        pom_path: str,
        raw_root: ET.Element,
        eff_root: Optional[ET.Element],
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
        repo_pom_cache: Dict[Tuple[str, str, str], Optional[_ResolvedPomModel]],
        active_profiles: List[str],
        extra_properties: Dict[str, str],
        java_version: Optional[str],
        visited_parents: Optional[Set[str]] = None,
        visited_boms: Optional[Set[Tuple[str, str, str]]] = None,
    ) -> _ResolvedPomModel:
        """Build resolved model for one POM using Maven effective-pom if available, else XML inheritance."""
        visited_parents = set(visited_parents or set())
        visited_boms = set(visited_boms or set())

        # Inspect raw POM profiles & build plugins regardless of effective-pom
        workspace_paths = set(raw_trees.keys())
        act_ids, inact_ids, unk_ids, act_elems, cond_elems = self._evaluate_profiles(
            raw_root, pom_path, active_profiles, extra_properties, java_version, workspace_paths
        )

        # If Maven CLI produced an authoritative effective POM, prefer it for coordinates/props/deps
        if eff_root is not None:
            gid = _child_text(eff_root, "groupId")
            aid = _child_text(eff_root, "artifactId")
            ver = _child_text(eff_root, "version")
            pkg = _child_text(eff_root, "packaging") or "jar"
            props = self._extract_properties(eff_root)
            props.update(self._builtin_props(gid, aid, ver, pkg, None))

            managed, _, unresolved_props = self._extract_dependency_management(
                eff_root, props, pom_path, f"{gid}:{aid}:{ver}"
            )
            direct_deps, dup_decls, dep_unresolved_props = self._extract_dependencies_list(
                eff_root, props, managed, pom_path, f"{gid}:{aid}:{ver}", None
            )
            unresolved_props.extend(dep_unresolved_props)

            # Preserve raw declared_scope (None when omitted) and duplicate declarations from raw POM chain
            raw_decl_map, raw_dups = self._collect_raw_declared_decls_chain(
                pom_path, raw_root, raw_trees, workspace_index, props, act_elems
            )
            for d in direct_deps:
                d.effective_scope_override = d.declared_scope or "compile"
                if d.gatc_key in raw_decl_map:
                    raw_d = raw_decl_map[d.gatc_key]
                    d.declared_scope = raw_d.declared_scope
                    if raw_d.profile_id:
                        d.profile_id = raw_d.profile_id
            for k, lst in raw_dups.items():
                dup_decls.setdefault(k, []).extend(lst)

            # Extract explicitly declared plugin deps from raw POM + parent chain (avoid super-POM noise)
            plugin_deps = self._collect_raw_plugin_deps_chain(
                pom_path, raw_root, raw_trees, workspace_index, props, act_elems
            )

            # Conditional / inactive profile deps from raw POM
            cond_deps = self._extract_conditional_profile_deps(
                cond_elems, props, managed, pom_path, f"{gid}:{aid}:{ver}"
            )

            modules = [
                (m_el.text or "").strip()
                for m_el in _children(_child(eff_root, "modules"), "module")
                if (m_el.text or "").strip()
            ]

            return _ResolvedPomModel(
                source_pom=pom_path,
                group_id=gid,
                artifact_id=aid,
                version=ver,
                packaging=pkg,
                modules=modules,
                properties=props,
                managed_deps=managed,
                direct_deps=direct_deps,
                duplicate_decls=dup_decls,
                plugin_deps=plugin_deps,
                profile_conditional_deps=cond_deps,
                active_profiles=act_ids,
                inactive_profiles=inact_ids,
                unknown_condition_profiles=unk_ids,
                unresolved_properties=unresolved_props,
                effective_pom_used=True,
            )

        # Pure XML inheritance + BOM + profile + interpolation fallback
        parent_el = _child(raw_root, "parent")
        parent_model: Optional[_ResolvedPomModel] = None
        unresolved_parent: Optional[Dict[str, str]] = None
        parent_coords_tuple: Optional[Tuple[str, str, str, str]] = None

        if parent_el is not None:
            pg = _child_text(parent_el, "groupId")
            pa = _child_text(parent_el, "artifactId")
            pv = _child_text(parent_el, "version")
            rel_path = _child_text(parent_el, "relativePath")
            has_empty_rel = _child(parent_el, "relativePath") is not None and rel_path == ""
            if not has_empty_rel and not rel_path:
                rel_path = "../pom.xml"
            parent_coords_tuple = (pg, pa, pv, rel_path)

            parent_pom_key = self._locate_parent_pom(
                pom_path, pg, pa, pv, rel_path, has_empty_rel, raw_trees, workspace_index
            )
            if parent_pom_key and parent_pom_key not in visited_parents:
                visited_parents.add(pom_path)
                parent_model = self._build_module_model(
                    pom_path=parent_pom_key,
                    raw_root=raw_trees[parent_pom_key],
                    eff_root=None,
                    raw_trees=raw_trees,
                    workspace_index=workspace_index,
                    repo_pom_cache=repo_pom_cache,
                    active_profiles=active_profiles,
                    extra_properties=extra_properties,
                    java_version=java_version,
                    visited_parents=visited_parents,
                    visited_boms=visited_boms,
                )
            else:
                # Try local Maven repository
                cache_key = (pg.lower(), pa.lower(), pv)
                if cache_key not in repo_pom_cache:
                    repo_pom_root = self._find_local_repo_pom(pg, pa, pv)
                    if repo_pom_root is not None:
                        repo_pom_cache[cache_key] = self._build_module_model(
                            pom_path=f".m2:{pg}:{pa}:{pv}",
                            raw_root=repo_pom_root,
                            eff_root=None,
                            raw_trees={},
                            workspace_index={},
                            repo_pom_cache=repo_pom_cache,
                            active_profiles=active_profiles,
                            extra_properties=extra_properties,
                            java_version=java_version,
                            visited_parents=visited_parents | {pom_path},
                            visited_boms=visited_boms,
                        )
                    else:
                        repo_pom_cache[cache_key] = None
                parent_model = repo_pom_cache[cache_key]

            if parent_model is None:
                unresolved_parent = {"groupId": pg, "artifactId": pa, "version": pv}

        # Coordinates & inherited properties
        props: Dict[str, str] = {}
        if parent_model is not None:
            props.update(parent_model.properties)
        props.update(self._extract_properties(raw_root))
        for prof_el in act_elems:
            props.update(self._extract_properties(prof_el))
        props.update(extra_properties)

        raw_gid = _child_text(raw_root, "groupId") or (parent_model.group_id if parent_model else (parent_coords_tuple[0] if parent_coords_tuple else ""))
        raw_aid = _child_text(raw_root, "artifactId")
        raw_ver = _child_text(raw_root, "version") or (parent_model.version if parent_model else (parent_coords_tuple[2] if parent_coords_tuple else ""))
        pkg = _child_text(raw_root, "packaging") or "jar"

        gid, gid_unres = _interpolate_str(raw_gid, props)
        aid, aid_unres = _interpolate_str(raw_aid, props)
        ver, ver_unres = _interpolate_str(raw_ver, props)
        props.update(self._builtin_props(gid, aid, ver, pkg, parent_coords_tuple))

        unresolved_props: List[Dict[str, str]] = []
        for u in gid_unres + aid_unres + ver_unres:
            unresolved_props.append({"placeholder": f"${{{u}}}", "location": "project coordinates"})

        # Build merged dependencyManagement (parent -> imported BOMs -> local dependencyManagement -> active profiles)
        merged_managed: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = {}
        if parent_model is not None:
            merged_managed.update(parent_model.managed_deps)

        local_managed, bom_imports, dm_unres = self._extract_dependency_management(
            raw_root, props, pom_path, f"{gid}:{aid}:{ver}"
        )
        unresolved_props.extend(dm_unres)

        for prof_el in act_elems:
            p_dm, p_boms, p_unres = self._extract_dependency_management(
                prof_el, props, pom_path, f"{gid}:{aid}:{ver}"
            )
            local_managed.update(p_dm)
            bom_imports.extend(p_boms)
            unresolved_props.extend(p_unres)

        unresolved_boms: List[Dict[str, str]] = []
        if parent_model is not None:
            unresolved_boms.extend(parent_model.unresolved_boms)
            unresolved_props.extend(parent_model.unresolved_properties)

        # Earlier BOM wins on duplicates; explicit local dependencyManagement overrides BOMs
        bom_managed_merged: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = {}
        for bom_g, bom_a, bom_v, bom_unres in bom_imports:
            if bom_unres or "${" in bom_v or not bom_g or not bom_a or not bom_v:
                unresolved_boms.append({"groupId": bom_g, "artifactId": bom_a, "version": bom_v})
                continue
            bom_key = (bom_g.lower(), bom_a.lower(), bom_v)
            if bom_key in visited_boms:
                continue
            bom_model = self._resolve_bom_model(
                bom_g, bom_a, bom_v, raw_trees, workspace_index, repo_pom_cache,
                active_profiles, extra_properties, java_version, visited_boms | {bom_key},
            )
            if bom_model is None:
                unresolved_boms.append({"groupId": bom_g, "artifactId": bom_a, "version": bom_v})
            else:
                unresolved_boms.extend(bom_model.unresolved_boms)
                for k, decl in bom_model.managed_deps.items():
                    if k not in bom_managed_merged:
                        bom_managed_merged[k] = decl

        merged_managed.update(bom_managed_merged)
        merged_managed.update(local_managed)

        # Merge direct dependencies: parent <dependencies> + local <dependencies> + active profile <dependencies>
        merged_direct_map: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = {}
        dup_decls: Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]] = {}
        if parent_model is not None:
            for d in parent_model.direct_deps:
                merged_direct_map[d.gatc_key] = d

        local_deps, local_dups, local_dep_unres = self._extract_dependencies_list(
            raw_root, props, merged_managed, pom_path, f"{gid}:{aid}:{ver}", None
        )
        unresolved_props.extend(local_dep_unres)
        for k, lst in local_dups.items():
            dup_decls.setdefault(k, []).extend(lst)
        for d in local_deps:
            if d.gatc_key in merged_direct_map and d.gatc_key not in dup_decls:
                dup_decls[d.gatc_key] = [merged_direct_map[d.gatc_key], d]
            merged_direct_map[d.gatc_key] = d

        for prof_el in act_elems:
            pid = _child_text(prof_el, "id") or "<profile>"
            p_deps, p_dups, p_unres = self._extract_dependencies_list(
                prof_el, props, merged_managed, pom_path, f"{gid}:{aid}:{ver}", pid
            )
            unresolved_props.extend(p_unres)
            for k, lst in p_dups.items():
                dup_decls.setdefault(k, []).extend(lst)
            for d in p_deps:
                merged_direct_map[d.gatc_key] = d

        plugin_deps = self._extract_plugin_deps(raw_root, props, pom_path, f"{gid}:{aid}:{ver}")
        for prof_el in act_elems:
            plugin_deps.extend(self._extract_plugin_deps(prof_el, props, pom_path, f"{gid}:{aid}:{ver}"))
        if parent_model is not None:
            plugin_deps = list(parent_model.plugin_deps) + plugin_deps

        cond_deps = self._extract_conditional_profile_deps(
            cond_elems, props, merged_managed, pom_path, f"{gid}:{aid}:{ver}"
        )

        modules = [
            (m_el.text or "").strip()
            for m_el in _children(_child(raw_root, "modules"), "module")
            if (m_el.text or "").strip()
        ]

        return _ResolvedPomModel(
            source_pom=pom_path,
            group_id=gid,
            artifact_id=aid,
            version=ver,
            packaging=pkg,
            parent_coords=parent_coords_tuple,
            modules=modules,
            properties=props,
            managed_deps=merged_managed,
            direct_deps=list(merged_direct_map.values()),
            duplicate_decls=dup_decls,
            plugin_deps=plugin_deps,
            profile_conditional_deps=cond_deps,
            active_profiles=act_ids,
            inactive_profiles=inact_ids,
            unknown_condition_profiles=unk_ids,
            unresolved_parent=unresolved_parent,
            unresolved_boms=unresolved_boms,
            unresolved_properties=unresolved_props,
            effective_pom_used=False,
            has_missing_coordinates=not (gid and aid),
        )

    def _resolve_bom_model(
        self,
        bom_g: str,
        bom_a: str,
        bom_v: str,
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
        repo_pom_cache: Dict[Tuple[str, str, str], Optional[_ResolvedPomModel]],
        active_profiles: List[str],
        extra_properties: Dict[str, str],
        java_version: Optional[str],
        visited_boms: Set[Tuple[str, str, str]],
    ) -> Optional[_ResolvedPomModel]:
        cache_key = (bom_g.lower(), bom_a.lower(), bom_v)
        if cache_key in repo_pom_cache:
            return repo_pom_cache[cache_key]

        # Check workspace POMs first
        for cand_path in workspace_index.get((bom_g.lower(), bom_a.lower()), []):
            cand_root = raw_trees[cand_path]
            cand_ver = _child_text(cand_root, "version") or _child_text(_child(cand_root, "parent"), "version")
            if not bom_v or cand_ver == bom_v:
                model = self._build_module_model(
                    pom_path=cand_path,
                    raw_root=cand_root,
                    eff_root=None,
                    raw_trees=raw_trees,
                    workspace_index=workspace_index,
                    repo_pom_cache=repo_pom_cache,
                    active_profiles=active_profiles,
                    extra_properties=extra_properties,
                    java_version=java_version,
                    visited_boms=visited_boms,
                )
                repo_pom_cache[cache_key] = model
                return model

        bom_root = self._find_local_repo_pom(bom_g, bom_a, bom_v)
        if bom_root is None:
            repo_pom_cache[cache_key] = None
            return None

        model = self._build_module_model(
            pom_path=f".m2:{bom_g}:{bom_a}:{bom_v}",
            raw_root=bom_root,
            eff_root=None,
            raw_trees={},
            workspace_index={},
            repo_pom_cache=repo_pom_cache,
            active_profiles=active_profiles,
            extra_properties=extra_properties,
            java_version=java_version,
            visited_boms=visited_boms,
        )
        repo_pom_cache[cache_key] = model
        return model

    @staticmethod
    def _locate_parent_pom(
        child_pom_path: str,
        pg: str,
        pa: str,
        pv: str,
        rel_path: str,
        has_empty_rel: bool,
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
    ) -> Optional[str]:
        if not has_empty_rel and rel_path:
            child_dir = Path(child_pom_path).parent
            joined = (child_dir / rel_path).as_posix()
            # Normalize `a/../pom.xml` without touching host filesystem
            norm_parts: List[str] = []
            for seg in joined.split("/"):
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if norm_parts:
                        norm_parts.pop()
                else:
                    norm_parts.append(seg)
            cand = "/".join(norm_parts)
            if cand and not _is_pom_path(cand):
                cand = f"{cand}/pom.xml"
            if cand in raw_trees:
                cand_root = raw_trees[cand]
                cand_parent = _child(cand_root, "parent")
                cg = _child_text(cand_root, "groupId") or _child_text(cand_parent, "groupId")
                ca = _child_text(cand_root, "artifactId")
                if (not pg or not cg or cg.lower() == pg.lower()) and (not pa or not ca or ca.lower() == pa.lower()):
                    return cand

        for cand in workspace_index.get((pg.lower(), pa.lower()), []):
            if cand == child_pom_path:
                continue
            cand_root = raw_trees[cand]
            cand_ver = _child_text(cand_root, "version") or _child_text(_child(cand_root, "parent"), "version")
            if not pv or not cand_ver or cand_ver == pv:
                return cand
        return None

    @staticmethod
    def _builtin_props(
        gid: str,
        aid: str,
        ver: str,
        pkg: str,
        parent_coords: Optional[Tuple[str, str, str, str]],
    ) -> Dict[str, str]:
        props: Dict[str, str] = {}
        if gid:
            props["project.groupId"] = gid
            props["pom.groupId"] = gid
        if aid:
            props["project.artifactId"] = aid
            props["pom.artifactId"] = aid
        if ver:
            props["project.version"] = ver
            props["pom.version"] = ver
        if pkg:
            props["project.packaging"] = pkg
            props["pom.packaging"] = pkg
        if parent_coords:
            pg, pa, pv, _ = parent_coords
            if pg:
                props["project.parent.groupId"] = pg
            if pa:
                props["project.parent.artifactId"] = pa
            if pv:
                props["project.parent.version"] = pv
        return props

    @staticmethod
    def _extract_properties(elem: ET.Element) -> Dict[str, str]:
        props: Dict[str, str] = {}
        props_el = _child(elem, "properties")
        if props_el is None:
            return props
        for ch in props_el:
            key = _strip_ns(ch.tag)
            if ch.text is not None:
                props[key] = ch.text.strip()
        return props

    def _extract_dependency_management(
        self,
        elem: ET.Element,
        props: Dict[str, str],
        source_pom: str,
        source_module: str,
    ) -> Tuple[
        Dict[Tuple[str, str, str, str], _RawDependencyDecl],
        List[Tuple[str, str, str, List[str]]],
        List[Dict[str, str]],
    ]:
        managed: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = {}
        boms: List[Tuple[str, str, str, List[str]]] = []
        unresolved_props: List[Dict[str, str]] = []

        dm_el = _child(elem, "dependencyManagement")
        deps_el = _child(dm_el, "dependencies")
        for dep in _children(deps_el, "dependency"):
            decl = self._parse_dependency_element(dep, props, source_pom, source_module, None)
            for ph in decl.unresolved_placeholders:
                unresolved_props.append({
                    "placeholder": f"${{{ph}}}",
                    "location": f"dependencyManagement:{decl.group_id}:{decl.artifact_id}",
                })
            if decl.dep_type.lower() == "pom" and (decl.declared_scope or "").lower() == "import":
                boms.append((decl.group_id, decl.artifact_id, decl.version, decl.unresolved_placeholders))
            elif decl.group_id and decl.artifact_id:
                managed[decl.gatc_key] = decl

        return managed, boms, unresolved_props

    def _extract_dependencies_list(
        self,
        elem: ET.Element,
        props: Dict[str, str],
        managed: Dict[Tuple[str, str, str, str], _RawDependencyDecl],
        source_pom: str,
        source_module: str,
        profile_id: Optional[str],
    ) -> Tuple[List[_RawDependencyDecl], Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]], List[Dict[str, str]]]:
        deps: List[_RawDependencyDecl] = []
        by_key: Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]] = {}
        unresolved_props: List[Dict[str, str]] = []

        deps_el = _child(elem, "dependencies")
        for dep in _children(deps_el, "dependency"):
            decl = self._parse_dependency_element(dep, props, source_pom, source_module, profile_id)
            if not decl.group_id or not decl.artifact_id:
                continue

            # Apply dependencyManagement defaults when omitted
            mgr = managed.get(decl.gatc_key)
            if mgr:
                if not decl.version and mgr.version:
                    decl.version = mgr.version
                    decl.unresolved_placeholders.extend(
                        [p for p in mgr.unresolved_placeholders if p not in decl.unresolved_placeholders]
                    )
                if decl.declared_scope is None and mgr.declared_scope is not None:
                    decl.declared_scope = mgr.declared_scope
                if not decl.exclusions and mgr.exclusions:
                    decl.exclusions = list(mgr.exclusions)

            for ph in decl.unresolved_placeholders:
                unresolved_props.append({
                    "placeholder": f"${{{ph}}}",
                    "location": f"dependency:{decl.group_id}:{decl.artifact_id}",
                })

            by_key.setdefault(decl.gatc_key, []).append(decl)

        # In Maven, duplicate declarations in the same POM resolve to the last declaration per gatc_key
        dups: Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]] = {}
        for k, lst in by_key.items():
            if len(lst) > 1:
                dups[k] = lst
            deps.append(lst[-1])

        return deps, dups, unresolved_props

    def _extract_plugin_deps(
        self,
        elem: ET.Element,
        props: Dict[str, str],
        source_pom: str,
        source_module: str,
    ) -> List[_RawDependencyDecl]:
        out: List[_RawDependencyDecl] = []
        build_el = _child(elem, "build")
        reporting_el = _child(elem, "reporting")

        plugin_containers = [
            _child(build_el, "plugins"),
            _child(_child(build_el, "pluginManagement"), "plugins"),
            _child(reporting_el, "plugins"),
        ]
        for container in plugin_containers:
            for plugin in _children(container, "plugin"):
                pg, _ = _interpolate_str(_child_text(plugin, "groupId") or "org.apache.maven.plugins", props)
                pa, _ = _interpolate_str(_child_text(plugin, "artifactId"), props)
                pv, _ = _interpolate_str(_child_text(plugin, "version"), props)
                plugin_coord = f"{pg}:{pa}:{pv}" if pv else f"{pg}:{pa}"
                if pa:
                    out.append(
                        _RawDependencyDecl(
                            group_id=pg,
                            artifact_id=pa,
                            version=pv,
                            dep_type="maven-plugin",
                            declared_scope="plugin",
                            source_pom=source_pom,
                            source_module=source_module,
                            plugin_coord=plugin_coord,
                        )
                    )
                for dep in _children(_child(plugin, "dependencies"), "dependency"):
                    d = self._parse_dependency_element(dep, props, source_pom, source_module, None)
                    if d.group_id and d.artifact_id:
                        d.plugin_coord = plugin_coord
                        out.append(d)

        for ext in _children(_child(build_el, "extensions"), "extension"):
            eg, _ = _interpolate_str(_child_text(ext, "groupId"), props)
            ea, _ = _interpolate_str(_child_text(ext, "artifactId"), props)
            ev, _ = _interpolate_str(_child_text(ext, "version"), props)
            if eg and ea:
                out.append(
                    _RawDependencyDecl(
                        group_id=eg,
                        artifact_id=ea,
                        version=ev,
                        dep_type="jar",
                        declared_scope="build-extension",
                        source_pom=source_pom,
                        source_module=source_module,
                        plugin_coord=f"extension:{eg}:{ea}",
                    )
                )
        return out

    def _collect_raw_plugin_deps_chain(
        self,
        pom_path: str,
        raw_root: ET.Element,
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
        props: Dict[str, str],
        act_elems: List[ET.Element],
    ) -> List[_RawDependencyDecl]:
        out: List[_RawDependencyDecl] = []
        visited: Set[str] = set()
        cur_path: Optional[str] = pom_path
        cur_root: Optional[ET.Element] = raw_root
        while cur_root is not None and cur_path and cur_path not in visited:
            visited.add(cur_path)
            gid = _child_text(cur_root, "groupId") or _child_text(_child(cur_root, "parent"), "groupId")
            aid = _child_text(cur_root, "artifactId")
            ver = _child_text(cur_root, "version") or _child_text(_child(cur_root, "parent"), "version")
            out.extend(self._extract_plugin_deps(cur_root, props, cur_path, f"{gid}:{aid}:{ver}"))
            if cur_path == pom_path:
                for p_el in act_elems:
                    out.extend(self._extract_plugin_deps(p_el, props, cur_path, f"{gid}:{aid}:{ver}"))

            parent_el = _child(cur_root, "parent")
            if parent_el is None:
                break
            pg = _child_text(parent_el, "groupId")
            pa = _child_text(parent_el, "artifactId")
            pv = _child_text(parent_el, "version")
            rel = _child_text(parent_el, "relativePath")
            has_empty_rel = _child(parent_el, "relativePath") is not None and rel == ""
            if not has_empty_rel and not rel:
                rel = "../pom.xml"
            next_path = self._locate_parent_pom(cur_path, pg, pa, pv, rel, has_empty_rel, raw_trees, workspace_index)
            if next_path and next_path in raw_trees:
                cur_path = next_path
                cur_root = raw_trees[next_path]
            else:
                break
        return out

    def _collect_raw_declared_decls_chain(
        self,
        pom_path: str,
        raw_root: ET.Element,
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
        props: Dict[str, str],
        act_elems: List[ET.Element],
    ) -> Tuple[Dict[Tuple[str, str, str, str], _RawDependencyDecl], Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]]]:
        """Collect raw <dependencies> declarations along parent + active profile chain to preserve declared_scope."""
        chain: List[Tuple[str, ET.Element]] = []
        visited: Set[str] = set()
        cur_path: Optional[str] = pom_path
        cur_root: Optional[ET.Element] = raw_root
        while cur_root is not None and cur_path and cur_path not in visited:
            visited.add(cur_path)
            chain.append((cur_path, cur_root))
            parent_el = _child(cur_root, "parent")
            if parent_el is None:
                break
            pg = _child_text(parent_el, "groupId")
            pa = _child_text(parent_el, "artifactId")
            pv = _child_text(parent_el, "version")
            rel = _child_text(parent_el, "relativePath")
            has_empty_rel = _child(parent_el, "relativePath") is not None and rel == ""
            if not has_empty_rel and not rel:
                rel = "../pom.xml"
            next_path = self._locate_parent_pom(cur_path, pg, pa, pv, rel, has_empty_rel, raw_trees, workspace_index)
            if next_path and next_path in raw_trees:
                cur_path = next_path
                cur_root = raw_trees[next_path]
            else:
                break

        decl_map: Dict[Tuple[str, str, str, str], _RawDependencyDecl] = {}
        dups: Dict[Tuple[str, str, str, str], List[_RawDependencyDecl]] = {}
        # Process parent-most first so child declarations override parent declared_scope
        for c_path, c_root in reversed(chain):
            gid = _child_text(c_root, "groupId") or _child_text(_child(c_root, "parent"), "groupId")
            aid = _child_text(c_root, "artifactId")
            ver = _child_text(c_root, "version") or _child_text(_child(c_root, "parent"), "version")
            deps, d_dups, _ = self._extract_dependencies_list(
                c_root, props, {}, c_path, f"{gid}:{aid}:{ver}", None
            )
            for d in deps:
                decl_map[d.gatc_key] = d
            for k, lst in d_dups.items():
                dups[k] = lst
            if c_path == pom_path:
                for p_el in act_elems:
                    pid = _child_text(p_el, "id") or "<profile>"
                    p_deps, p_dups, _ = self._extract_dependencies_list(
                        p_el, props, {}, c_path, f"{gid}:{aid}:{ver}", pid
                    )
                    for d in p_deps:
                        decl_map[d.gatc_key] = d
                    for k, lst in p_dups.items():
                        dups[k] = lst
        return decl_map, dups

    def _extract_conditional_profile_deps(
        self,
        cond_elems: List[Tuple[str, ET.Element]],
        props: Dict[str, str],
        managed: Dict[Tuple[str, str, str, str], _RawDependencyDecl],
        source_pom: str,
        source_module: str,
    ) -> List[_RawDependencyDecl]:
        out: List[_RawDependencyDecl] = []
        for pid, prof_el in cond_elems:
            p_deps, _, _ = self._extract_dependencies_list(
                prof_el, props, managed, source_pom, source_module, pid
            )
            out.extend(p_deps)
        return out

    @staticmethod
    def _parse_dependency_element(
        dep: ET.Element,
        props: Dict[str, str],
        source_pom: str,
        source_module: str,
        profile_id: Optional[str],
    ) -> _RawDependencyDecl:
        raw_g = _child_text(dep, "groupId")
        raw_a = _child_text(dep, "artifactId")
        raw_v = _child_text(dep, "version")
        raw_t = _child_text(dep, "type") or "jar"
        raw_c = _child_text(dep, "classifier")
        scope_el = _child(dep, "scope")
        raw_s = scope_el.text.strip() if (scope_el is not None and scope_el.text) else None
        raw_opt = _child_text(dep, "optional")
        raw_sys = _child_text(dep, "systemPath")

        g, ug = _interpolate_str(raw_g, props)
        a, ua = _interpolate_str(raw_a, props)
        v, uv = _interpolate_str(raw_v, props)
        t, ut = _interpolate_str(raw_t, props)
        c, uc = _interpolate_str(raw_c, props)
        s: Optional[str] = None
        us: List[str] = []
        if raw_s is not None:
            s_interp, us = _interpolate_str(raw_s, props)
            s = s_interp.lower() if s_interp else None
        opt_interp, uo = _interpolate_str(raw_opt, props) if raw_opt else ("", [])
        sys_interp, _ = _interpolate_str(raw_sys, props) if raw_sys else ("", [])

        exclusions: List[Tuple[str, str]] = []
        for excl in _children(_child(dep, "exclusions"), "exclusion"):
            eg, _ = _interpolate_str(_child_text(excl, "groupId"), props)
            ea, _ = _interpolate_str(_child_text(excl, "artifactId"), props)
            if eg and ea:
                exclusions.append((eg, ea))

        unresolved = sorted(set(ug + ua + uv + ut + uc + us + uo))

        return _RawDependencyDecl(
            group_id=g,
            artifact_id=a,
            version=v,
            dep_type=(t or "jar").lower(),
            classifier=c,
            declared_scope=s,
            optional=_parse_bool(opt_interp),
            optional_raw=opt_interp,
            system_path=sys_interp,
            exclusions=exclusions,
            source_pom=source_pom,
            source_module=source_module,
            profile_id=profile_id,
            unresolved_placeholders=unresolved,
        )

    # ------------------------------------------------------------------
    # Transitive Resolution & Aggregation
    # ------------------------------------------------------------------

    @staticmethod
    def _collect_plugin_and_profile_deps(
        module_models: Dict[str, _ResolvedPomModel],
        plugin_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
        profile_cond_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
    ) -> None:
        for model in module_models.values():
            for d in model.plugin_deps:
                rec = plugin_deps.get(d.gatc_key)
                if rec is None:
                    rec = MavenDependencyRecord(
                        group_id=d.group_id,
                        artifact_id=d.artifact_id,
                        resolved_version=d.version,
                        dep_type=d.dep_type,
                        classifier=d.classifier,
                        declared_scope=d.declared_scope,
                        effective_scope=d.declared_scope or "plugin",
                        dependency_role="BUILD_PLUGIN",
                        provenance="BUILD_ONLY",
                        in_resolved_graph=False,
                        source_pom=d.source_pom,
                        source_module=d.source_module,
                        plugin_coords=[d.plugin_coord] if d.plugin_coord else [],
                    )
                    plugin_deps[d.gatc_key] = rec
                elif d.plugin_coord and d.plugin_coord not in rec.plugin_coords:
                    rec.plugin_coords.append(d.plugin_coord)

            for d in model.profile_conditional_deps:
                rec = profile_cond_only.get(d.gatc_key)
                if rec is None:
                    rec = MavenDependencyRecord(
                        group_id=d.group_id,
                        artifact_id=d.artifact_id,
                        resolved_version=d.version,
                        dep_type=d.dep_type,
                        classifier=d.classifier,
                        declared_scope=d.declared_scope,
                        effective_scope=d.declared_scope or "compile",
                        dependency_role="UNVERIFIED",
                        provenance="PROFILE_CONDITIONAL",
                        is_direct=True,
                        in_resolved_graph=False,
                        source_pom=d.source_pom,
                        source_module=d.source_module,
                        profile_ids=[d.profile_id] if d.profile_id else [],
                    )
                    profile_cond_only[d.gatc_key] = rec
                elif d.profile_id and d.profile_id not in rec.profile_ids:
                    rec.profile_ids.append(d.profile_id)

    @staticmethod
    def _order_modules_reactor_first(
        module_models: Dict[str, _ResolvedPomModel],
        raw_trees: Dict[str, ET.Element],
    ) -> List[_ResolvedPomModel]:
        """Order POM modules to follow parent `<modules>` reactor declaration order."""
        ordered_paths: List[str] = []
        seen: Set[str] = set()

        def _visit(pom_path: str) -> None:
            if pom_path in seen or pom_path not in module_models:
                return
            seen.add(pom_path)
            ordered_paths.append(pom_path)
            raw_root = raw_trees.get(pom_path)
            if raw_root is None:
                return
            mods_el = _child(raw_root, "modules")
            base_dir = pom_path.rsplit("/", 1)[0] if "/" in pom_path else ""
            for mod_el in _children(mods_el, "module"):
                sub = (mod_el.text or "").strip().strip("/")
                if not sub:
                    continue
                cand = f"{sub}/pom.xml" if not base_dir else f"{base_dir}/{sub}/pom.xml"
                if cand.endswith("/pom.xml") and cand in module_models:
                    _visit(cand)
                elif f"{sub}" in module_models:
                    _visit(sub)

        for p in sorted(module_models.keys(), key=lambda s: (s.count("/"), s)):
            _visit(p)
        return [module_models[p] for p in ordered_paths]

    def _resolve_xml_dependency_graph(
        self,
        module_models: Dict[str, _ResolvedPomModel],
        raw_trees: Dict[str, ET.Element],
        workspace_index: Dict[Tuple[str, str], List[str]],
        repo_pom_cache: Dict[Tuple[str, str, str], Optional[_ResolvedPomModel]],
        active_profiles: List[str],
        extra_properties: Dict[str, str],
        java_version: Optional[str],
    ) -> Dict[str, Any]:
        """Walk direct + transitive dependencies across all module POMs preserving multiple paths."""
        # Sibling workspace module models by (groupId, artifactId)
        sibling_by_ga: Dict[Tuple[str, str], _ResolvedPomModel] = {}
        for m in module_models.values():
            if m.group_id and m.artifact_id:
                sibling_by_ga[(m.group_id.lower(), m.artifact_id.lower())] = m

        missing_poms: Set[str] = set()
        # Per-gatc collected occurrences across all modules
        valid_paths_by_key: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
        excluded_paths_by_key: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
        opt_omitted_paths_by_key: Dict[Tuple[str, str, str, str], List[List[str]]] = {}

        ordered_modules = self._order_modules_reactor_first(module_models, raw_trees)

        for mod in ordered_modules:
            root_label = mod.module_coord
            mod_managed = mod.managed_deps
            # BFS over valid paths per module (nearest-wins depth order)
            queue: List[Dict[str, Any]] = []
            for order_idx, d in enumerate(mod.direct_deps):
                eff_scope = d.effective_scope_override or d.declared_scope or "compile"
                queue.append({
                    "decl": d,
                    "depth": 1,
                    "order": order_idx,
                    "eff_scope": eff_scope,
                    "exclusions": list(d.exclusions),
                    "path": [root_label, f"{d.group_id}:{d.artifact_id}:{d.version or '?'} ({eff_scope})"],
                    "ancestors": {d.ga_key},
                    "module": mod,
                })

            visited_state: Set[Tuple[Tuple[str, str, str, str], str, Tuple[Tuple[str, str], ...]]] = set()

            while queue:
                item = queue.pop(0)
                d: _RawDependencyDecl = item["decl"]
                depth: int = item["depth"]
                eff_scope: str = item["eff_scope"]
                exclusions: List[Tuple[str, str]] = item["exclusions"]
                path: List[str] = item["path"]
                ancestors: Set[Tuple[str, str]] = item["ancestors"]

                key = d.gatc_key
                valid_paths_by_key.setdefault(key, []).append({
                    "decl": d,
                    "depth": depth,
                    "order": item["order"],
                    "eff_scope": eff_scope,
                    "path": path,
                    "module": mod,
                    "is_direct": depth == 1,
                    "optional_direct": depth == 1 and d.optional,
                })

                # Do not expand transitive dependencies if artifact has unresolved coords/version
                if not d.version or "${" in d.version or not d.group_id or not d.artifact_id:
                    continue

                state_key = (key, eff_scope, tuple(sorted(set(exclusions))))
                if state_key in visited_state:
                    continue
                visited_state.add(state_key)

                # Look up transitive POM in workspace siblings first, then local repo
                child_model = sibling_by_ga.get(d.ga_key)
                if child_model is None:
                    repo_key = (d.group_id.lower(), d.artifact_id.lower(), d.version)
                    if repo_key not in repo_pom_cache:
                        repo_root = self._find_local_repo_pom(d.group_id, d.artifact_id, d.version)
                        if repo_root is not None:
                            repo_pom_cache[repo_key] = self._build_module_model(
                                pom_path=f".m2:{d.group_id}:{d.artifact_id}:{d.version}",
                                raw_root=repo_root,
                                eff_root=None,
                                raw_trees={},
                                workspace_index={},
                                repo_pom_cache=repo_pom_cache,
                                active_profiles=active_profiles,
                                extra_properties=extra_properties,
                                java_version=java_version,
                            )
                        else:
                            repo_pom_cache[repo_key] = None
                    child_model = repo_pom_cache[repo_key]

                if child_model is None:
                    missing_poms.add(f"{d.group_id}:{d.artifact_id}:{d.version}")
                    continue

                for c_idx, c_decl in enumerate(child_model.direct_deps):
                    if c_decl.ga_key in ancestors:
                        continue  # Avoid dependency cycle

                    # Apply root module's dependencyManagement override for transitive dependency
                    c_version = c_decl.version
                    c_scope = c_decl.declared_scope or "compile"
                    c_excl = list(c_decl.exclusions)
                    mgr = mod_managed.get(c_decl.gatc_key)
                    if mgr:
                        if mgr.version:
                            c_version = mgr.version
                        if mgr.declared_scope:
                            c_scope = mgr.declared_scope
                        if mgr.exclusions:
                            c_excl = list(mgr.exclusions)

                    derived_scope = _derive_transitive_scope(eff_scope, c_scope)
                    if derived_scope is None:
                        continue  # provided/test transitives are not propagated

                    c_path = path + [f"{c_decl.group_id}:{c_decl.artifact_id}:{c_version or '?'} ({derived_scope})"]

                    # Check exclusions accumulated along this path
                    blocking_excl = next(
                        (ex for ex in exclusions if _matches_exclusion(ex, c_decl.group_id, c_decl.artifact_id)),
                        None,
                    )
                    if blocking_excl is not None:
                        excluded_paths_by_key.setdefault(c_decl.gatc_key, []).append({
                            "path": c_path,
                            "excluded_by": f"{d.group_id}:{d.artifact_id}",
                            "exclusion": f"{blocking_excl[0]}:{blocking_excl[1]}",
                        })
                        continue

                    # Check transitive optionality
                    if c_decl.optional:
                        opt_omitted_paths_by_key.setdefault(c_decl.gatc_key, []).append(c_path)
                        continue

                    # Build effective child decl with managed version/scope if applied
                    eff_c_decl = _RawDependencyDecl(
                        group_id=c_decl.group_id,
                        artifact_id=c_decl.artifact_id,
                        version=c_version,
                        dep_type=c_decl.dep_type,
                        classifier=c_decl.classifier,
                        declared_scope=c_decl.declared_scope,
                        optional=False,
                        system_path=c_decl.system_path,
                        exclusions=c_excl,
                        source_pom=c_decl.source_pom,
                        source_module=c_decl.source_module,
                        unresolved_placeholders=list(c_decl.unresolved_placeholders),
                    )
                    queue.append({
                        "decl": eff_c_decl,
                        "depth": depth + 1,
                        "order": (item["order"], c_idx),
                        "eff_scope": derived_scope,
                        "exclusions": exclusions + c_excl,
                        "path": c_path,
                        "ancestors": ancestors | {c_decl.ga_key},
                        "module": mod,
                    })

        # Synthesize mediated application dependency records per gatc_key
        app_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        for key, occurrences in valid_paths_by_key.items():
            # Mediation per module, then aggregate across modules conservatively
            by_mod: Dict[str, List[Dict[str, Any]]] = {}
            for occ in occurrences:
                by_mod.setdefault(occ["module"].source_pom, []).append(occ)

            module_summaries: List[Dict[str, Any]] = []
            winning_occ_candidates: List[Tuple[int, Dict[str, Any]]] = []
            all_paths: List[List[str]] = []
            version_conflicts: List[Dict[str, Any]] = []
            dup_list: List[Dict[str, Any]] = []

            for mod_pom, mod_occs in by_mod.items():
                mod_occs_sorted = sorted(
                    mod_occs,
                    key=lambda o: (o["depth"], o["order"] if isinstance(o["order"], tuple) else (o["order"],)),
                )
                winner = mod_occs_sorted[0]
                direct_occs = [o for o in mod_occs_sorted if o["is_direct"]]

                # Maven JavaScopeSelector: depth <= 1 wins directly; else widest scope among transitive paths
                if direct_occs:
                    eff_scope = direct_occs[0]["eff_scope"]
                    is_direct = True
                else:
                    eff_scope = max(
                        mod_occs_sorted,
                        key=lambda o: TRANSITIVE_SCOPE_PRECEDENCE.get(o["eff_scope"], -1),
                    )["eff_scope"]
                    is_direct = False

                mod_obj: _ResolvedPomModel = winner["module"]
                mgr = mod_obj.managed_deps.get(key)
                resolved_ver = (mgr.version if mgr and mgr.version else winner["decl"].version)
                if direct_occs and direct_occs[0]["decl"].version:
                    resolved_ver = direct_occs[0]["decl"].version

                for o in mod_occs_sorted:
                    all_paths.append(o["path"])
                    if o["decl"].version and resolved_ver and o["decl"].version != resolved_ver:
                        version_conflicts.append({
                            "winning_version": resolved_ver,
                            "losing_version": o["decl"].version,
                            "depth": o["depth"],
                            "path": o["path"],
                        })

                if key in mod_obj.duplicate_decls:
                    for dd in mod_obj.duplicate_decls[key]:
                        dup_list.append({
                            "version": dd.version,
                            "declared_scope": dd.declared_scope,
                            "classifier": dd.classifier,
                            "type": dd.dep_type,
                            "source_pom": dd.source_pom,
                        })

                role = SCOPE_TO_ROLE.get(eff_scope, "UNVERIFIED")
                if winner["decl"].unresolved_placeholders or (eff_scope not in VALID_SCOPES):
                    role = "UNVERIFIED"

                module_summaries.append({
                    "source_pom": mod_pom,
                    "source_module": mod_obj.module_coord,
                    "resolved_version": resolved_ver,
                    "declared_scope": direct_occs[0]["decl"].declared_scope if direct_occs else winner["decl"].declared_scope,
                    "effective_scope": eff_scope,
                    "dependency_role": role,
                    "is_direct": is_direct,
                    "is_optional": bool(direct_occs[0]["decl"].optional) if direct_occs else False,
                })
                winning_occ_candidates.append((ROLE_PRECEDENCE.get(role, 0), {
                    "occ": winner,
                    "direct_occ": direct_occs[0] if direct_occs else None,
                    "eff_scope": eff_scope,
                    "role": role,
                    "resolved_ver": resolved_ver,
                    "is_direct": is_direct,
                    "mod": mod_obj,
                }))

            # Pick repository-wide dominant role across modules
            winning_occ_candidates.sort(key=lambda x: (x[0], 1 if x[1]["is_direct"] else 0), reverse=True)
            best = winning_occ_candidates[0][1]
            best_decl: _RawDependencyDecl = (best["direct_occ"]["decl"] if best["direct_occ"] else best["occ"]["decl"])
            best_mod: _ResolvedPomModel = best["mod"]

            # Determine provenance across modules
            any_direct = any(ms["is_direct"] for ms in module_summaries)
            any_transitive = any(not ms["is_direct"] for ms in module_summaries)
            provenance = "DIRECT" if any_direct else ("TRANSITIVE" if any_transitive else "UNKNOWN")

            app_deps[key] = MavenDependencyRecord(
                group_id=best_decl.group_id,
                artifact_id=best_decl.artifact_id,
                resolved_version=best["resolved_ver"],
                dep_type=best_decl.dep_type,
                classifier=best_decl.classifier,
                declared_scope=best_decl.declared_scope,
                effective_scope=best["eff_scope"],
                dependency_role=best["role"],
                provenance=provenance,
                is_direct=any_direct,
                is_transitive=any_transitive,
                in_resolved_graph=True,
                dependency_paths=all_paths[:20],
                excluded_paths=excluded_paths_by_key.get(key, [])[:10],
                optional_omitted_paths=opt_omitted_paths_by_key.get(key, [])[:10],
                is_optional=bool(best["direct_occ"]["decl"].optional) if best["direct_occ"] else False,
                optional_direct=bool(best["direct_occ"]["decl"].optional) if best["direct_occ"] else False,
                optional_omitted=False,
                exclusions=[{"groupId": e[0], "artifactId": e[1]} for e in best_decl.exclusions],
                system_path=best_decl.system_path,
                source_pom=best_mod.source_pom,
                source_module=best_mod.module_coord,
                managed_by=best_mod.module_coord if key in best_mod.managed_deps else "",
                version_conflicts=version_conflicts,
                duplicate_declarations=dup_list,
                profile_ids=[best_decl.profile_id] if best_decl.profile_id else [],
                unresolved_placeholders=list(best_decl.unresolved_placeholders),
                module_occurrences=module_summaries,
            )

        return {
            "app_deps": app_deps,
            "excluded_paths": excluded_paths_by_key,
            "opt_omitted_paths": opt_omitted_paths_by_key,
            "missing_poms": missing_poms,
        }

    def _build_records_from_cli_tree(
        self,
        cli_tree_roots: List[Dict[str, Any]],
        module_models: Dict[str, _ResolvedPomModel],
        xml_graph: Dict[str, Any],
    ) -> Dict[Tuple[str, str, str, str], MavenDependencyRecord]:
        """Convert authoritative `mvn dependency:tree` output into `MavenDependencyRecord`s."""
        mod_by_ga = {
            (m.group_id.lower(), m.artifact_id.lower()): m
            for m in module_models.values()
            if m.group_id and m.artifact_id
        }
        grouped: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}

        for root_tree in cli_tree_roots:
            mod = mod_by_ga.get((root_tree["group_id"].lower(), root_tree["artifact_id"].lower()))
            source_pom = mod.source_pom if mod else "pom.xml"
            source_module = mod.module_coord if mod else f"{root_tree['group_id']}:{root_tree['artifact_id']}:{root_tree['version']}"
            for node in root_tree["nodes"]:
                key = (
                    node["group_id"].lower(),
                    node["artifact_id"].lower(),
                    (node["dep_type"] or "jar").lower(),
                    (node["classifier"] or "").lower(),
                )
                grouped.setdefault(key, []).append({
                    "node": node,
                    "mod": mod,
                    "source_pom": source_pom,
                    "source_module": source_module,
                })

        app_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = {}
        excluded_paths = xml_graph.get("excluded_paths", {})
        opt_omitted_paths = xml_graph.get("opt_omitted_paths", {})
        xml_app_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord] = xml_graph.get("app_deps", {})

        for key, items in grouped.items():
            items_sorted = sorted(
                items,
                key=lambda it: (
                    ROLE_PRECEDENCE.get(SCOPE_TO_ROLE.get(it["node"]["scope"], "UNVERIFIED"), 0),
                    1 if it["node"]["depth"] == 1 else 0,
                ),
                reverse=True,
            )
            best = items_sorted[0]
            bnode = best["node"]
            bmod: Optional[_ResolvedPomModel] = best["mod"]

            eff_scope = bnode["scope"]
            role = SCOPE_TO_ROLE.get(eff_scope, "UNVERIFIED")
            any_direct = any(it["node"]["depth"] == 1 for it in items)
            any_transitive = any(it["node"]["depth"] >= 2 for it in items)
            provenance = "DIRECT" if any_direct else "TRANSITIVE"

            declared_scope = None
            exclusions: List[Dict[str, str]] = []
            sys_path = ""
            dup_decls: List[Dict[str, Any]] = []
            profile_ids: List[str] = []
            if bmod:
                for d in bmod.direct_deps:
                    if d.gatc_key == key:
                        declared_scope = d.declared_scope
                        exclusions = [{"groupId": e[0], "artifactId": e[1]} for e in d.exclusions]
                        sys_path = d.system_path
                        if d.profile_id:
                            profile_ids.append(d.profile_id)
                        break
                if key in bmod.duplicate_decls:
                    dup_decls = [
                        {
                            "version": dd.version,
                            "declared_scope": dd.declared_scope,
                            "classifier": dd.classifier,
                            "type": dd.dep_type,
                            "source_pom": dd.source_pom,
                        }
                        for dd in bmod.duplicate_decls[key]
                    ]

            xml_rec = xml_app_deps.get(key)
            cli_paths = [it["node"]["path"] for it in items]
            if xml_rec and xml_rec.dependency_paths:
                seen_path_strs = {" -> ".join(p) for p in cli_paths}
                for xp in xml_rec.dependency_paths:
                    xp_str = " -> ".join(xp)
                    if xp_str not in seen_path_strs:
                        cli_paths.append(xp)
                        seen_path_strs.add(xp_str)

            app_deps[key] = MavenDependencyRecord(
                group_id=bnode["group_id"],
                artifact_id=bnode["artifact_id"],
                resolved_version=bnode["version"],
                dep_type=bnode["dep_type"],
                classifier=bnode["classifier"],
                declared_scope=declared_scope,
                effective_scope=eff_scope,
                dependency_role=role,
                provenance=provenance,
                is_direct=any_direct,
                is_transitive=any_transitive,
                in_resolved_graph=True,
                dependency_paths=cli_paths[:20],
                excluded_paths=excluded_paths.get(key, [])[:10],
                optional_omitted_paths=opt_omitted_paths.get(key, [])[:10],
                is_optional=bool(bnode["optional"]),
                optional_direct=bool(bnode["optional"] and bnode["depth"] == 1),
                optional_omitted=False,
                exclusions=exclusions,
                system_path=sys_path,
                source_pom=best["source_pom"],
                source_module=best["source_module"],
                managed_by=bmod.module_coord if (bmod and key in bmod.managed_deps) else "",
                version_conflicts=xml_rec.version_conflicts if xml_rec else [],
                duplicate_declarations=dup_decls,
                profile_ids=profile_ids,
                module_occurrences=[
                    {
                        "source_pom": it["source_pom"],
                        "source_module": it["source_module"],
                        "resolved_version": it["node"]["version"],
                        "effective_scope": it["node"]["scope"],
                        "dependency_role": SCOPE_TO_ROLE.get(it["node"]["scope"], "UNVERIFIED"),
                        "is_direct": it["node"]["depth"] == 1,
                        "is_optional": it["node"]["optional"],
                    }
                    for it in items
                ],
            )
        return app_deps

    @staticmethod
    def _populate_non_active_records(
        app_deps: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
        module_models: Dict[str, _ResolvedPomModel],
        xml_graph: Dict[str, Any],
        managed_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
        excluded_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
        optional_omitted_only: Dict[Tuple[str, str, str, str], MavenDependencyRecord],
    ) -> None:
        excluded_paths = xml_graph.get("excluded_paths", {})
        opt_omitted_paths = xml_graph.get("opt_omitted_paths", {})

        for key, ex_list in excluded_paths.items():
            if key in app_deps:
                continue
            last_seg = ex_list[0]["path"][-1].split(" ")[0]
            g, a, v = (last_seg.split(":") + ["", "", ""])[:3]
            excluded_only[key] = MavenDependencyRecord(
                group_id=g,
                artifact_id=a,
                resolved_version=v,
                dep_type=key[2],
                classifier=key[3],
                dependency_role="EXCLUDED",
                provenance="EXCLUDED",
                in_resolved_graph=False,
                excluded_paths=ex_list[:10],
            )

        for key, opt_list in opt_omitted_paths.items():
            if key in app_deps or key in excluded_only:
                continue
            last_seg = opt_list[0][-1].split(" ")[0]
            g, a, v = (last_seg.split(":") + ["", "", ""])[:3]
            optional_omitted_only[key] = MavenDependencyRecord(
                group_id=g,
                artifact_id=a,
                resolved_version=v,
                dep_type=key[2],
                classifier=key[3],
                dependency_role="OPTIONAL_OMITTED",
                provenance="OPTIONAL_OMITTED",
                in_resolved_graph=False,
                optional_omitted_paths=opt_list[:10],
                is_optional=True,
                optional_omitted=True,
            )

        for mod in module_models.values():
            for key, mgr in mod.managed_deps.items():
                if key in app_deps or key in excluded_only or key in optional_omitted_only:
                    continue
                if key not in managed_only:
                    managed_only[key] = MavenDependencyRecord(
                        group_id=mgr.group_id,
                        artifact_id=mgr.artifact_id,
                        resolved_version=mgr.version,
                        dep_type=mgr.dep_type,
                        classifier=mgr.classifier,
                        declared_scope=mgr.declared_scope,
                        effective_scope=None,
                        dependency_role="MANAGED_ONLY",
                        provenance="MANAGED_ONLY",
                        in_resolved_graph=False,
                        source_pom=mgr.source_pom,
                        source_module=mgr.source_module,
                        managed_by=mod.module_coord,
                    )
