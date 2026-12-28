"""Layer 2: Import & Reference Scanner.

Uses in-memory file scanning to verify if any project source file
actually imports or references the vulnerable package.
Supports both Python (.py) and Java (.java) source files.
"""

import ast
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .java_source_parser import JavaSourceParser, ParsedJavaFile
from .maven_package_resolver import (
    ClassOwnershipRegistry,
    MavenPackageMapping,
    MavenPackageResolver,
    VERIFIED_MAVEN_PACKAGE_MAP,
    extract_pom_shade_relocations,
)

logger = logging.getLogger(__name__)

# Common PyPI package names that differ from their top-level import name
PYPI_TOPLEVEL_IMPORT_MAP = {
    "pyyaml": "yaml",
    "pillow": "PIL",
    "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn",
    "opencv-python": "cv2",
    "paho-mqtt": "paho",
    "msgpack-python": "msgpack",
    "protobuf": "google.protobuf",
    "pymongo": "pymongo",
    "python-dateutil": "dateutil",
    "compu-brotli-sys": "brotli",
    "brotli-python": "brotli",
    "pyopenssl": "OpenSSL",
    "dependency-cve-2025-6176": "scrapy",
    "dependency-cve-2024-1300": "quarkus",
}

# Backward-compatible alias exporting the verified Maven registry
MAVEN_IMPORT_MAP = VERIFIED_MAVEN_PACKAGE_MAP


class Layer2ImportAnalyzer:
    """Scans in-memory Python and Java source files for package imports and references."""

    @classmethod
    def resolve_maven_package_mapping(
        cls,
        package_name: str,
        resolved_version: str = "",
        raw_data: Optional[Dict[str, Any]] = None,
        manifests: Optional[Dict[str, str]] = None,
        l1_metadata: Optional[Dict[str, Any]] = None,
        local_repo_dirs: Optional[Iterable[Any]] = None,
        package_resolver: Optional[MavenPackageResolver] = None,
        pom_relocations: Optional[List[Dict[str, str]]] = None,
    ) -> MavenPackageMapping:
        """Resolve authoritative Java packages/prefixes/SPIs/relocations for a Maven coordinate."""
        relocs = pom_relocations if pom_relocations is not None else (extract_pom_shade_relocations(manifests) if manifests else [])
        resolver = package_resolver or MavenPackageResolver(local_repo_dirs=local_repo_dirs)
        return resolver.resolve_package(
            package_name=package_name,
            resolved_version=resolved_version,
            raw_data=raw_data,
            pom_relocations=relocs,
            l1_metadata=l1_metadata,
        )

    @classmethod
    def get_import_candidates(
        cls,
        package_name: str,
        ecosystem: str = "PYPI",
        resolved_version: str = "",
        raw_data: Optional[Dict[str, Any]] = None,
        manifests: Optional[Dict[str, str]] = None,
        l1_metadata: Optional[Dict[str, Any]] = None,
        local_repo_dirs: Optional[Iterable[Any]] = None,
    ) -> Set[str]:
        """Return possible import packages/prefixes for a given dependency."""
        clean = package_name.strip().lower()
        candidates: Set[str] = set()
        eco = (ecosystem or "PYPI").upper()

        if eco == "MAVEN":
            mapping = cls.resolve_maven_package_mapping(
                package_name=package_name,
                resolved_version=resolved_version,
                raw_data=raw_data,
                manifests=manifests,
                l1_metadata=l1_metadata,
                local_repo_dirs=local_repo_dirs,
            )
            candidates.update(mapping.all_match_packages())
            candidates.update(mapping.all_match_prefixes(include_heuristic=True))
            if not candidates and clean and ":" not in clean:
                candidates.add(clean)
            return candidates

        # PyPI handling
        if clean in PYPI_TOPLEVEL_IMPORT_MAP:
            candidates.add(PYPI_TOPLEVEL_IMPORT_MAP[clean])

        candidates.add(clean.replace("-", "_").replace(".", "_"))
        candidates.add(clean.split("-")[0])

        return candidates

    @staticmethod
    def _matches_java_target(
        imported_fqn: str,
        exact_packages: Set[str],
        prefix_candidates: Set[str],
        is_wildcard: bool = False,
    ) -> bool:
        """Enforce segment-boundary matching against exact JAR packages and verified/heuristic prefixes."""
        norm = (imported_fqn or "").strip().rstrip(".").lower()
        if norm.endswith(".*"):
            norm = norm[:-2]
            is_wildcard = True
        if not norm:
            return False

        # Walk segment boundaries once; avoid building every parent string
        # and scanning every candidate prefix for every reference.
        if is_wildcard and norm in exact_packages:
            return True
        if not isinstance(prefix_candidates, frozenset):
            prefix_candidates = frozenset(p.lower().rstrip(".") for p in prefix_candidates if p.rstrip("."))
        parent = norm
        while parent:
            if parent in prefix_candidates or (not is_wildcard and parent in exact_packages):
                return True
            parent = parent.rpartition(".")[0]
        return False

    @classmethod
    def scan_imports(
        cls,
        package_name: str,
        source_files: Dict[str, str],
        ecosystem: str = "PYPI",
        *,
        l1_result: Optional[Dict[str, Any]] = None,
        resolved_version: str = "",
        manifests: Optional[Dict[str, str]] = None,
        resource_files: Optional[Dict[str, str]] = None,
        raw_data: Optional[Dict[str, Any]] = None,
        scan_complete: bool = True,
        scan_gaps: Optional[List[str]] = None,
        local_repo_dirs: Optional[Iterable[Any]] = None,
        parsed_java_cache: Optional[Dict[str, ParsedJavaFile]] = None,
        package_resolver: Optional[MavenPackageResolver] = None,
        pom_relocations: Optional[List[Dict[str, str]]] = None,
        class_ownership_registry: Optional[ClassOwnershipRegistry] = None,
        source_root_classification: Optional[Dict[str, Any]] = None,
        ancestor_scan_cache: Optional[Dict[Any, Any]] = None,
        resource_evidence_cache: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Analyze in-memory source files (and Maven resources when supplied) for dependency usage."""
        eco = (ecosystem or "PYPI").upper()
        l1_meta = (l1_result.get("metadata") if isinstance(l1_result, dict) else None) or {}
        eff_version = resolved_version or (l1_result.get("resolved_version") if isinstance(l1_result, dict) else "") or ""

        ext = ".java" if eco == "MAVEN" else ".py"
        matching_files = [
            (fp, code) for fp, code in (source_files or {}).items()
            if code is not None and fp.endswith(ext)
        ]

        maven_resolver = package_resolver or MavenPackageResolver(local_repo_dirs=local_repo_dirs)
        maven_mapping: Optional[MavenPackageMapping] = None
        if eco == "MAVEN":
            maven_mapping = cls.resolve_maven_package_mapping(
                package_name=package_name,
                resolved_version=eff_version,
                raw_data=raw_data,
                manifests=manifests,
                l1_metadata=l1_meta,
                local_repo_dirs=local_repo_dirs,
                package_resolver=maven_resolver,
                pom_relocations=pom_relocations,
            )
            candidates = cls._mapping_to_all_candidates(maven_mapping)
        else:
            candidates = cls.get_import_candidates(package_name, ecosystem=eco)

        has_ambiguous_roots = bool((source_root_classification or {}).get("has_ambiguous_roots"))

        if not matching_files:
            l3_ev = cls._build_layer3_evidence(
                package_name=package_name,
                resolved_version=eff_version,
                maven_mapping=maven_mapping,
                is_parse_complete=False,
                scan_incomplete=not scan_complete,
                class_ownership_registry=class_ownership_registry,
                has_ambiguous_ownership=has_ambiguous_roots,
            )
            return {
                "status": "UNVERIFIED",
                "is_imported": False,
                "is_import_absence_proven": False,
                "is_heuristic_only": bool(maven_mapping.is_heuristic_only) if maven_mapping else False,
                "is_mapping_verified": bool(maven_mapping.is_mapping_verified) if maven_mapping else True,
                "mapping_sources": list(maven_mapping.mapping_sources) if maven_mapping else [],
                "import_locations": [],
                "imported_classes": [],
                "dynamic_loading_files": [],
                "parse_failed_files": [],
                "scan_incomplete": not scan_complete,
                "evidence": f"No {ext} source files available to verify imports for '{package_name}'.",
                "metadata": maven_mapping.to_metadata_dict() if maven_mapping else {},
                "layer3_evidence": l3_ev,
            }

        if not candidates:
            l3_ev = cls._build_layer3_evidence(
                package_name=package_name,
                resolved_version=eff_version,
                maven_mapping=maven_mapping,
                is_parse_complete=False,
                scan_incomplete=not scan_complete,
                class_ownership_registry=class_ownership_registry,
                has_ambiguous_ownership=True,
            )
            return {
                "status": "UNVERIFIED",
                "is_imported": False,
                "is_import_absence_proven": False,
                "is_heuristic_only": True,
                "is_mapping_verified": False,
                "mapping_sources": list(maven_mapping.mapping_sources) if maven_mapping else [],
                "import_locations": [],
                "imported_classes": [],
                "dynamic_loading_files": [],
                "parse_failed_files": [],
                "scan_incomplete": not scan_complete,
                "evidence": f"Could not determine import namespaces for '{package_name}'.",
                "metadata": maven_mapping.to_metadata_dict() if maven_mapping else {},
                "layer3_evidence": l3_ev,
            }

        import_locations: List[Dict[str, Any]] = []
        direct_import_refs: List[Dict[str, Any]] = []
        fqn_refs: List[Dict[str, Any]] = []
        same_pkg_refs: List[Dict[str, Any]] = []
        ambiguous_same_pkg_refs: List[Dict[str, Any]] = []
        shaded_reloc_refs: List[Dict[str, Any]] = []
        imported_classes: Set[str] = set()
        dynamic_loading_files: List[str] = []
        dynamic_loading_details: List[Dict[str, Any]] = []
        parse_failed_files: List[str] = []
        fallback_parsed_files: List[str] = []
        parser_backends_used: Set[str] = set()
        dyn_pattern_py = re.compile(r"\b(?:importlib\.import_module|__import__)\s*\(")

        exact_pkgs = maven_mapping.all_match_packages() if maven_mapping else set()
        prefix_cands = (
            maven_mapping.all_match_prefixes(include_heuristic=True)
            if maven_mapping
            else candidates
        )
        reloc_prefixes = (
            {r.lower().rstrip(".") for r in maven_mapping.relocated_prefixes if r}
            if maven_mapping
            else set()
        )

        # Parse Java source files once via Tree-sitter CST (with tracked lexical fallback)
        parsed_java_by_path: Dict[str, ParsedJavaFile] = {}
        project_declared_by_pkg: Dict[str, Set[str]] = {}
        # Build or use ClassOwnershipRegistry for same-package disambiguation
        effective_registry = class_ownership_registry
        if eco == "MAVEN":
            for file_path, code in matching_files:
                if not code:
                    continue
                if parsed_java_cache is not None and file_path in parsed_java_cache:
                    p_java = parsed_java_cache[file_path]
                else:
                    p_java = JavaSourceParser.parse_java(file_path, code)
                    if parsed_java_cache is not None:
                        parsed_java_cache[file_path] = p_java
                parsed_java_by_path[file_path] = p_java
                parser_backends_used.add(p_java.parser_backend)
                if p_java.has_parse_error:
                    parse_failed_files.append(file_path)
                if not p_java.is_parse_complete and p_java.parser_backend != "tree_sitter_java":
                    fallback_parsed_files.append(file_path)
                if p_java.package_name and p_java.declared_types:
                    project_declared_by_pkg.setdefault(p_java.package_name.lower(), set()).update(
                        p_java.declared_types
                    )

            if effective_registry is None and maven_mapping is not None:
                proj_cls_index: Dict[str, Dict[str, List[str]]] = {}
                for fp_p, pj in parsed_java_by_path.items():
                    if pj.package_name and pj.declared_types:
                        p_map = proj_cls_index.setdefault(pj.package_name.lower(), {})
                        for dt in pj.declared_types:
                            p_map.setdefault(dt, []).append(fp_p)
                effective_registry = ClassOwnershipRegistry(
                    project_classes_by_pkg=proj_cls_index,
                    dependency_mappings={maven_mapping.canonical_ga: maven_mapping},
                )

        for file_path, code in matching_files:
            if not code:
                continue

            if eco == "MAVEN":
                p_java = parsed_java_by_path[file_path]
                matches, file_dyn = cls._match_parsed_java_file(
                    parsed=p_java,
                    exact_packages=exact_pkgs,
                    prefix_candidates=prefix_cands,
                    relocated_prefixes=reloc_prefixes,
                    maven_mapping=maven_mapping,
                    project_declared_by_pkg=project_declared_by_pkg,
                    class_ownership_registry=effective_registry,
                    ambiguous_refs_out=ambiguous_same_pkg_refs,
                )
                for m in matches:
                    ref_kind = m.get("reference_kind", "IMPORT")
                    if ref_kind == "SHADED_RELOCATED_SAME_PKG":
                        shaded_reloc_refs.append({"file": file_path, **m})
                        same_pkg_refs.append({"file": file_path, **m})
                    elif ref_kind.startswith("SHADED_RELOCATED"):
                        shaded_reloc_refs.append({"file": file_path, **m})
                    elif ref_kind == "FQN_REFERENCE":
                        fqn_refs.append({"file": file_path, **m})
                    elif ref_kind == "SAME_PACKAGE_REFERENCE":
                        same_pkg_refs.append({"file": file_path, **m})
                    elif ref_kind == "REFLECTION_LITERAL":
                        dynamic_loading_details.append({"file": file_path, **m})
                    else:
                        direct_import_refs.append({"file": file_path, **m})
                if file_dyn:
                    dynamic_loading_files.append(file_path)
                    for ds in file_dyn:
                        dynamic_loading_details.append({"file": file_path, **ds})
            else:
                matches = cls._scan_python_imports(code, candidates)
                if dyn_pattern_py.search(code):
                    dynamic_loading_files.append(file_path)

            for m in matches:
                import_locations.append({
                    "file": file_path,
                    "line": m["line"],
                    "statement": m["statement"],
                    "imported_module": m["module"],
                    "reference_kind": m.get("reference_kind", "IMPORT"),
                })
                if m.get("class_name"):
                    imported_classes.add(m["class_name"])

        is_imported = len(import_locations) > 0

        if eco == "MAVEN" and maven_mapping is not None:
            spi_and_config_refs = cls._scan_maven_resources_and_spi(
                package_name=package_name,
                maven_mapping=maven_mapping,
                exact_packages=exact_pkgs,
                prefix_candidates=prefix_cands,
                resource_files=resource_files or {},
                parsed_java_by_path=parsed_java_by_path,
                resource_evidence_cache=resource_evidence_cache,
            )
            transitive_rels = cls._analyze_transitive_ancestors(
                l1_result=l1_result,
                parsed_java_by_path=parsed_java_by_path,
                package_resolver=maven_resolver,
                pom_relocations=pom_relocations if pom_relocations is not None else (extract_pom_shade_relocations(manifests) if manifests else []),
                ancestor_scan_cache=ancestor_scan_cache,
            )
            module_summary = cls._build_module_import_summary(
                l1_result=l1_result,
                manifests=manifests or {},
                matching_java_paths=[fp for fp, _ in matching_files],
                import_locations=import_locations,
            )

            is_mapping_verified = maven_mapping.is_mapping_verified
            is_heuristic_only = maven_mapping.is_heuristic_only
            is_parse_complete = (len(parse_failed_files) == 0 and len(fallback_parsed_files) == 0)
            has_spi_or_config = len(spi_and_config_refs) > 0
            has_dynamic_loading = len(dynamic_loading_files) > 0
            has_ambiguous_ownership = bool(ambiguous_same_pkg_refs)
            is_scan_complete_for_absence = bool(
                scan_complete
                and is_parse_complete
                and not has_spi_or_config
                and not has_dynamic_loading
                and not has_ambiguous_ownership
                and not has_ambiguous_roots
            )
            is_import_absence_proven = bool(
                not is_imported and is_mapping_verified and is_scan_complete_for_absence
            )
            uncertainty_reasons: List[str] = []
            if not is_imported:
                if not is_mapping_verified:
                    res_detail = ""
                    if maven_mapping.resolution_failures:
                        res_detail = f" ({maven_mapping.resolution_failures[0]})"
                    elif maven_mapping.artifact_resolution_status:
                        res_detail = f" [artifact_status={maven_mapping.artifact_resolution_status}]"
                    uncertainty_reasons.append(
                        f"Coordinate '{package_name}' only has unverified heuristic prefixes "
                        f"({sorted(maven_mapping.heuristic_prefixes)[:3]}){res_detail}; absence cannot be proven."
                    )
                if not scan_complete:
                    uncertainty_reasons.extend(scan_gaps or ["Source repository scan was incomplete."])
                if parse_failed_files:
                    uncertainty_reasons.append(
                        f"Tree-sitter Java parsing encountered syntax/CST errors on {len(parse_failed_files)} file(s): "
                        f"{', '.join(parse_failed_files[:3])}."
                    )
                if fallback_parsed_files:
                    uncertainty_reasons.append(
                        f"Used incomplete lexical parser fallback on {len(fallback_parsed_files)} file(s); complete Java CST parse is required."
                    )
                if ambiguous_same_pkg_refs:
                    first_amb = ambiguous_same_pkg_refs[0]
                    uncertainty_reasons.append(
                        f"Ambiguous same-package ownership in '{first_amb['file']}' (line {first_amb['line']}): "
                        f"{first_amb['reason']}"
                    )
                if has_ambiguous_roots:
                    amb_files = (source_root_classification or {}).get("ambiguous_java_files", [])
                    amb_exprs = (source_root_classification or {}).get("unresolved_root_expressions", [])
                    uncertainty_reasons.append(
                        f"Ambiguous Maven source root classification prevented complete exclusion "
                        f"({len(amb_files)} unrooted file(s), {len(amb_exprs)} unresolved expression(s))."
                    )
                if has_spi_or_config:
                    first_spi = spi_and_config_refs[0]
                    uncertainty_reasons.append(
                        f"SPI/configuration usage detected in '{first_spi['file']}' (line {first_spi['line']}): {first_spi['statement']}"
                    )
                if has_dynamic_loading:
                    uncertainty_reasons.append(
                        f"Dynamic classloading/reflection present in {len(dynamic_loading_files)} file(s): {', '.join(dynamic_loading_files[:3])}."
                    )

            if is_imported:
                first = import_locations[0]
                evidence = f"Imported in '{first['file']}' (line {first['line']}): '{first['statement']}'"
                if len(import_locations) > 1:
                    evidence += f" and {len(import_locations) - 1} other location(s)."
                status = "IMPORTED"
            elif is_import_absence_proven:
                sample_ns = sorted(exact_pkgs or prefix_cands)[:3]
                evidence = (
                    f"Package '{package_name}' (verified namespaces {sample_ns} via "
                    f"{', '.join(maven_mapping.mapping_sources)}) is never imported in verified project source files."
                )
                status = "NOT_IMPORTED"
            else:
                # Policy Constraint 8: never classify as NOT_IMPORTED when mapping, parse, ownership, SPI/config, or scan is incomplete/uncertain
                status = "UNVERIFIED"
                evidence = (
                    f"Could not prove import absence for '{package_name}': "
                    + " ".join(uncertainty_reasons or ["Insufficient package, parser, or scan verification."])
                )

            layer3_evidence = cls._build_layer3_evidence(
                package_name=package_name,
                resolved_version=eff_version,
                maven_mapping=maven_mapping,
                is_parse_complete=is_parse_complete,
                parse_failed_files=parse_failed_files,
                scan_incomplete=not scan_complete,
                dynamic_loading_files=dynamic_loading_files,
                has_ambiguous_ownership=has_ambiguous_ownership,
                ambiguous_same_pkg_refs=ambiguous_same_pkg_refs,
                class_ownership_registry=effective_registry,
                fqn_refs=fqn_refs,
                same_pkg_refs=same_pkg_refs,
                shaded_reloc_refs=shaded_reloc_refs,
                spi_and_config_refs=spi_and_config_refs,
                imported_classes=imported_classes,
            )

            l2_meta = maven_mapping.to_metadata_dict()
            l2_meta.update({
                "status": status,
                "is_import_absence_proven": is_import_absence_proven,
                "is_parse_complete": is_parse_complete,
                "parser_backends": sorted(parser_backends_used),
                "scan_incomplete": not scan_complete,
                "parse_failed_files": list(parse_failed_files),
                "fallback_parsed_files": list(fallback_parsed_files),
                "uncertainty_reasons": uncertainty_reasons,
                # Distinct evidence categories per Constraint 7
                "direct_application_references": import_locations[:50],
                "direct_import_references": direct_import_refs[:50],
                "fqn_references": fqn_refs[:50],
                "same_package_references": same_pkg_refs[:50],
                "ambiguous_same_package_references": ambiguous_same_pkg_refs[:50],
                "has_ambiguous_ownership": has_ambiguous_ownership,
                "source_root_classification": source_root_classification or {},
                "shaded_relocation_references": shaded_reloc_refs[:50],
                "transitive_dependency_relationships": transitive_rels,
                "spi_and_config_references": spi_and_config_refs[:50],
                "dynamic_loading_references": dynamic_loading_details[:50],
                "imported_classes": sorted(imported_classes),
                "dynamic_loading_files": list(dynamic_loading_files),
                "module_import_summary": module_summary,
                "layer3_evidence": layer3_evidence,
            })

            return {
                "status": status,
                "is_imported": is_imported,
                "is_import_absence_proven": is_import_absence_proven,
                "is_parse_complete": is_parse_complete,
                "is_heuristic_only": is_heuristic_only,
                "is_mapping_verified": is_mapping_verified,
                "mapping_sources": list(maven_mapping.mapping_sources),
                "import_locations": import_locations,
                "imported_classes": sorted(imported_classes),
                "dynamic_loading_files": dynamic_loading_files,
                "parse_failed_files": parse_failed_files,
                "fallback_parsed_files": fallback_parsed_files,
                "scan_incomplete": not scan_complete,
                "uncertainty_reasons": uncertainty_reasons,
                "has_ambiguous_ownership": has_ambiguous_ownership,
                "ambiguous_same_package_references": ambiguous_same_pkg_refs,
                "spi_and_config_references": spi_and_config_refs,
                "transitive_dependency_relationships": transitive_rels,
                "shaded_relocation_references": shaded_reloc_refs,
                "evidence": evidence,
                "metadata": l2_meta,
                "layer3_evidence": layer3_evidence,
            }

        # PyPI path (backward-compatible)
        if is_imported:
            first = import_locations[0]
            evidence = f"Imported in '{first['file']}' (line {first['line']}): '{first['statement']}'"
            if len(import_locations) > 1:
                evidence += f" and {len(import_locations) - 1} other location(s)."
            status = "IMPORTED"
        else:
            evidence = f"Package '{package_name}' (matching prefixes {list(candidates)[:3]}) is never imported in project source files."
            status = "NOT_IMPORTED"

        return {
            "status": status,
            "is_imported": is_imported,
            "is_import_absence_proven": (not is_imported and scan_complete),
            "is_heuristic_only": False,
            "is_mapping_verified": True,
            "mapping_sources": ["PYPI_TOPLEVEL_MAP"],
            "import_locations": import_locations,
            "imported_classes": list(imported_classes),
            "dynamic_loading_files": dynamic_loading_files,
            "parse_failed_files": [],
            "scan_incomplete": not scan_complete,
            "evidence": evidence,
            "metadata": {},
        }

    @staticmethod
    def _build_layer3_evidence(
        package_name: str,
        resolved_version: str,
        maven_mapping: Optional[MavenPackageMapping],
        *,
        is_parse_complete: bool = True,
        parse_failed_files: Optional[List[str]] = None,
        scan_incomplete: bool = False,
        dynamic_loading_files: Optional[List[str]] = None,
        has_ambiguous_ownership: bool = False,
        ambiguous_same_pkg_refs: Optional[List[Dict[str, Any]]] = None,
        class_ownership_registry: Optional[ClassOwnershipRegistry] = None,
        fqn_refs: Optional[List[Dict[str, Any]]] = None,
        same_pkg_refs: Optional[List[Dict[str, Any]]] = None,
        shaded_reloc_refs: Optional[List[Dict[str, Any]]] = None,
        spi_and_config_refs: Optional[List[Dict[str, Any]]] = None,
        imported_classes: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Build a unified, serializable evidence contract passed from Layer 2 to Layer 3."""
        ambiguous_packages: Set[str] = set()
        project_classes_by_pkg: Dict[str, List[str]] = {}
        if class_ownership_registry is not None:
            for p_low, cls_map in class_ownership_registry.project_classes_by_pkg.items():
                if cls_map:
                    project_classes_by_pkg[p_low] = sorted(cls_map.keys())
            for pkg_low, deps in class_ownership_registry.dep_packages_exposed.items():
                if len(deps) > 1:
                    ambiguous_packages.add(pkg_low)
                elif pkg_low in class_ownership_registry.project_classes_by_pkg:
                    proj_clss = class_ownership_registry.project_classes_by_pkg.get(pkg_low, {})
                    dep_clss = class_ownership_registry.dep_class_owners.get(pkg_low, {})
                    if any(cname in dep_clss for cname in proj_clss):
                        ambiguous_packages.add(pkg_low)

        return {
            "package_name": package_name,
            "resolved_version": resolved_version,
            "coordinate_key": maven_mapping.coordinate_key if maven_mapping else package_name,
            "artifact_resolution_status": maven_mapping.artifact_resolution_status if maven_mapping else "UNKNOWN",
            "resolution_failures": list(maven_mapping.resolution_failures) if maven_mapping else [],
            "is_mapping_verified": bool(maven_mapping.is_mapping_verified) if maven_mapping else False,
            "is_heuristic_only": bool(maven_mapping.is_heuristic_only) if maven_mapping else True,
            "is_parse_complete": bool(is_parse_complete),
            "parse_failed_files": list(parse_failed_files or []),
            "scan_incomplete": bool(scan_incomplete),
            "exact_packages": sorted(maven_mapping.all_match_packages()) if maven_mapping else [],
            "prefix_candidates": sorted(maven_mapping.all_match_prefixes(include_heuristic=False)) if maven_mapping else [],
            "heuristic_prefixes": sorted(p.lower() for p in maven_mapping.heuristic_prefixes) if maven_mapping else [],
            "relocated_prefixes": sorted(r.lower().rstrip(".") for r in maven_mapping.relocated_prefixes if r) if maven_mapping else [],
            "explicit_relocations": list(maven_mapping.explicit_relocations) if maven_mapping else [],
            "jar_classes_by_package": (
                {pkg: sorted(clss) for pkg, clss in (maven_mapping.jar_classes_by_package or {}).items()}
                if maven_mapping
                else {}
            ),
            "project_classes_by_pkg": project_classes_by_pkg,
            "ambiguous_packages": sorted(ambiguous_packages),
            "has_ambiguous_ownership": bool(has_ambiguous_ownership),
            "ambiguous_same_package_references": list(ambiguous_same_pkg_refs or [])[:50],
            "fqn_references": list(fqn_refs or [])[:50],
            "same_package_references": list(same_pkg_refs or [])[:50],
            "shaded_relocation_references": list(shaded_reloc_refs or [])[:50],
            "spi_and_config_references": list(spi_and_config_refs or [])[:50],
            "dynamic_loading_files": list(dynamic_loading_files or []),
            "imported_classes": sorted(imported_classes or []),
        }

    @staticmethod
    def _mapping_to_all_candidates(mapping: MavenPackageMapping) -> Set[str]:
        out = set(mapping.all_match_packages())
        out.update(mapping.all_match_prefixes(include_heuristic=True))
        return out

    @classmethod
    def _match_parsed_java_file(
        cls,
        parsed: ParsedJavaFile,
        exact_packages: Set[str],
        prefix_candidates: Set[str],
        maven_mapping: Optional[MavenPackageMapping],
        project_declared_by_pkg: Dict[str, Set[str]],
        relocated_prefixes: Optional[Set[str]] = None,
        class_ownership_registry: Optional[ClassOwnershipRegistry] = None,
        ambiguous_refs_out: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Match parsed CST imports, FQNs, same-package references, and literal dynamic calls."""
        matches: List[Dict[str, Any]] = []
        seen_keys: Set[Tuple[int, str, str]] = set()
        prefix_candidates = frozenset(p.lower().rstrip(".") for p in prefix_candidates if p.rstrip("."))
        relocs = frozenset(p.lower().rstrip(".") for p in (relocated_prefixes or set()) if p.rstrip("."))

        def _is_reloc(fqn: str, is_wild: bool = False) -> bool:
            return bool(relocs and cls._matches_java_target(fqn, set(), relocs, is_wildcard=is_wild))

        def _add_match(line_no: int, module: str, class_name: str, stmt: str, ref_kind: str) -> None:
            # A namespace can be split across JARs. Prefer actual class owners for
            # imports, FQNs, static members and relocated types alike.
            registry = class_ownership_registry
            if registry and maven_mapping and ref_kind not in {"WILDCARD_IMPORT", "SAME_PACKAGE_REFERENCE"}:
                parts = module.split(".")
                for index in range(1, len(parts)):
                    pkg = ".".join(parts[:index]).lower()
                    name = parts[index]
                    if (name not in registry.dep_class_owners.get(pkg, {})
                            and name not in registry.project_classes_by_pkg.get(pkg, {})):
                        continue
                    owner = registry.resolve_same_package_reference(pkg, name, maven_mapping.canonical_ga)
                    if owner["is_ambiguous"] and ambiguous_refs_out is not None:
                        ambiguous_refs_out.append(dict(file=parsed.file_path, line=line_no,
                            package=pkg, class_name=name, statement=stmt,
                            owners=owner["owners"], reason=owner["reason"]))
                    if not owner["is_target_owner"]:
                        return
                    break
            k = (line_no, module, ref_kind)
            if k not in seen_keys:
                seen_keys.add(k)
                matches.append({
                    "line": line_no,
                    "module": module,
                    "class_name": class_name,
                    "statement": stmt,
                    "reference_kind": ref_kind,
                })

        # 1. Explicit, static, and wildcard imports
        for imp in parsed.imports:
            fqn = imp["fqn"]
            is_wild = bool(imp["is_wildcard"])
            is_static = bool(imp["is_static"])
            if cls._matches_java_target(fqn, exact_packages, prefix_candidates, is_wildcard=is_wild):
                if _is_reloc(fqn, is_wild):
                    kind = "SHADED_RELOCATED_IMPORT"
                else:
                    kind = "STATIC_IMPORT" if is_static else ("WILDCARD_IMPORT" if is_wild else "DIRECT_IMPORT")
                _add_match(imp["line"], fqn, imp["class_name"], imp["statement"], kind)

        # 2. Fully-qualified references anywhere in code (types, annotations, `new`, calls, `::`)
        for ref in parsed.fqn_references:
            fqn = ref["fqn"]
            if cls._matches_java_target(fqn, exact_packages, prefix_candidates, is_wildcard=False):
                parts = fqn.split(".")
                cls_name = parts[-2] if (len(parts) >= 2 and parts[-1][:1].islower() and parts[-2][:1].isupper()) else parts[-1]
                kind = "SHADED_RELOCATED_FQN" if _is_reloc(fqn, False) else "FQN_REFERENCE"
                _add_match(ref["line"], fqn, cls_name, ref["statement"], kind)

        # 3. Literal class names passed to `Class.forName("...")` / `loadClass("...")`
        for clit in parsed.call_string_literals:
            lit = clit["literal"]
            if "." in lit and cls._matches_java_target(lit, exact_packages, prefix_candidates, is_wildcard=False):
                _add_match(clit["line"], lit, lit.split(".")[-1], clit["statement"], "REFLECTION_LITERAL")

        # 4. Same-package references (no explicit import or FQN needed in Java)
        file_pkg = (parsed.package_name or "").strip().lower()
        if file_pkg and (
            cls._matches_java_target(file_pkg, exact_packages, prefix_candidates, is_wildcard=True)
            or _is_reloc(file_pkg, is_wild=True)
        ):
            local_classes = project_declared_by_pkg.get(file_pkg, set()) | parsed.declared_types
            has_foreign_wildcard = any(
                imp["is_wildcard"] and not cls._matches_java_target(imp["fqn"], exact_packages, prefix_candidates, is_wildcard=True)
                for imp in parsed.imports
            )
            registry = class_ownership_registry
            if registry is None and maven_mapping is not None:
                proj_map = {file_pkg: {c: [parsed.file_path] for c in local_classes}}
                registry = ClassOwnershipRegistry(
                    project_classes_by_pkg=proj_map,
                    dependency_mappings={maven_mapping.canonical_ga: maven_mapping},
                )
            target_ga = maven_mapping.canonical_ga if maven_mapping is not None else ""
            seen_amb: Set[Tuple[int, str]] = set()
            for uref in parsed.unqualified_type_refs:
                tname = uref["name"]
                if tname in parsed.explicit_import_simple_names:
                    continue
                if registry is not None and target_ga:
                    own_res = registry.resolve_same_package_reference(
                        package_name=parsed.package_name,
                        simple_class_name=tname,
                        target_ga=target_ga,
                        has_foreign_wildcard=has_foreign_wildcard,
                    )
                    if own_res.get("is_target_owner"):
                        kind = "SHADED_RELOCATED_SAME_PKG" if _is_reloc(file_pkg, is_wild=True) else "SAME_PACKAGE_REFERENCE"
                        _add_match(uref["line"], f"{parsed.package_name}.{tname}", tname, uref["statement"], kind)
                    elif own_res.get("is_ambiguous") and tname not in parsed.declared_types:
                        amb_k = (uref["line"], tname)
                        if ambiguous_refs_out is not None and amb_k not in seen_amb:
                            seen_amb.add(amb_k)
                            ambiguous_refs_out.append({
                                "file": parsed.file_path,
                                "line": uref["line"],
                                "package": parsed.package_name,
                                "class_name": tname,
                                "statement": uref["statement"],
                                "owners": own_res.get("owners", []),
                                "reason": own_res.get("reason", ""),
                            })
                else:
                    if tname in local_classes:
                        continue
                    jar_classes = (
                        maven_mapping.jar_classes_by_package.get(file_pkg, set())
                        if maven_mapping is not None
                        else set()
                    )
                    if jar_classes:
                        if tname in jar_classes:
                            _add_match(uref["line"], f"{parsed.package_name}.{tname}", tname, uref["statement"], "SAME_PACKAGE_REFERENCE")
                    elif not has_foreign_wildcard:
                        if ambiguous_refs_out is not None:
                            ambiguous_refs_out.append({
                                "file": parsed.file_path,
                                "line": uref["line"],
                                "package": parsed.package_name,
                                "class_name": tname,
                                "statement": uref["statement"],
                                "owners": [],
                                "reason": f"No JAR class inventory proves ownership of '{parsed.package_name}.{tname}'.",
                            })

        return matches, list(parsed.dynamic_loading_sites)

    _JDBC_SCHEME_COORDS = {
        "jdbc:postgresql:": {"org.postgresql:postgresql"},
        "jdbc:mysql:": {"com.mysql:mysql-connector-j", "mysql:mysql-connector-java"},
        "jdbc:h2:": {"com.h2database:h2"},
        "jdbc:sqlite:": {"org.xerial:sqlite-jdbc"},
    }

    _RESOURCE_FQN_RE = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+\.[A-Z][A-Za-z0-9_$]*)\b")

    @classmethod
    def _extract_resource_evidence_index(
        cls,
        resource_files: Dict[str, str],
    ) -> List[Tuple[Any, ...]]:
        """Extract dependency-independent SPI, FQN, and JDBC evidence once per resource set."""
        entries: List[Tuple[Any, ...]] = []
        fqn_re = cls._RESOURCE_FQN_RE
        jdbc_schemes = tuple(cls._JDBC_SCHEME_COORDS.keys())

        for rpath, content in (resource_files or {}).items():
            if not content:
                continue
            norm_path = rpath.replace("\\", "/")
            low_path = norm_path.lower()

            # 1. Project META-INF/services/<Interface>
            if "/meta-inf/services/" in f"/{low_path}":
                iface = norm_path.rsplit("/META-INF/services/", 1)[-1].strip()
                iface_low = iface.lower()
                for line_no, raw_ln in enumerate(content.splitlines(), start=1):
                    impl = raw_ln.split("#", 1)[0].strip()
                    if impl:
                        entries.append(("spi", norm_path, line_no, iface, iface_low, impl))
                continue

            # 2. Config files (.properties, .yml, .yaml, .conf, XML)
            for line_no, raw_ln in enumerate(content.splitlines(), start=1):
                ln = raw_ln.strip()
                if not ln or ln.startswith(("#", "!", "<!--")):
                    continue
                fqns = tuple(m.group(1).split("$", 1)[0] for m in fqn_re.finditer(ln)) if "." in ln else ()
                schemes: Tuple[str, ...] = ()
                if ":" in ln:
                    ln_low = ln.lower()
                    if "jdbc:" in ln_low:
                        schemes = tuple(s for s in jdbc_schemes if s in ln_low)
                if fqns or schemes:
                    entries.append(("config", norm_path, line_no, ln[:140], fqns, schemes))

        return entries

    @classmethod
    def _scan_maven_resources_and_spi(
        cls,
        package_name: str,
        maven_mapping: MavenPackageMapping,
        exact_packages: Set[str],
        prefix_candidates: Set[str],
        resource_files: Dict[str, str],
        parsed_java_by_path: Dict[str, ParsedJavaFile],
        resource_evidence_cache: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Inspect META-INF/services, config files, JDBC URLs, and ServiceLoader SPI descriptors."""
        refs: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, int, str]] = set()
        ga_low = f"{maven_mapping.group_id}:{maven_mapping.artifact_id}".lower() if maven_mapping.group_id else package_name.lower()
        jar_spi = {k.lower(): (k, v) for k, v in maven_mapping.jar_spi_services.items()}

        if resource_evidence_cache is not None:
            if "entries" not in resource_evidence_cache:
                resource_evidence_cache["entries"] = cls._extract_resource_evidence_index(resource_files)
            indexed_entries = resource_evidence_cache["entries"]
            for entry in indexed_entries:
                if entry[0] == "spi":
                    _, norm_path, line_no, iface, iface_low, impl = entry
                    if cls._matches_java_target(impl, exact_packages, prefix_candidates, is_wildcard=False) or (
                        iface_low in jar_spi
                    ):
                        key = (norm_path, line_no, impl)
                        if key not in seen:
                            seen.add(key)
                            refs.append({
                                "category": "SPI_SERVICE_DESCRIPTOR",
                                "file": norm_path,
                                "line": line_no,
                                "symbol": impl,
                                "interface": iface,
                                "statement": f"META-INF/services/{iface} -> {impl}",
                            })
                else:
                    _, norm_path, line_no, snippet, fqns, schemes = entry
                    for fqn in fqns:
                        if cls._matches_java_target(fqn, exact_packages, prefix_candidates, is_wildcard=False):
                            key = (norm_path, line_no, fqn)
                            if key not in seen:
                                seen.add(key)
                                refs.append({
                                    "category": "CONFIG_CLASS_REFERENCE",
                                    "file": norm_path,
                                    "line": line_no,
                                    "symbol": fqn,
                                    "statement": snippet,
                                })
                    for scheme in schemes:
                        if ga_low in cls._JDBC_SCHEME_COORDS[scheme]:
                            key = (norm_path, line_no, scheme)
                            if key not in seen:
                                seen.add(key)
                                refs.append({
                                    "category": "JDBC_URL_CONFIG",
                                    "file": norm_path,
                                    "line": line_no,
                                    "symbol": scheme,
                                    "statement": snippet,
                                })
        else:
            fqn_re = cls._RESOURCE_FQN_RE
            for rpath, content in (resource_files or {}).items():
                if not content:
                    continue
                norm_path = rpath.replace("\\", "/")
                low_path = norm_path.lower()

                # 1. Project META-INF/services/<Interface>
                if "/meta-inf/services/" in f"/{low_path}":
                    iface = norm_path.rsplit("/META-INF/services/", 1)[-1].strip()
                    for line_no, raw_ln in enumerate(content.splitlines(), start=1):
                        impl = raw_ln.split("#", 1)[0].strip()
                        if not impl:
                            continue
                        if cls._matches_java_target(impl, exact_packages, prefix_candidates, is_wildcard=False) or (
                            iface.lower() in jar_spi
                        ):
                            key = (norm_path, line_no, impl)
                            if key not in seen:
                                seen.add(key)
                                refs.append({
                                    "category": "SPI_SERVICE_DESCRIPTOR",
                                    "file": norm_path,
                                    "line": line_no,
                                    "symbol": impl,
                                    "interface": iface,
                                    "statement": f"META-INF/services/{iface} -> {impl}",
                                })
                    continue

                # 2. Config files (.properties, .yml, .yaml, .conf, XML)
                for line_no, raw_ln in enumerate(content.splitlines(), start=1):
                    ln = raw_ln.strip()
                    if not ln or ln.startswith(("#", "!", "<!--")):
                        continue
                    for m in fqn_re.finditer(ln):
                        fqn = m.group(1).split("$", 1)[0]
                        if cls._matches_java_target(fqn, exact_packages, prefix_candidates, is_wildcard=False):
                            key = (norm_path, line_no, fqn)
                            if key not in seen:
                                seen.add(key)
                                refs.append({
                                    "category": "CONFIG_CLASS_REFERENCE",
                                    "file": norm_path,
                                    "line": line_no,
                                    "symbol": fqn,
                                    "statement": ln[:140],
                                })

                    ln_low = ln.lower()
                    for scheme, coords in cls._JDBC_SCHEME_COORDS.items():
                        if scheme in ln_low and ga_low in coords:
                            key = (norm_path, line_no, scheme)
                            if key not in seen:
                                seen.add(key)
                                refs.append({
                                    "category": "JDBC_URL_CONFIG",
                                    "file": norm_path,
                                    "line": line_no,
                                    "symbol": scheme,
                                    "statement": ln[:140],
                                })

        # 3. Cross-check Java ServiceLoader.load(...) interfaces against target JAR's META-INF/services
        if jar_spi:
            for jpath, p_java in parsed_java_by_path.items():
                sl_lines = [ds["line"] for ds in p_java.dynamic_loading_sites if ds["kind"] == "ServiceLoader.load"]
                if not sl_lines:
                    continue
                matched_ifaces: List[Tuple[str, List[str]]] = []
                # Check explicit imports or FQN references on/near ServiceLoader lines
                for iface_low, (iface_orig, providers) in jar_spi.items():
                    simple_iface = iface_orig.split(".")[-1]
                    imports_iface = (
                        p_java.explicit_import_simple_names.get(simple_iface, "").lower() == iface_low
                        or iface_low in {r["fqn"].lower() for r in p_java.fqn_references}
                        or any(u["name"] == simple_iface for u in p_java.unqualified_type_refs)
                    )
                    if imports_iface:
                        matched_ifaces.append((iface_orig, providers))
                for ln in sl_lines:
                    for iface_orig, providers in matched_ifaces:
                        key = (jpath, ln, iface_orig)
                        if key not in seen:
                            seen.add(key)
                            refs.append({
                                "category": "JAR_SPI_SERVICELOADER",
                                "file": jpath,
                                "line": ln,
                                "interface": iface_orig,
                                "providers": providers[:5],
                                "statement": f"ServiceLoader.load({iface_orig}) matches JAR provider(s) {providers[:2]}",
                            })

        return refs

    @classmethod
    def _analyze_transitive_ancestors(
        cls,
        l1_result: Optional[Dict[str, Any]],
        parsed_java_by_path: Dict[str, ParsedJavaFile],
        package_resolver: MavenPackageResolver,
        pom_relocations: List[Dict[str, str]],
        ancestor_scan_cache: Optional[Dict[Any, Any]] = None,
    ) -> Dict[str, Any]:
        """Determine whether direct dependency ancestor(s) of a transitive package are imported in app code."""
        if not isinstance(l1_result, dict) or not l1_result.get("is_transitive"):
            return {"is_transitive": False, "direct_ancestors": [], "imported_direct_ancestors": [], "unimported_direct_ancestors": []}

        l1_meta = l1_result.get("metadata") or {}
        paths = l1_meta.get("dependency_paths") or []
        direct_ancestors: Dict[str, str] = {}  # ga -> version
        for path in paths:
            if isinstance(path, list) and len(path) >= 2:
                hop = str(path[1]).split(" (", 1)[0].strip()
                parts = hop.split(":")
                if len(parts) >= 2:
                    ga = f"{parts[0]}:{parts[1]}"
                    ver = parts[2] if len(parts) >= 3 and parts[2] != "?" else ""
                    direct_ancestors.setdefault(ga, ver)

        imported_anc: List[Dict[str, Any]] = []
        unimported_anc: List[str] = []
        for ga, ver in sorted(direct_ancestors.items()):
            anc_map = package_resolver.resolve_package(
                package_name=ga,
                resolved_version=ver,
                pom_relocations=pom_relocations,
            )
            exact_p = anc_map.all_match_packages()
            pref_p = anc_map.all_match_prefixes(include_heuristic=True)
            # Cache only within one immutable project scan. Include the
            # namespace and class inventory used by the ancestor matcher.
            key = (ga, ver, frozenset(exact_p), frozenset(pref_p),
                   tuple(sorted((p, tuple(sorted(v))) for p, v in anc_map.jar_classes_by_package.items())))
            if ancestor_scan_cache is not None and key in ancestor_scan_cache:
                hit_files = ancestor_scan_cache[key]
            else:
                hit_files: List[str] = []
                for jpath, p_java in parsed_java_by_path.items():
                    matched, _ = cls._match_parsed_java_file(
                        parsed=p_java,
                        exact_packages=exact_p,
                        prefix_candidates=pref_p,
                        maven_mapping=anc_map,
                        project_declared_by_pkg={},
                    )
                    if matched:
                        hit_files.append(jpath)
                if ancestor_scan_cache is not None:
                    ancestor_scan_cache[key] = hit_files
            if hit_files:
                imported_anc.append({"coordinate": ga, "version": ver, "files": hit_files[:10]})
            else:
                unimported_anc.append(ga)

        return {
            "is_transitive": True,
            "dependency_paths": paths[:10],
            "direct_ancestors": sorted(direct_ancestors.keys()),
            "imported_direct_ancestors": imported_anc,
            "unimported_direct_ancestors": unimported_anc,
        }

    @staticmethod
    def _build_module_import_summary(
        l1_result: Optional[Dict[str, Any]],
        manifests: Dict[str, str],
        matching_java_paths: List[str],
        import_locations: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Map imports back to Maven module roots when multi-module manifests/occurrences exist."""
        pom_roots: List[str] = []
        for p in sorted(manifests.keys()):
            if p.lower().endswith("pom.xml"):
                pom_roots.append(p.replace("\\", "/"))
        if not pom_roots:
            return []

        l1_occ_by_pom: Dict[str, Dict[str, Any]] = {}
        for occ in (l1_result.get("metadata", {}).get("module_occurrences", []) if isinstance(l1_result, dict) else []):
            sp = occ.get("source_pom")
            if sp:
                l1_occ_by_pom[sp] = occ

        def _owner_pom(java_path: str) -> str:
            jp = java_path.replace("\\", "/").lstrip("/")
            best = "pom.xml"
            best_len = -1
            for pom_p in pom_roots:
                mod_dir = pom_p.rsplit("/", 1)[0] if "/" in pom_p else ""
                if mod_dir == "":
                    if best_len < 0:
                        best = pom_p
                        best_len = 0
                elif jp.startswith(mod_dir + "/") and len(mod_dir) > best_len:
                    best = pom_p
                    best_len = len(mod_dir)
            return best

        files_by_pom: Dict[str, int] = {p: 0 for p in pom_roots}
        imports_by_pom: Dict[str, int] = {p: 0 for p in pom_roots}
        for jp in matching_java_paths:
            owner = _owner_pom(jp)
            files_by_pom[owner] = files_by_pom.get(owner, 0) + 1
        for loc in import_locations:
            owner = _owner_pom(loc["file"])
            imports_by_pom[owner] = imports_by_pom.get(owner, 0) + 1

        summary: List[Dict[str, Any]] = []
        for pom_p in pom_roots:
            occ = l1_occ_by_pom.get(pom_p)
            summary.append({
                "source_pom": pom_p,
                "declares_or_resolves_dependency": occ is not None,
                "effective_scope": occ.get("effective_scope") if occ else None,
                "is_direct": bool(occ.get("is_direct")) if occ else False,
                "java_files_count": files_by_pom.get(pom_p, 0),
                "import_references_count": imports_by_pom.get(pom_p, 0),
            })
        return summary

    @classmethod
    def _scan_java_fqn_references(
        cls,
        code: str,
        candidates: Set[str],
        exact_packages: Optional[Set[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Delegate FQN extraction to JavaSourceParser."""
        parsed = JavaSourceParser.parse_java("<inline>.java", code)
        exact = {p.lower() for p in (exact_packages or set())}
        out: List[Dict[str, Any]] = []
        for ref in parsed.fqn_references:
            fqn = ref["fqn"]
            if cls._matches_java_target(fqn, exact, candidates, is_wildcard=False):
                parts = fqn.split(".")
                cls_name = parts[-2] if (len(parts) >= 2 and parts[-1][:1].islower() and parts[-2][:1].isupper()) else parts[-1]
                out.append({
                    "line": ref["line"],
                    "module": fqn,
                    "class_name": cls_name,
                    "statement": ref["statement"],
                    "reference_kind": "FQN_REFERENCE",
                })
        return out

    @classmethod
    def _scan_java_imports(
        cls,
        code: str,
        candidates: Set[str],
        exact_packages: Optional[Set[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Delegate Java import extraction to JavaSourceParser."""
        parsed = JavaSourceParser.parse_java("<inline>.java", code)
        exact = {p.lower() for p in (exact_packages or set())}
        out: List[Dict[str, Any]] = []
        for imp in parsed.imports:
            if cls._matches_java_target(imp["fqn"], exact, candidates, is_wildcard=bool(imp["is_wildcard"])):
                out.append({
                    "line": imp["line"],
                    "module": imp["fqn"],
                    "class_name": imp["class_name"],
                    "statement": imp["statement"],
                    "reference_kind": "STATIC_IMPORT" if imp["is_static"] else ("WILDCARD_IMPORT" if imp["is_wildcard"] else "DIRECT_IMPORT"),
                })
        return out

    @classmethod
    def _scan_python_imports(cls, code: str, candidates: Set[str]) -> List[Dict[str, Any]]:
        """Parses a single python file string using AST with regex fallback."""
        results = []
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0].lower()
                        if top in candidates:
                            results.append({
                                "line": node.lineno,
                                "module": alias.name,
                                "statement": f"import {alias.name}",
                            })
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        top = node.module.split(".")[0].lower()
                        if top in candidates:
                            results.append({
                                "line": node.lineno,
                                "module": node.module,
                                "statement": f"from {node.module} import ...",
                            })
        except SyntaxError:
            for line_num, line in enumerate(code.splitlines(), start=1):
                clean = line.strip()
                for cand in candidates:
                    if re.match(rf"^(import\s+{cand}(\..*)?|from\s+{cand}(\..*)?\s+import)", clean):
                        results.append({
                            "line": line_num,
                            "module": cand,
                            "statement": clean,
                        })
        return results
