"""Authoritative Maven coordinate-to-Java-package resolver for Layer 2.

Resolves Java packages and SPI providers for Maven artifacts using primary
artifact evidence rather than relying solely on guessed groupId:artifactId heuristics:

1. Local Maven repository JAR inspection (primary `.class` package entries,
   including multi-release `META-INF/versions/<N>/`, with supplementary
   `META-INF/MANIFEST.MF` `Export-Package`/`Automatic-Module-Name`,
   `META-INF/services/` SPI descriptors, and embedded `META-INF/maven/`).
2. OSV structured advisory `affected[].ecosystem_specific.imports[]` metadata.
3. Expanded verified curated Maven coordinate -> package prefix registry.
4. Explicit `maven-shade-plugin` relocations parsed from workspace/dependency POMs
   (never inferred solely from package naming patterns).
5. Conservative `HEURISTIC_UNVERIFIED` fallback (capable of matching positive
   references, never allowed to assert complete `NOT_IMPORTED` or `UNREACHABLE`).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# Verified curated Maven coordinate -> Java package prefixes registry.
# Retained entries must map accurately to actual artifact packages; heuristic
# guessing is handled separately and explicitly flagged unverified.
VERIFIED_MAVEN_PACKAGE_MAP: Dict[str, List[str]] = {
    # Legacy core aliases (preserved + verified)
    "com.google.guava:guava": ["com.google.common", "com.google.thirdparty"],
    "com.google.guava:failureaccess": ["com.google.common.util.concurrent.internal"],
    "commons-io:commons-io": ["org.apache.commons.io"],
    "commons-lang:commons-lang": ["org.apache.commons.lang"],
    "org.apache.commons:commons-lang3": ["org.apache.commons.lang3"],
    "org.apache.commons:commons-text": ["org.apache.commons.text"],
    "org.apache.commons:commons-compress": ["org.apache.commons.compress"],
    "org.apache.commons:commons-collections4": ["org.apache.commons.collections4"],
    "commons-collections:commons-collections": ["org.apache.commons.collections"],
    "commons-beanutils:commons-beanutils": ["org.apache.commons.beanutils"],
    "commons-codec:commons-codec": ["org.apache.commons.codec"],
    "commons-fileupload:commons-fileupload": ["org.apache.commons.fileupload"],
    "commons-logging:commons-logging": ["org.apache.commons.logging"],
    "commons-validator:commons-validator": ["org.apache.commons.validator"],
    "commons-configuration:commons-configuration": ["org.apache.commons.configuration"],
    "com.fasterxml.jackson.core:jackson-databind": ["com.fasterxml.jackson.databind"],
    "com.fasterxml.jackson.core:jackson-core": ["com.fasterxml.jackson.core"],
    "com.fasterxml.jackson.core:jackson-annotations": ["com.fasterxml.jackson.annotation"],
    "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml": ["com.fasterxml.jackson.dataformat.yaml"],
    "com.fasterxml.jackson.datatype:jackson-datatype-jsr310": ["com.fasterxml.jackson.datatype.jsr310"],
    "org.yaml:snakeyaml": ["org.yaml.snakeyaml"],
    "at.yawk.lz4:lz4-java": ["net.jpountz.lz4", "net.jpountz", "at.yawk.lz4"],
    "org.lz4:lz4-java": ["net.jpountz.lz4", "net.jpountz"],
    "net.jpountz.lz4:lz4-java": ["net.jpountz.lz4", "net.jpountz"],
    "com.graphql-java:graphql-java": ["graphql"],
    "io.netty:netty-common": ["io.netty.util"],
    "io.netty:netty-handler": ["io.netty.handler"],
    "io.netty:netty-codec": ["io.netty.handler.codec"],
    "io.netty:netty-codec-http": ["io.netty.handler.codec.http"],
    "io.netty:netty-codec-http2": ["io.netty.handler.codec.http2"],
    "io.netty:netty-buffer": ["io.netty.buffer"],
    "io.netty:netty-transport": ["io.netty.channel", "io.netty.bootstrap"],
    "log4j:log4j": ["org.apache.log4j"],
    "org.apache.logging.log4j:log4j-core": ["org.apache.logging.log4j.core"],
    "org.apache.logging.log4j:log4j-api": ["org.apache.logging.log4j"],
    "ch.qos.logback:logback-classic": ["ch.qos.logback.classic"],
    "ch.qos.logback:logback-core": ["ch.qos.logback.core"],
    "org.slf4j:slf4j-api": ["org.slf4j"],
    "org.slf4j:jcl-over-slf4j": ["org.apache.commons.logging"],
    "org.apache.tomcat:tomcat": ["org.apache.catalina", "org.apache.tomcat", "org.apache.coyote"],
    "org.apache.tomcat.embed:tomcat-embed-core": ["org.apache.catalina", "org.apache.tomcat", "org.apache.coyote", "jakarta.servlet"],
    "org.apache.httpcomponents:httpclient": ["org.apache.http"],
    "org.apache.httpcomponents:httpcore": ["org.apache.http"],
    "org.apache.httpcomponents.client5:httpclient5": ["org.apache.hc.client5.http"],
    "org.apache.httpcomponents.core5:httpcore5": ["org.apache.hc.core5"],
    "com.squareup.okhttp3:okhttp": ["okhttp3"],
    "org.postgresql:postgresql": ["org.postgresql"],
    "com.mysql:mysql-connector-j": ["com.mysql.cj", "com.mysql.jdbc"],
    "mysql:mysql-connector-java": ["com.mysql.cj", "com.mysql.jdbc"],
    "com.h2database:h2": ["org.h2"],
    "org.xerial:sqlite-jdbc": ["org.sqlite"],
    "junit:junit": ["org.junit", "junit"],
    "org.hamcrest:hamcrest-core": ["org.hamcrest"],
    "org.junit.jupiter:junit-jupiter-api": ["org.junit.jupiter.api"],
    "org.springframework:spring-core": ["org.springframework.core", "org.springframework.util", "org.springframework.cglib", "org.springframework.objenesis"],
    "org.springframework:spring-beans": ["org.springframework.beans"],
    "org.springframework:spring-context": ["org.springframework.context", "org.springframework.scheduling", "org.springframework.validation"],
    "org.springframework:spring-web": ["org.springframework.web", "org.springframework.http"],
    "org.springframework:spring-webmvc": ["org.springframework.web.servlet"],
    "org.springframework:spring-expression": ["org.springframework.expression"],
    "org.springframework.security:spring-security-core": ["org.springframework.security"],
    "org.springframework.security:spring-security-web": ["org.springframework.security.web"],
    "org.springframework.boot:spring-boot": ["org.springframework.boot"],
    "org.springframework.boot:spring-boot-autoconfigure": ["org.springframework.boot.autoconfigure"],
    "org.hibernate.orm:hibernate-core": ["org.hibernate"],
    "org.hibernate:hibernate-core": ["org.hibernate"],
    "org.apache.struts:struts2-core": ["org.apache.struts2", "com.opensymphony.xwork2"],
    "org.apache.shiro:shiro-core": ["org.apache.shiro"],
    "org.apache.zookeeper:zookeeper": ["org.apache.zookeeper"],
    "org.bouncycastle:bcprov-jdk15on": ["org.bouncycastle"],
    "org.bouncycastle:bcprov-jdk18on": ["org.bouncycastle"],
    "org.jsoup:jsoup": ["org.jsoup"],
    "dom4j:dom4j": ["org.dom4j"],
    "org.dom4j:dom4j": ["org.dom4j"],
    "xerces:xercesImpl": ["org.apache.xerces"],
    "xalan:xalan": ["org.apache.xalan"],
    "org.xerial.snappy:snappy-java": ["org.xerial.snappy"],
    "org.tukaani:xz": ["org.tukaani.xz"],
    "org.codehaus.plexus:plexus-utils": ["org.codehaus.plexus.util"],
    "software.amazon.encryption.s3:amazon-s3-encryption-client-java": ["software.amazon.encryption.s3"],
    "org.wildfly.security:wildfly-elytron": ["org.wildfly.security"],
    "io.fabric8:kubernetes-client": ["io.fabric8.kubernetes.client", "io.fabric8.kubernetes"],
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
    return ch.text.strip() if (ch is not None and ch.text) else ""


def _parse_jar_class_package(entry_name: str) -> Optional[str]:
    """Extract Java package name from a JAR `.class` entry path, handling multi-release JARs."""
    norm = entry_name.replace("\\", "/").lstrip("/")
    if not norm.endswith(".class") or "/" not in norm:
        return None
    if norm.startswith("META-INF/versions/"):
        # Multi-release path: META-INF/versions/<major>/<pkg/sub/ClassName.class>
        parts = norm.split("/", 3)
        if len(parts) < 4 or not parts[2].isdigit():
            return None
        norm = parts[3]
        if "/" not in norm:
            return None
    elif norm.startswith("META-INF/"):
        return None

    cls_dir = norm.rsplit("/", 1)[0]
    if not cls_dir or cls_dir == "WEB-INF/classes":
        return None
    if cls_dir.startswith("WEB-INF/classes/"):
        cls_dir = cls_dir[len("WEB-INF/classes/"):]
        if not cls_dir:
            return None
    return cls_dir.replace("/", ".")


def _parse_manifest_headers(manifest_text: str) -> Dict[str, str]:
    """Parse JAR MANIFEST.MF unfolded key-value headers."""
    headers: Dict[str, str] = {}
    current_key: Optional[str] = None
    for raw_line in (manifest_text or "").splitlines():
        if not raw_line.strip():
            current_key = None
            continue
        if raw_line.startswith(" ") and current_key is not None:
            headers[current_key] = headers[current_key] + raw_line[1:]
        elif ":" in raw_line:
            k, v = raw_line.split(":", 1)
            current_key = k.strip()
            headers[current_key] = v.strip()
    return headers


def _parse_export_package_header(value: str) -> List[str]:
    """Extract OSGi Export-Package package names from header string."""
    if not value:
        return []
    packages: List[str] = []
    # Split top-level commas outside quoted attribute strings like uses:="a,b"
    tokens: List[str] = []
    buf: List[str] = []
    in_quotes = False
    for ch in value:
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch == "," and not in_quotes:
            tokens.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))

    for tok in tokens:
        pkg = tok.split(";", 1)[0].strip()
        if pkg and re.match(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$", pkg):
            if pkg not in packages:
                packages.append(pkg)
    return packages


@dataclass
class MavenPackageMapping:
    """Resolved package mapping and provenance for a Maven coordinate."""

    package_name: str
    group_id: str
    artifact_id: str
    resolved_version: str = ""
    classifier: str = ""
    dep_type: str = "jar"

    # Authoritative exact Java packages from `.class` JAR entries (e.g. "com.google.common.io")
    exact_packages: Set[str] = field(default_factory=set)
    # Exact simple class names per JAR package: {"com.acme.pkg": {"Foo", "Bar"}}
    jar_classes_by_package: Dict[str, Set[str]] = field(default_factory=dict)
    # Prefix-level package patterns (lowercased for matching, e.g. curated map or relocation target)
    prefix_candidates: Set[str] = field(default_factory=set)
    # Heuristic fallback prefixes (ONLY used to detect possible matches; never proves absence!)
    heuristic_prefixes: Set[str] = field(default_factory=set)
    # Explicit OSV-provided symbols / package hints
    osv_packages: Set[str] = field(default_factory=set)
    osv_symbols: Set[str] = field(default_factory=set)
    # Supplementary JAR metadata (Export-Package is supplementary per policy, never primary complete list)
    manifest_export_packages: Set[str] = field(default_factory=set)
    automatic_module_name: str = ""
    # ServiceLoader SPI entries inside the artifact JAR: {interface_fqn: [provider_impl_fqn, ...]}
    jar_spi_services: Dict[str, List[str]] = field(default_factory=dict)
    # Embedded META-INF/maven/* coordinates inside artifact JAR (for uber/shaded JAR audit)
    embedded_maven_coords: List[str] = field(default_factory=list)
    # Explicit maven-shade-plugin relocations: [{pattern, shaded_pattern, source_pom}]
    explicit_relocations: List[Dict[str, str]] = field(default_factory=list)
    relocated_prefixes: Set[str] = field(default_factory=set)

    mapping_sources: List[str] = field(default_factory=list)
    jar_path: str = ""
    jar_sha256: str = ""
    artifact_resolution_status: str = "UNRESOLVED"  # LOCAL_CACHE_HIT, MAVEN_DOWNLOADED, DOWNLOAD_FAILED, OFFLINE_CACHE_MISS, UNRESOLVED_VERSION, NON_ARCHIVE_TYPE
    resolution_failures: List[str] = field(default_factory=list)
    is_mapping_verified: bool = False
    is_heuristic_only: bool = True

    @property
    def canonical_ga(self) -> str:
        return f"{self.group_id}:{self.artifact_id}".lower() if (self.group_id and self.artifact_id) else self.package_name.strip().lower()

    @property
    def coordinate_key(self) -> str:
        return ":".join([
            (self.group_id or "").lower(),
            (self.artifact_id or "").lower(),
            self.resolved_version or "",
            (self.classifier or "").lower(),
            (self.dep_type or "jar").lower(),
        ])

    def all_match_packages(self) -> Set[str]:
        """Return exact packages (lowercased) matched directly without prefix broadening."""
        return {p.lower() for p in self.exact_packages if p}

    def all_match_prefixes(self, include_heuristic: bool = True) -> Set[str]:
        """Return prefix patterns (lowercased) for candidate matching / Layer 3 compatibility."""
        out: Set[str] = set()
        out.update(p.lower() for p in self.prefix_candidates if p)
        out.update(p.lower() for p in self.osv_packages if p)
        out.update(p.lower() for p in self.relocated_prefixes if p)
        if not self.exact_packages and self.manifest_export_packages:
            out.update(p.lower() for p in self.manifest_export_packages if p)
        if include_heuristic:
            out.update(p.lower() for p in self.heuristic_prefixes if p)
        return out

    def to_metadata_dict(self) -> Dict[str, Any]:
        return {
            "coordinate_key": self.coordinate_key,
            "group_id": self.group_id,
            "artifact_id": self.artifact_id,
            "resolved_version": self.resolved_version,
            "classifier": self.classifier,
            "dep_type": self.dep_type,
            "mapping_sources": list(self.mapping_sources),
            "artifact_resolution_status": self.artifact_resolution_status,
            "resolution_failures": list(self.resolution_failures),
            "is_mapping_verified": self.is_mapping_verified,
            "is_heuristic_only": self.is_heuristic_only,
            "jar_path": self.jar_path,
            "jar_sha256": self.jar_sha256,
            "jar_exact_packages_count": len(self.exact_packages),
            "jar_exact_packages_sample": sorted(self.exact_packages)[:30],
            "manifest_export_packages": sorted(self.manifest_export_packages)[:30],
            "automatic_module_name": self.automatic_module_name,
            "jar_spi_services": dict(self.jar_spi_services),
            "embedded_maven_coords": list(self.embedded_maven_coords[:20]),
            "explicit_relocations": list(self.explicit_relocations),
            "prefix_candidates": sorted(self.all_match_prefixes(include_heuristic=False))[:30],
            "heuristic_prefixes": sorted(self.heuristic_prefixes)[:15],
        }


def extract_pom_shade_relocations(manifests: Optional[Dict[str, str]]) -> List[Dict[str, str]]:
    """Extract explicit `maven-shade-plugin` `<relocations>` from POM XMLs (no pattern guessing)."""
    relocations: List[Dict[str, str]] = []
    if not manifests:
        return relocations

    for pom_path, xml_text in manifests.items():
        if not xml_text or not pom_path.lower().endswith(".xml"):
            continue
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            continue
        relocations.extend(_extract_relocations_from_pom_elem(root, pom_path))
    return relocations


def _extract_relocations_from_pom_elem(root: ET.Element, source_pom: str) -> List[Dict[str, str]]:
    found: List[Dict[str, str]] = []

    def _scan_plugins(plugins_el: Optional[ET.Element]) -> None:
        for pl in _children(plugins_el, "plugin"):
            aid = _child_text(pl, "artifactId").lower()
            if aid != "maven-shade-plugin":
                continue
            configs: List[ET.Element] = []
            cfg = _child(pl, "configuration")
            if cfg is not None:
                configs.append(cfg)
            execs = _child(pl, "executions")
            for ex in _children(execs, "execution"):
                ecfg = _child(ex, "configuration")
                if ecfg is not None:
                    configs.append(ecfg)
            for c in configs:
                artifact_set = _child(c, "artifactSet")
                includes = [el.text.strip() for el in _children(_child(artifact_set, "includes"), "include") if el.text]
                rels = _child(c, "relocations")
                for rel in _children(rels, "relocation"):
                    pat = _child_text(rel, "pattern")
                    shaded = _child_text(rel, "shadedPattern")
                    raw_pat = _child_text(rel, "rawString")
                    if pat and shaded:
                        found.append({
                            "pattern": pat.rstrip("."),
                            "shaded_pattern": shaded.rstrip("."),
                            "includes": includes,
                            "source_pom": source_pom,
                            "raw_string": raw_pat,
                        })

    build_el = _child(root, "build")
    _scan_plugins(_child(build_el, "plugins"))
    pm_el = _child(build_el, "pluginManagement")
    _scan_plugins(_child(pm_el, "plugins"))
    for prof in _children(_child(root, "profiles"), "profile"):
        pbuild = _child(prof, "build")
        _scan_plugins(_child(pbuild, "plugins"))
        _scan_plugins(_child(_child(pbuild, "pluginManagement"), "plugins"))

    return found


class ClassOwnershipRegistry:
    """Disambiguates class and package ownership across project sources and all dependencies."""

    def __init__(
        self,
        project_classes_by_pkg: Optional[Dict[str, Dict[str, List[str]]]] = None,
        dependency_mappings: Optional[Dict[str, MavenPackageMapping]] = None,
    ):
        self.project_classes_by_pkg: Dict[str, Dict[str, List[str]]] = {}
        for pkg, cls_map in (project_classes_by_pkg or {}).items():
            p_low = pkg.lower()
            self.project_classes_by_pkg[p_low] = {k: list(v) for k, v in cls_map.items()}

        # pkg_lower -> set of dependency canonical g:a coordinates exposing that package
        self.dep_packages_exposed: Dict[str, Set[str]] = {}
        # pkg_lower -> {simple_class_name -> set of canonical g:a coordinates proving .class ownership}
        self.dep_class_owners: Dict[str, Dict[str, Set[str]]] = {}
        # deps that expose pkg_lower WITHOUT exact `.class` list for that package (prefix/curated only)
        self.unindexed_package_exposers: Dict[str, Set[str]] = {}
        self.mappings_by_ga: Dict[str, MavenPackageMapping] = {}

        for ga, m in (dependency_mappings or {}).items():
            self.register_dependency(ga, m)

    def register_dependency(self, ga: str, mapping: MavenPackageMapping) -> None:
        ga_low = (ga or mapping.canonical_ga).lower()
        self.mappings_by_ga[ga_low] = mapping

        # 1. Exact JAR classes
        for pkg, cls_set in mapping.jar_classes_by_package.items():
            p_low = pkg.lower()
            self.dep_packages_exposed.setdefault(p_low, set()).add(ga_low)
            owner_map = self.dep_class_owners.setdefault(p_low, {})
            for cname in cls_set:
                owner_map.setdefault(cname, set()).add(ga_low)

        # 2. Relocated shade class ownership (exact classes transposed through explicit rules)
        for rule in mapping.explicit_relocations:
            pat = (rule.get("pattern") or "").strip().rstrip(".")
            shaded = (rule.get("shaded_pattern") or "").strip().rstrip(".")
            if not pat or not shaded:
                continue
            pat_low = pat.lower()
            for orig_pkg, cls_set in mapping.jar_classes_by_package.items():
                op_low = orig_pkg.lower()
                if op_low == pat_low or op_low.startswith(pat_low + "."):
                    sh_pkg = f"{shaded}{orig_pkg[len(pat):]}".lower()
                    self.dep_packages_exposed.setdefault(sh_pkg, set()).add(ga_low)
                    owner_map = self.dep_class_owners.setdefault(sh_pkg, {})
                    for cname in cls_set:
                        owner_map.setdefault(cname, set()).add(ga_low)

        # 3. Packages exposed only at prefix level (or relocated prefix without JAR classes)
        for pref in mapping.all_match_prefixes(include_heuristic=True) | mapping.all_match_packages():
            p_low = pref.lower()
            self.dep_packages_exposed.setdefault(p_low, set()).add(ga_low)
            if p_low not in mapping.jar_classes_by_package:
                self.unindexed_package_exposers.setdefault(p_low, set()).add(ga_low)

        # 4. OSV explicit symbol FQNs (`pkg.Class`)
        for sym in mapping.osv_symbols:
            if "." in sym:
                parts = sym.rsplit(".", 1)
                if parts[1] and parts[1][0:1].isupper():
                    p_low = parts[0].lower()
                    self.dep_packages_exposed.setdefault(p_low, set()).add(ga_low)
                    self.dep_class_owners.setdefault(p_low, {}).setdefault(parts[1], set()).add(ga_low)

    def _matching_prefix_exposers(self, pkg_lower: str) -> Tuple[Set[str], Set[str]]:
        exposed: Set[str] = set(self.dep_packages_exposed.get(pkg_lower, set()))
        unindexed: Set[str] = set(self.unindexed_package_exposers.get(pkg_lower, set()))
        for pref, deps in self.dep_packages_exposed.items():
            if pkg_lower.startswith(pref + "."):
                exposed.update(deps)
                if pref in self.unindexed_package_exposers:
                    for d in self.unindexed_package_exposers[pref]:
                        mp = self.mappings_by_ga.get(d)
                        if not mp or pkg_lower not in mp.jar_classes_by_package:
                            unindexed.add(d)
        return exposed, unindexed

    def resolve_same_package_reference(
        self,
        package_name: str,
        simple_class_name: str,
        target_ga: str,
        has_foreign_wildcard: bool = False,
    ) -> Dict[str, Any]:
        """Resolve unambiguous same-package ownership or flag ambiguity."""
        pkg_low = (package_name or "").strip().lower()
        target_low = (target_ga or "").strip().lower()
        proj_owners = self.project_classes_by_pkg.get(pkg_low, {}).get(simple_class_name, [])
        exact_owners = set(self.dep_class_owners.get(pkg_low, {}).get(simple_class_name, set()))
        exposed_deps, unindexed_deps = self._matching_prefix_exposers(pkg_low)

        # Case A: Project defines this class in the same package AND no dependency JAR also defines it
        if proj_owners and not exact_owners:
            return {
                "status": "PROJECT_OWNED",
                "is_target_owner": False,
                "is_ambiguous": False,
                "owners": proj_owners,
                "reason": f"Class '{simple_class_name}' is declared in project file(s) {proj_owners[:2]}.",
            }

        # Case B: Exact class collision between project and dependency
        if proj_owners and exact_owners:
            return {
                "status": "AMBIGUOUS_OWNERSHIP",
                "is_target_owner": False,
                "is_ambiguous": True,
                "owners": sorted(exact_owners),
                "reason": (
                    f"Same-package class '{package_name}.{simple_class_name}' collides between project file(s) "
                    f"{proj_owners[:2]} and dependency artifact(s) {sorted(exact_owners)}."
                ),
            }

        # Case C: Exact `.class` / OSV ownership known
        if exact_owners:
            if len(exact_owners) > 1:
                return {
                    "status": "AMBIGUOUS_OWNERSHIP",
                    "is_target_owner": False,
                    "is_ambiguous": True,
                    "owners": sorted(exact_owners),
                    "reason": (
                        f"Duplicate class '{package_name}.{simple_class_name}' owned by multiple dependencies: "
                        f"{sorted(exact_owners)}."
                    ),
                }
            sole_owner = next(iter(exact_owners))
            # Check if any unindexed other dependency also exposes pkg_low without JAR proof
            other_unindexed = unindexed_deps - {sole_owner}
            if other_unindexed:
                return {
                    "status": "AMBIGUOUS_OWNERSHIP",
                    "is_target_owner": False,
                    "is_ambiguous": True,
                    "owners": sorted(exact_owners | other_unindexed),
                    "reason": (
                        f"Class '{package_name}.{simple_class_name}' found in {sole_owner}, but unindexed dependency "
                        f"{sorted(other_unindexed)} also exposes package '{package_name}'."
                    ),
                }
            if has_foreign_wildcard and sole_owner != target_low:
                return {
                    "status": "OTHER_DEPENDENCY_OWNER",
                    "is_target_owner": False,
                    "is_ambiguous": False,
                    "owners": [sole_owner],
                    "reason": f"Class '{simple_class_name}' owned by '{sole_owner}', not '{target_low}'.",
                }
            if sole_owner == target_low:
                return {
                    "status": "SINGLE_DEPENDENCY_OWNER",
                    "is_target_owner": True,
                    "is_ambiguous": False,
                    "owners": [sole_owner],
                    "reason": f"Class '{package_name}.{simple_class_name}' uniquely owned by '{sole_owner}'.",
                }
            return {
                "status": "OTHER_DEPENDENCY_OWNER",
                "is_target_owner": False,
                "is_ambiguous": False,
                "owners": [sole_owner],
                "reason": f"Class '{package_name}.{simple_class_name}' uniquely owned by '{sole_owner}'.",
            }

        # Case D: Target (or multiple deps) expose `pkg_low` without exact `.class` inventory proving who owns `simple_class_name`
        if target_low in exposed_deps and not has_foreign_wildcard:
            return {
                "status": "AMBIGUOUS_OWNERSHIP",
                "is_target_owner": False,
                "is_ambiguous": True,
                "owners": sorted(exposed_deps),
                "reason": (
                    f"Package '{package_name}' matches dependency exposure {sorted(exposed_deps)}, "
                    f"but no JAR `.class` inventory confirms whether '{simple_class_name}' belongs to '{target_low}'."
                ),
            }

        return {
            "status": "UNOWNED",
            "is_target_owner": False,
            "is_ambiguous": False,
            "owners": [],
            "reason": "",
        }


class MavenPackageResolver:
    """Resolves Java packages, JAR class inventories, SPI descriptors, and explicit relocations."""

    def __init__(
        self,
        local_repo_dirs: Optional[Iterable[Path]] = None,
        *,
        allow_maven_download: Optional[bool] = None,
        cache_dir: Optional[Path] = None,
        repositories: Optional[List[str]] = None,
        timeout_seconds: int = 90,
    ):
        if local_repo_dirs is not None:
            dirs_list = [Path(d) for d in local_repo_dirs]
            self.local_repo_dirs = dirs_list if dirs_list else [Path.home() / ".m2" / "repository"]
        else:
            self.local_repo_dirs = [Path.home() / ".m2" / "repository"]
        if allow_maven_download is None:
            env_dl = os.getenv("REACHABILITY_ALLOW_MAVEN_DOWNLOAD", "").strip().lower()
            self.allow_maven_download = env_dl in ("1", "true", "yes")
        else:
            self.allow_maven_download = bool(allow_maven_download)
        self.cache_dir = Path(cache_dir) if cache_dir else (self.local_repo_dirs[0] / ".ssc_pkg_cache")
        self.repositories = list(repositories or [])
        self.timeout_seconds = timeout_seconds
        self._jar_cache: Dict[Path, Dict[str, Any]] = {}
        # One resolver per project. Recheck local files on every lookup,
        # but do not launch a second 90s Maven process for the same miss.
        self._download_failures = {}
        self._resolved_cache: Dict[Tuple[str, str, str, str, str], MavenPackageMapping] = {}

    @staticmethod
    def _cache_filename(key_tuple: Tuple[str, str, str, str, str]) -> str:
        raw = ":".join(key_tuple)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
        safe_aid = re.sub(r"[^A-Za-z0-9_.\-]", "_", key_tuple[1] or "artifact")[:40]
        return f"{safe_aid}_{digest}.json"

    def _read_disk_jar_cache(self, key_tuple: Tuple[str, str, str, str, str], jar_path: Path) -> Optional[Dict[str, Any]]:
        try:
            cfile = self.cache_dir / self._cache_filename(key_tuple)
            if not cfile.is_file():
                return None
            data = json.loads(cfile.read_text(encoding="utf-8"))
            if data.get("coordinate_key") != ":".join(key_tuple):
                return None
            if data.get("jar_path") != str(jar_path):
                return None
            st = jar_path.stat()
            if data.get("jar_mtime_ns") != st.st_mtime_ns or data.get("jar_size") != st.st_size:
                return None
            with jar_path.open("rb") as archive:
                digest = hashlib.file_digest(archive, "sha256").hexdigest()
            if data.get("jar_sha256") != digest:
                return None
            return {
                "exact_packages": set(data.get("exact_packages", [])),
                "classes_by_package": {k: set(v) for k, v in data.get("classes_by_package", {}).items()},
                "export_packages": set(data.get("export_packages", [])),
                "automatic_module_name": data.get("automatic_module_name", ""),
                "spi_services": data.get("spi_services", {}),
                "embedded_maven_coords": data.get("embedded_maven_coords", []),
                "embedded_relocations": data.get("embedded_relocations", []),
                "jar_sha256": data.get("jar_sha256", ""),
            }
        except Exception:
            return None

    def _write_disk_jar_cache(
        self,
        key_tuple: Tuple[str, str, str, str, str],
        jar_path: Path,
        jar_info: Dict[str, Any],
    ) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            st = jar_path.stat()
            payload = {
                "coordinate_key": ":".join(key_tuple),
                "jar_path": str(jar_path),
                "jar_size": st.st_size,
                "jar_mtime_ns": st.st_mtime_ns,
                "jar_sha256": jar_info.get("jar_sha256", ""),
                "exact_packages": sorted(jar_info.get("exact_packages", set())),
                "classes_by_package": {k: sorted(v) for k, v in jar_info.get("classes_by_package", {}).items()},
                "export_packages": sorted(jar_info.get("export_packages", set())),
                "automatic_module_name": jar_info.get("automatic_module_name", ""),
                "spi_services": jar_info.get("spi_services", {}),
                "embedded_maven_coords": jar_info.get("embedded_maven_coords", []),
                "embedded_relocations": jar_info.get("embedded_relocations", []),
            }
            cfile = self.cache_dir / self._cache_filename(key_tuple)
            cfile.write_text(json.dumps(payload), encoding="utf-8")
        except Exception:
            pass

    _PACKAGING_TYPES = frozenset({
        "jar", "war", "ear", "ejb", "bundle", "pom", "maven-plugin", "test-jar", "zip", "rar", "aar"
    })
    _ARCHIVE_PACKAGING_TYPES = frozenset({
        "jar", "bundle", "maven-plugin", "ejb", "war", "zip", "ear", "test-jar", "rar"
    })

    def _try_maven_resolve_uncached_jar(
        self,
        group_id: str,
        artifact_id: str,
        version: str,
        classifier: str,
        dep_type: str,
        *,
        transitive: bool = False,
    ) -> Tuple[Optional[Path], Optional[str]]:
        """Attempt resolving an uncached Maven artifact via `mvn dependency:get`."""
        mvn_bin = shutil.which("mvn")
        if not mvn_bin:
            return None, "Maven CLI (`mvn`) not available to fetch uncached artifact."
        target_repo = self.local_repo_dirs[0]
        target_repo.mkdir(parents=True, exist_ok=True)
        norm_type = (dep_type or "jar").lower()
        coord_parts = [group_id, artifact_id, version, norm_type]
        if classifier:
            coord_parts.append(classifier)
        artifact_spec = ":".join(coord_parts)

        with tempfile.TemporaryDirectory(prefix="ssc_mvn_dl_", ignore_cleanup_errors=True) as td:
            cmd = [
                mvn_bin,
                "-B",
                "-q",
                f"-Dmaven.repo.local={target_repo}",
                "dependency:get",
                f"-Dartifact={artifact_spec}",
                f"-Dtransitive={'true' if transitive else 'false'}",
            ]
            if self.repositories:
                cmd.append(f"-DremoteRepositories={','.join(self.repositories)}")
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_seconds, cwd=td)
                located = self._locate_local_jar(group_id, artifact_id, version, classifier=classifier, dep_type=norm_type)
                if located is not None:
                    return located, None
                if norm_type == "pom":
                    pom_cand = target_repo / Path(*group_id.split(".")) / artifact_id / version / f"{artifact_id}-{version}.pom"
                    if pom_cand.is_file():
                        return None, f"Resolved POM-only coordinate '{artifact_spec}' (no Java class archive)."
                err_out = f"{proc.stderr or ''}\n{proc.stdout or ''}".strip()
                err_line = next(
                    (ln.strip() for ln in err_out.splitlines() if "[ERROR]" in ln or "Could not" in ln or "Failed" in ln),
                    f"mvn dependency:get exited {proc.returncode} without producing artifact JAR",
                )
                return None, f"Failed to resolve Maven artifact '{artifact_spec}': {err_line[:300]}"
            except subprocess.TimeoutExpired:
                return None, f"Timed out after {self.timeout_seconds}s resolving '{artifact_spec}'."
            except Exception as exc:
                return None, f"Error resolving Maven artifact '{artifact_spec}': {exc}"

    @classmethod
    def _looks_like_version(cls, token: str) -> bool:
        t = (token or "").strip()
        if not t or t.lower() in cls._PACKAGING_TYPES:
            return False
        return bool(re.match(r"^[0-9v\[]", t) or t.upper().endswith("-SNAPSHOT") or "." in t)

    @classmethod
    def parse_coordinate(cls, package_name: str, default_version: str = "") -> Dict[str, str]:
        raw = (package_name or "").strip()
        parts = [p.strip() for p in raw.split(":")]
        gid = parts[0] if len(parts) >= 1 else ""
        aid = parts[1] if len(parts) >= 2 else ""
        dep_type = "jar"
        classifier = ""
        ver = default_version or ""
        if len(parts) == 3 and parts[2]:
            tok = parts[2]
            if tok.lower() in cls._PACKAGING_TYPES:
                dep_type = tok.lower()
            elif cls._looks_like_version(tok):
                ver = ver or tok
            else:
                classifier = tok
        elif len(parts) == 4:
            p2, p3 = parts[2], parts[3]
            if p2.lower() in cls._PACKAGING_TYPES:
                dep_type = p2.lower()
                classifier = p3
            elif cls._looks_like_version(p2):
                ver = ver or p2
                if p3.lower() in cls._PACKAGING_TYPES:
                    dep_type = p3.lower()
                else:
                    classifier = p3
            else:
                dep_type = p2.lower() or "jar"
                classifier = p3
        elif len(parts) >= 5:
            p2, p3, p4 = parts[2], parts[3], parts[4]
            # Handle both `g:a:version:classifier:type` and `g:a:type:classifier:version`
            if p4.lower() in cls._PACKAGING_TYPES or (cls._looks_like_version(p2) and not cls._looks_like_version(p4)):
                ver = ver or p2
                classifier = p3
                dep_type = p4.lower() or "jar"
            else:
                dep_type = p2.lower() or "jar"
                classifier = p3
                ver = ver or p4
        return {
            "group_id": gid,
            "artifact_id": aid,
            "dep_type": dep_type or "jar",
            "classifier": classifier,
            "version": ver,
        }

    def _locate_local_jar(
        self,
        group_id: str,
        artifact_id: str,
        version: str,
        classifier: str = "",
        dep_type: str = "jar",
    ) -> Optional[Path]:
        """Locate cached artifact JAR/archive in local `.m2/repository` matching exact resolved version."""
        if not group_id or not artifact_id or not version or "${" in version:
            return None
        dtype_low = (dep_type or "jar").lower()
        if dtype_low not in self._ARCHIVE_PACKAGING_TYPES:
            return None

        group_rel = Path(*group_id.split("."))
        if dtype_low == "test-jar":
            ext = "jar"
            eff_clf = classifier or "tests"
        elif dtype_low in ("jar", "bundle", "maven-plugin", "ejb"):
            ext = "jar"
            eff_clf = classifier
        else:
            ext = dtype_low
            eff_clf = classifier

        suffix = f"-{eff_clf}" if eff_clf else ""
        fname = f"{artifact_id}-{version}{suffix}.{ext}"
        for repo_dir in self.local_repo_dirs:
            cand = repo_dir / group_rel / artifact_id / version / fname
            if cand.is_file():
                return cand
        return None

    def _inspect_jar(self, jar_path: Path, group_id: str, artifact_id: str) -> Dict[str, Any]:
        """Extract `.class` packages (primary), supplementary manifest/SPI/POM metadata from JAR."""
        if jar_path in self._jar_cache:
            return self._jar_cache[jar_path]
        exact_pkgs: Set[str] = set()
        classes_by_pkg: Dict[str, Set[str]] = {}
        export_pkgs: Set[str] = set()
        auto_module = ""
        spi_services: Dict[str, List[str]] = {}
        embedded_maven: List[str] = []
        embedded_relocations: List[Dict[str, str]] = []

        try:
            with zipfile.ZipFile(jar_path, "r") as zf:
                for entry in zf.namelist():
                    # Primary evidence: actual `.class` entries in archive
                    if entry.endswith(".class"):
                        pkg = _parse_jar_class_package(entry)
                        if pkg:
                            exact_pkgs.add(pkg)
                            cls_file = entry.rsplit("/", 1)[-1][:-len(".class")]
                            # Top-level non-anonymous class name (skip `$1` anonymous closures)
                            if cls_file and "$" not in cls_file:
                                classes_by_pkg.setdefault(pkg, set()).add(cls_file)
                            elif cls_file and not cls_file.split("$")[-1].isdigit():
                                classes_by_pkg.setdefault(pkg, set()).add(cls_file.split("$", 1)[0])
                    elif entry == "META-INF/MANIFEST.MF":
                        try:
                            mf_text = zf.read(entry).decode("utf-8", errors="replace")
                            headers = _parse_manifest_headers(mf_text)
                            for ep in _parse_export_package_header(headers.get("Export-Package", "")):
                                export_pkgs.add(ep)
                            auto_module = headers.get("Automatic-Module-Name", "").strip()
                        except Exception:
                            pass
                    elif entry.startswith("META-INF/services/") and not entry.endswith("/"):
                        svc_iface = entry[len("META-INF/services/"):].strip()
                        if svc_iface:
                            try:
                                raw_svc = zf.read(entry).decode("utf-8", errors="replace")
                                impls = [
                                    ln.split("#", 1)[0].strip()
                                    for ln in raw_svc.splitlines()
                                    if ln.split("#", 1)[0].strip()
                                ]
                                spi_services[svc_iface] = impls
                            except Exception:
                                spi_services.setdefault(svc_iface, [])
                    elif entry.startswith("META-INF/maven/") and entry.endswith("/pom.xml"):
                        parts = entry.split("/")
                        if len(parts) >= 4:
                            coord = f"{parts[2]}:{parts[3]}"
                            if coord not in embedded_maven:
                                embedded_maven.append(coord)
                        try:
                            pom_xml = zf.read(entry).decode("utf-8", errors="replace")
                            pom_root = ET.fromstring(pom_xml)
                            embedded_relocations.extend(
                                _extract_relocations_from_pom_elem(pom_root, f"{jar_path.name}!/{entry}")
                            )
                        except Exception:
                            pass
        except Exception as exc:
            logger.debug("Failed to inspect JAR %s: %s", jar_path, exc)
            return {}

        jar_sha256 = ""
        try:
            jar_sha256 = hashlib.sha256(jar_path.read_bytes()).hexdigest()
        except Exception:
            pass

        result = {
            "exact_packages": exact_pkgs,
            "classes_by_package": classes_by_pkg,
            "export_packages": export_pkgs,
            "automatic_module_name": auto_module,
            "spi_services": spi_services,
            "embedded_maven_coords": embedded_maven,
            "embedded_relocations": embedded_relocations,
            "jar_sha256": jar_sha256,
        }
        self._jar_cache[jar_path] = result
        return result

    @staticmethod
    def _extract_osv_imports(raw_data: Optional[Dict[str, Any]]) -> Tuple[Set[str], Set[str]]:
        """Extract package paths & symbol FQNs from OSV `ecosystem_specific.imports`."""
        pkgs: Set[str] = set()
        syms: Set[str] = set()
        if not isinstance(raw_data, dict):
            return pkgs, syms

        for aff in raw_data.get("affected", []) or []:
            if not isinstance(aff, dict):
                continue
            eco_spec = aff.get("ecosystem_specific")
            if not isinstance(eco_spec, dict):
                continue
            for imp in eco_spec.get("imports", []) or []:
                if not isinstance(imp, dict):
                    continue
                path_val = (imp.get("path") or "").strip()
                if path_val:
                    # OSV imports may specify `pkg.sub` or `pkg.sub.ClassName`
                    segs = path_val.split(".")
                    if len(segs) >= 2 and segs[-1] and segs[-1][0:1].isupper():
                        pkgs.add(".".join(segs[:-1]))
                        syms.add(path_val)
                    else:
                        pkgs.add(path_val)
                for sym in imp.get("symbols", []) or []:
                    if isinstance(sym, str) and sym.strip():
                        syms.add(sym.strip())
        return pkgs, syms

    @staticmethod
    def derive_heuristic_prefixes(group_id: str, artifact_id: str) -> Set[str]:
        """Generate fallback heuristic package prefixes (always tagged HEURISTIC_UNVERIFIED)."""
        g = (group_id or "").strip().lower()
        a = (artifact_id or "").strip().lower()
        if not g:
            return set()
        if not a:
            return {g}

        prefixes: Set[str] = set()
        last_grp = g.split(".")[-1]
        if a == last_grp or a == f"{last_grp}-core":
            prefixes.add(g)
        elif a.startswith(last_grp + "-"):
            sub = a[len(last_grp) + 1:].replace("-", ".")
            prefixes.add(f"{g}.{sub}")
            if sub.startswith("codec."):
                prefixes.add(f"{g}.handler.{sub}")
                prefixes.add(f"{g}.incubator.{sub}")
        else:
            prefixes.add(f"{g}.{a.replace('-', '.')}")
            prefixes.add(f"{g}.{a.replace('-', '_')}")
        return prefixes

    @staticmethod
    def apply_explicit_relocations(
        packages: Iterable[str],
        relocations: List[Dict[str, str]],
        target_ga: str,
    ) -> Tuple[Set[str], List[Dict[str, str]]]:
        """Map original packages -> explicit shaded packages per maven-shade-plugin rules."""
        relocated: Set[str] = set()
        applied: List[Dict[str, str]] = []
        base_pkgs = [p.strip() for p in packages if p and p.strip()]
        if not relocations:
            return relocated, applied

        for rule in relocations:
            pat = (rule.get("pattern") or "").strip().rstrip(".")
            shaded = (rule.get("shaded_pattern") or "").strip().rstrip(".")
            includes = [i.lower() for i in (rule.get("includes") or [])]
            if not pat or not shaded:
                continue
            # If shade <includes> narrows which artifacts were relocated, enforce it
            if includes and target_ga and not any(
                inc == target_ga or inc.startswith(target_ga + ":") for inc in includes
            ):
                continue

            matched_any = False
            pat_low = pat.lower()
            for bp in base_pkgs:
                bp_low = bp.lower()
                if bp_low == pat_low or bp_low.startswith(pat_low + "."):
                    suffix = bp[len(pat):]
                    relocated.add(f"{shaded}{suffix}")
                    matched_any = True
                elif pat_low.startswith(bp_low + "."):
                    # Consumer imported subpackage relocated under shadedPattern
                    relocated.add(shaded)
                    matched_any = True
            if matched_any:
                applied.append({
                    "pattern": pat,
                    "shaded_pattern": shaded,
                    "source_pom": rule.get("source_pom", ""),
                })
        return relocated, applied

    def resolve_package(
        self,
        package_name: str,
        resolved_version: str = "",
        classifier: str = "",
        dep_type: str = "",
        raw_data: Optional[Dict[str, Any]] = None,
        pom_relocations: Optional[List[Dict[str, str]]] = None,
        l1_metadata: Optional[Dict[str, Any]] = None,
    ) -> MavenPackageMapping:
        """Resolve exact packages / prefixes / SPIs / explicit relocations keyed by full coordinates."""
        parsed = self.parse_coordinate(package_name, default_version=resolved_version)
        gid = parsed["group_id"]
        aid = parsed["artifact_id"]
        ver = resolved_version or parsed["version"] or ""
        if l1_metadata:
            ver = ver or l1_metadata.get("resolved_version", "")
            classifier = classifier or l1_metadata.get("classifier", "")
            dep_type = (
                dep_type
                or l1_metadata.get("dependency_type_packaging", "")
                or l1_metadata.get("type", "")
                or ""
            )
        clf = classifier or parsed["classifier"]
        dtype = dep_type or parsed["dep_type"] or "jar"

        ga_key = f"{gid}:{aid}".lower() if gid and aid else package_name.strip().lower()
        cache_key = (gid, aid, ver, clf, dtype.lower())
        # Reuse cached mapping only if caller supplied no new OSV raw_data or shade relocations
        if cache_key in self._resolved_cache and not raw_data and not pom_relocations:
            return self._resolved_cache[cache_key]

        mapping = MavenPackageMapping(
            package_name=package_name,
            group_id=gid,
            artifact_id=aid,
            resolved_version=ver,
            classifier=clf,
            dep_type=dtype,
        )

        # 1. Primary authoritative source: cached or downloaded JAR `.class` directory entries
        all_reloc_rules: List[Dict[str, str]] = list(pom_relocations or [])
        jar_path = self._locate_local_jar(gid, aid, ver, classifier=clf, dep_type=dtype)
        if jar_path is not None:
            mapping.artifact_resolution_status = "LOCAL_CACHE_HIT"
        elif not ver or "${" in ver:
            mapping.artifact_resolution_status = "UNRESOLVED_VERSION"
            if gid and aid:
                mapping.resolution_failures.append(
                    f"No concrete version available to resolve JAR for '{gid}:{aid}' (version='{ver}')."
                )
        elif dtype.lower() == "pom":
            mapping.artifact_resolution_status = "POM_PACKAGING"
            mapping.resolution_failures.append(
                f"Coordinate '{gid}:{aid}:{ver}' has POM packaging without class archive; direct class ownership cannot be verified from POM alone."
            )
        elif dtype.lower() not in self._ARCHIVE_PACKAGING_TYPES:
            mapping.artifact_resolution_status = "NON_ARCHIVE_TYPE"
            mapping.resolution_failures.append(f"Unsupported Maven packaging type '{dtype}' for JAR inspection.")
        elif self.allow_maven_download and gid and aid and ver:
            if cache_key in self._download_failures:
                dl_path, dl_err = None, self._download_failures[cache_key]
            else:
                dl_path, dl_err = self._try_maven_resolve_uncached_jar(gid, aid, ver, clf, dtype)
                if dl_path is None:
                    self._download_failures[cache_key] = dl_err
            if dl_path is not None:
                jar_path = dl_path
                mapping.artifact_resolution_status = "MAVEN_DOWNLOADED"
            else:
                mapping.artifact_resolution_status = "DOWNLOAD_FAILED"
                if dl_err:
                    mapping.resolution_failures.append(dl_err)
        else:
            mapping.artifact_resolution_status = "OFFLINE_CACHE_MISS"
            if gid and aid:
                mapping.resolution_failures.append(
                    f"Artifact '{gid}:{aid}:{ver}:{clf}:{dtype}' not cached in local Maven repositories."
                )

        if jar_path is not None:
            jar_info = self._jar_cache.get(jar_path) or self._read_disk_jar_cache(cache_key, jar_path)
            if jar_info is None:
                jar_info = self._inspect_jar(jar_path, gid, aid)
                if jar_info:
                    self._write_disk_jar_cache(cache_key, jar_path, jar_info)
            if jar_info:
                self._jar_cache[jar_path] = jar_info
                mapping.jar_path = str(jar_path)
                mapping.jar_sha256 = jar_info.get("jar_sha256", "")
                mapping.exact_packages.update(jar_info.get("exact_packages", set()))
                for p_k, c_set in jar_info.get("classes_by_package", {}).items():
                    mapping.jar_classes_by_package.setdefault(p_k.lower(), set()).update(c_set)
                # Export-Package is supplementary metadata only
                mapping.manifest_export_packages.update(jar_info.get("export_packages", set()))
                mapping.automatic_module_name = jar_info.get("automatic_module_name", "")
                mapping.jar_spi_services.update(jar_info.get("spi_services", {}))
                mapping.embedded_maven_coords.extend(jar_info.get("embedded_maven_coords", []))
                all_reloc_rules.extend(jar_info.get("embedded_relocations", []))
                if mapping.exact_packages:
                    mapping.mapping_sources.append("JAR_CLASS_ENTRIES")
                else:
                    mapping.mapping_sources.append("JAR_NO_CLASS_ENTRIES")
                    mapping.resolution_failures.append(
                        f"Resolved JAR '{jar_path.name}' contains zero `.class` entries (starter/resource-only archive)."
                    )
                if mapping.manifest_export_packages:
                    mapping.mapping_sources.append("MANIFEST_EXPORT_PACKAGE")

        # 2. OSV structured imports metadata
        osv_pkgs, osv_syms = self._extract_osv_imports(raw_data)
        if osv_pkgs:
            mapping.osv_packages.update(osv_pkgs)
            mapping.osv_symbols.update(osv_syms)
            mapping.mapping_sources.append("OSV_ECOSYSTEM_IMPORTS")

        # 3. Verified curated coordinate map
        if ga_key in VERIFIED_MAVEN_PACKAGE_MAP:
            mapping.prefix_candidates.update(VERIFIED_MAVEN_PACKAGE_MAP[ga_key])
            mapping.mapping_sources.append("CURATED_VERIFIED_MAP")

        # 4. Heuristic fallback prefixes (ALWAYS flagged unverified unless backed by JAR/OSV/curated)
        heur = self.derive_heuristic_prefixes(gid, aid)
        mapping.heuristic_prefixes.update(heur)

        # If a resolved JAR contained zero `.class` entries (e.g. a POM/starter empty JAR) and no curated/OSV entry exists,
        # OR download failed cleanly, do not treat curated/heuristic mapping as verified for that coordinate.
        has_verified_source = bool(
            mapping.exact_packages
            or (
                mapping.artifact_resolution_status != "DOWNLOAD_FAILED"
                and (ga_key in VERIFIED_MAVEN_PACKAGE_MAP or mapping.osv_packages)
            )
        )
        mapping.is_mapping_verified = has_verified_source
        mapping.is_heuristic_only = not has_verified_source
        if "HEURISTIC_UNVERIFIED" not in mapping.mapping_sources and not has_verified_source and mapping.heuristic_prefixes:
            mapping.mapping_sources.append("HEURISTIC_UNVERIFIED")

        # 5. Apply explicit maven-shade-plugin relocations only (no naming-pattern guessing)
        base_for_reloc: Set[str] = set()
        base_for_reloc.update(mapping.exact_packages)
        base_for_reloc.update(mapping.prefix_candidates)
        base_for_reloc.update(mapping.osv_packages)
        if not has_verified_source:
            base_for_reloc.update(mapping.heuristic_prefixes)
        reloc_pkgs, applied_rules = self.apply_explicit_relocations(base_for_reloc, all_reloc_rules, ga_key)
        if reloc_pkgs:
            mapping.relocated_prefixes.update(reloc_pkgs)
            mapping.explicit_relocations.extend(applied_rules)
            mapping.mapping_sources.append("EXPLICIT_SHADE_RELOCATION")

        if not raw_data and not pom_relocations:
            self._resolved_cache[cache_key] = mapping

        return mapping
