"""Service for importing projects directly from GitHub repositories or Excel/CSV sheets."""

import csv
import io
import logging
import os
import re
import tarfile
import threading
import tomllib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

import openpyxl
import requests
from django.db import transaction

from apps.dependency_graph.models import Project, ProjectPackage

logger = logging.getLogger(__name__)

_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_EXCLUDED_PATH_PARTS = (
    "/test/",
    "/tests/",
    "/example/",
    "/examples/",
    "/sample/",
    "/samples/",
    "/demo/",
    "/benchmark/",
    "/node_modules/",
    "/.git/",
    "/vendor/",
)
_URL_COLUMN_CANDIDATES = (
    "repo_url",
    "github_url",
    "repository_url",
    "repository",
    "repo",
    "url",
    "github",
)


def parse_github_url(raw_url: str) -> Tuple[str, str, str]:
    """Validate and normalize a GitHub repository URL into (owner, repo, canonical_url)."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("Repository URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Repository URL cannot be blank.")

    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        if cleaned.lower().startswith("github.com/"):
            cleaned = "https://" + cleaned
        else:
            raise ValueError(f"Invalid GitHub URL '{raw_url}': must start with https://github.com/owner/repo.")

    parsed = urlparse(cleaned)
    host = (parsed.netloc or "").lower()
    if host not in ("github.com", "www.github.com"):
        raise ValueError(f"Unsupported host '{parsed.netloc}': only github.com URLs are supported.")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub URL '{raw_url}': expected https://github.com/owner/repo.")

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]

    if not owner or not repo or not _GITHUB_SEGMENT_RE.match(owner) or not _GITHUB_SEGMENT_RE.match(repo):
        raise ValueError(f"Invalid GitHub owner/repo in URL '{raw_url}'.")

    canonical_url = f"https://github.com/{owner}/{repo}"
    return owner, repo, canonical_url


def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find_child_text(elem: ET.Element, name: str) -> str:
    for child in elem:
        if _strip_xml_ns(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def _resolve_maven_prop(value: str, props: Dict[str, str]) -> str:
    if not value:
        return ""
    resolved = value.strip()
    for _ in range(3):
        matches = re.findall(r"\$\{([^}]+)\}", resolved)
        if not matches:
            break
        changed = False
        for key in matches:
            if key in props and props[key]:
                resolved = resolved.replace(f"${{{key}}}", props[key])
                changed = True
        if not changed:
            break
    if "${" in resolved:
        return ""
    return resolved


def _extract_pom_metadata(
    xml_text: str,
    shared_props: Optional[Dict[str, str]] = None,
    shared_managed: Optional[Dict[Tuple[str, str], str]] = None,
) -> Tuple[
    Dict[str, str],
    Dict[Tuple[str, str], str],
    Optional[Tuple[str, str, str]],
    List[Tuple[str, str, str]],
]:
    """Extract (props, managed_versions, parent_coords, bom_imports) from a pom.xml."""
    props: Dict[str, str] = dict(shared_props or {})
    managed: Dict[Tuple[str, str], str] = dict(shared_managed or {})
    parent_coords: Optional[Tuple[str, str, str]] = None
    bom_imports: List[Tuple[str, str, str]] = []

    if not xml_text or not xml_text.strip():
        return props, managed, parent_coords, bom_imports

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return props, managed, parent_coords, bom_imports

    project_version = _find_child_text(root, "version")
    for child in root:
        if _strip_xml_ns(child.tag) == "parent":
            p_gid = _find_child_text(child, "groupId")
            p_aid = _find_child_text(child, "artifactId")
            p_ver = _find_child_text(child, "version")
            if p_gid and p_aid and p_ver:
                parent_coords = (p_gid, p_aid, p_ver)
            if not project_version:
                project_version = p_ver
            break

    if project_version:
        props["project.version"] = project_version
        props["version"] = project_version

    for child in root:
        if _strip_xml_ns(child.tag) == "properties":
            for prop in child:
                key = _strip_xml_ns(prop.tag)
                if prop.text and prop.text.strip():
                    props[key] = prop.text.strip()

    for child in root:
        if _strip_xml_ns(child.tag) == "dependencyManagement":
            for sub in child:
                if _strip_xml_ns(sub.tag) == "dependencies":
                    for dep in sub:
                        if _strip_xml_ns(dep.tag) != "dependency":
                            continue
                        gid = _resolve_maven_prop(_find_child_text(dep, "groupId"), props)
                        aid = _resolve_maven_prop(_find_child_text(dep, "artifactId"), props)
                        ver = _resolve_maven_prop(_find_child_text(dep, "version"), props)
                        dep_type = (_find_child_text(dep, "type") or "").lower()
                        scope = (_find_child_text(dep, "scope") or "").lower()
                        if gid and aid and ver:
                            if dep_type == "pom" and scope == "import":
                                bom_imports.append((gid, aid, ver))
                            else:
                                managed[(gid, aid)] = ver

    return props, managed, parent_coords, bom_imports


def _extract_pom_context(
    xml_text: str,
    shared_props: Optional[Dict[str, str]] = None,
    shared_managed: Optional[Dict[Tuple[str, str], str]] = None,
) -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
    """Extract <properties> and <dependencyManagement> from a pom.xml."""
    props, managed, _, _ = _extract_pom_metadata(xml_text, shared_props, shared_managed)
    return props, managed


def parse_pom_xml(
    xml_text: str,
    shared_props: Optional[Dict[str, str]] = None,
    shared_managed: Optional[Dict[Tuple[str, str], str]] = None,
) -> List[Tuple[str, str, str]]:
    """Extract (groupId:artifactId, version, relation_type) tuples from a Maven pom.xml."""
    if not xml_text or not xml_text.strip():
        return []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    props, managed_versions = _extract_pom_context(xml_text, shared_props, shared_managed)

    extracted: List[Tuple[str, str, str]] = []
    for child in root:
        if _strip_xml_ns(child.tag) == "dependencies":
            for dep in child:
                if _strip_xml_ns(dep.tag) != "dependency":
                    continue
                gid = _resolve_maven_prop(_find_child_text(dep, "groupId"), props)
                aid = _resolve_maven_prop(_find_child_text(dep, "artifactId"), props)
                if not gid or not aid:
                    continue
                scope = (_find_child_text(dep, "scope") or "compile").lower()
                if scope in ("test", "provided"):
                    continue
                raw_ver = _find_child_text(dep, "version")
                ver = _resolve_maven_prop(raw_ver, props) or managed_versions.get((gid, aid), "")
                extracted.append((f"{gid}:{aid}", ver, "DIRECT"))

    return extracted


def _parse_python_req_line(line: str) -> Optional[Tuple[str, str]]:
    """Parse a single PEP 508 / requirements.txt dependency specifier into (name, version)."""
    clean = line.split("#", 1)[0].strip()
    if not clean or clean.startswith(("-", "--", "git+", "http://", "https://")):
        return None
    # Strip environment markers
    clean = clean.split(";", 1)[0].strip()
    # Strip extras e.g. requests[security]==2.31.0 -> requests==2.31.0
    clean = re.sub(r"\[[^\]]*\]", "", clean).strip()

    match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:(===|==|~=|>=|<=|>|<)\s*([A-Za-z0-9_.*+\-]+))?", clean)
    if not match:
        return None

    pkg_name = match.group(1).lower()
    op = match.group(2) or ""
    ver = match.group(3) or ""
    # Prefer exact/lower-bound version when available; strip wildcard suffix
    if op in ("==", "===", "~=", ">=") and ver:
        ver = ver.rstrip(".*")
    elif op in ("<", "<=", ">"):
        ver = ""
    return pkg_name, ver


def parse_requirements_txt(text: str) -> List[Tuple[str, str, str]]:
    """Extract (package_name, version, relation_type) tuples from requirements.txt."""
    if not text:
        return []
    extracted: List[Tuple[str, str, str]] = []
    for raw_line in text.splitlines():
        parsed = _parse_python_req_line(raw_line)
        if parsed:
            extracted.append((parsed[0], parsed[1], "DIRECT"))
    return extracted


def parse_pyproject_toml(text: str) -> List[Tuple[str, str, str]]:
    """Extract (package_name, version, relation_type) tuples from pyproject.toml."""
    if not text or not text.strip():
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []

    extracted: List[Tuple[str, str, str]] = []
    project_deps = (data.get("project") or {}).get("dependencies") or []
    for spec in project_deps:
        if isinstance(spec, str):
            parsed = _parse_python_req_line(spec)
            if parsed:
                extracted.append((parsed[0], parsed[1], "DIRECT"))

    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, val in poetry_deps.items():
        if name.lower() == "python":
            continue
        ver = ""
        if isinstance(val, str):
            ver = val.lstrip("^~>=< ").split(",", 1)[0].strip()
        elif isinstance(val, dict) and isinstance(val.get("version"), str):
            ver = val["version"].lstrip("^~>=< ").split(",", 1)[0].strip()
        extracted.append((name.lower(), ver, "DIRECT"))

    return extracted


class GitHubManifestImporter:
    """Resolves GitHub repo manifests (pom.xml, requirements.txt, pyproject.toml) into Project records."""

    BASE_API_URL = "https://api.github.com"
    RAW_BASE_URL = "https://raw.githubusercontent.com"
    MAVEN_CENTRAL_URL = "https://repo1.maven.org/maven2"

    def __init__(self, session: Optional[requests.Session] = None, token: Optional[str] = None):
        self._pom_cache: Dict[Tuple[str, str, str], Optional[str]] = {}
        self._pom_cache_lock = threading.Lock()
        if session is not None:
            self.session = session
        else:
            self.session = requests.Session()
            adapter = requests.adapters.HTTPAdapter(pool_connections=16, pool_maxsize=16)
            self.session.mount("https://", adapter)
            auth_token = (token if token is not None else os.getenv("GITHUB_TOKEN", "")).strip()
            self.session.headers.update({
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "SupplyChain-ManifestImporter/1.0",
            })
            if auth_token:
                self.session.headers["Authorization"] = f"Bearer {auth_token}"

    def _fetch_maven_central_pom(self, group_id: str, artifact_id: str, version: str) -> Optional[str]:
        """Fetch an external parent or BOM POM from Maven Central with thread-safe in-memory caching."""
        if (
            not group_id
            or not artifact_id
            or not version
            or "${" in version
            or "-SNAPSHOT" in version.upper()
        ):
            return None
        key = (group_id, artifact_id, version)
        with self._pom_cache_lock:
            if key in self._pom_cache:
                return self._pom_cache[key]

        group_path = group_id.replace(".", "/")
        url = f"{self.MAVEN_CENTRAL_URL}/{group_path}/{artifact_id}/{version}/{artifact_id}-{version}.pom"
        try:
            resp = self.session.get(url, timeout=(5, 10))
            text = resp.text if resp.status_code == 200 else None
        except Exception:
            text = None
        with self._pom_cache_lock:
            self._pom_cache[key] = text
        return text

    def _resolve_external_pom_chain(
        self,
        coords: Tuple[str, str, str],
        shared_props: Dict[str, str],
        shared_managed: Dict[Tuple[str, str], str],
        visited: set,
        depth: int = 0,
    ) -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
        """Recursively resolve a Maven Central parent/BOM POM into shared_props and shared_managed."""
        if depth > 4 or coords in visited:
            return shared_props, shared_managed
        visited.add(coords)

        pom_xml = self._fetch_maven_central_pom(*coords)
        if not pom_xml:
            return shared_props, shared_managed

        _, _, parent_coords, _ = _extract_pom_metadata(pom_xml, shared_props, shared_managed)
        if parent_coords:
            shared_props, shared_managed = self._resolve_external_pom_chain(
                parent_coords, shared_props, shared_managed, visited, depth + 1
            )

        shared_props, shared_managed, _, bom_imports = _extract_pom_metadata(
            pom_xml, shared_props, shared_managed
        )
        for bom_coords in bom_imports:
            shared_props, shared_managed = self._resolve_external_pom_chain(
                bom_coords, shared_props, shared_managed, visited, depth + 1
            )
        return shared_props, shared_managed

    def _fetch_repo_metadata(self, owner: str, repo: str) -> Dict[str, Any]:
        url = f"{self.BASE_API_URL}/repos/{owner}/{repo}"
        resp = self.session.get(url, timeout=20)
        if resp.status_code == 404:
            raise ValueError(f"GitHub repository '{owner}/{repo}' not found (404).")
        if resp.status_code in (401, 403):
            raise RuntimeError(f"GitHub API rate-limited or unauthorized ({resp.status_code}) for '{owner}/{repo}'.")
        if resp.status_code != 200:
            raise RuntimeError(f"GitHub API error {resp.status_code} for '{owner}/{repo}'.")
        return resp.json()

    def _fetch_manifest_paths(self, owner: str, repo: str, default_branch: str) -> List[str]:
        url = f"{self.BASE_API_URL}/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
        resp = self.session.get(url, timeout=30)
        if resp.status_code != 200:
            return ["pom.xml", "requirements.txt", "pyproject.toml"]

        tree = resp.json().get("tree") or []
        paths: List[str] = []
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = item.get("path", "")
            normalized = "/" + path.lower()
            if any(excl in normalized for excl in _EXCLUDED_PATH_PARTS):
                continue
            filename = path.rsplit("/", 1)[-1].lower()
            if filename in ("pom.xml", "requirements.txt", "pyproject.toml"):
                paths.append(path)
        return paths

    def _fetch_raw_file(self, owner: str, repo: str, branch: str, path: str) -> Optional[str]:
        url = f"{self.RAW_BASE_URL}/{owner}/{repo}/{branch}/{path}"
        resp = self.session.get(url, timeout=20)
        if resp.status_code == 200:
            return resp.text
        return None

    def _fetch_manifests_from_tarball(
        self, owner: str, repo: str, branch: str
    ) -> Optional[Dict[str, str]]:
        """Download repo tarball in 1 HTTP request and extract manifest contents in RAM."""
        url = f"{self.BASE_API_URL}/repos/{owner}/{repo}/tarball/{branch}"
        try:
            resp = self.session.get(url, timeout=60)
            if resp.status_code != 200 or not getattr(resp, "content", None):
                return None
            manifests: Dict[str, str] = {}
            with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if not member.isfile() or member.size > 2_000_000:
                        continue
                    # Strip top-level archive folder (<owner>-<repo>-<sha>/...)
                    rel_path = member.name.split("/", 1)[1] if "/" in member.name else member.name
                    normalized = "/" + rel_path.lower()
                    if any(excl in normalized for excl in _EXCLUDED_PATH_PARTS):
                        continue
                    filename = rel_path.rsplit("/", 1)[-1].lower()
                    if filename not in ("pom.xml", "requirements.txt", "pyproject.toml"):
                        continue
                    f_obj = tar.extractfile(member)
                    if f_obj:
                        manifests[rel_path] = f_obj.read().decode("utf-8", errors="replace")
            return manifests
        except Exception as e:
            logger.debug("Tarball manifest fetch fallback for %s/%s: %s", owner, repo, e)
            return None

    def _extract_ecosystem_packages(
        self, owner: str, repo: str, branch: str, manifest_paths: List[str],
        preloaded_manifests: Optional[Dict[str, str]] = None,
    ) -> Tuple[Dict[str, Dict[Tuple[str, str], str]], List[str]]:
        """Return ({ecosystem: {(pkg_name, ver): relation_type}}, fetched_manifest_paths)."""
        eco_packages: Dict[str, Dict[Tuple[str, str], str]] = {}
        fetched_paths: List[str] = []
        pom_contents: List[Tuple[str, str]] = []

        # Sort shallowest paths first so root pom.xml properties/dependencyManagement load first
        # Cap at 40 shallowest manifests so 300-module monorepos never stall
        sorted_paths = sorted(manifest_paths, key=lambda p: (p.count("/"), p))[:40]

        if preloaded_manifests is not None:
            raw_contents = {p: preloaded_manifests.get(p) for p in sorted_paths}
        else:
            raw_contents = {}
            try:
                with ThreadPoolExecutor(max_workers=8) as ex:
                    fut_map = {
                        ex.submit(self._fetch_raw_file, owner, repo, branch, p): p
                        for p in sorted_paths
                    }
                    for fut in as_completed(fut_map):
                        p = fut_map[fut]
                        try:
                            raw_contents[p] = fut.result()
                        except Exception:
                            raw_contents[p] = None
            except RuntimeError:
                for p in sorted_paths:
                    raw_contents[p] = self._fetch_raw_file(owner, repo, branch, p)

        for path in sorted_paths:
            content = raw_contents.get(path)
            if content is None:
                continue
            fetched_paths.append(path)
            filename = path.rsplit("/", 1)[-1].lower()

            if filename == "pom.xml":
                pom_contents.append((path, content))
                continue
            elif filename == "requirements.txt":
                parsed = parse_requirements_txt(content)
                eco = "PYPI"
            elif filename == "pyproject.toml":
                parsed = parse_pyproject_toml(content)
                eco = "PYPI"
            else:
                continue

            if eco not in eco_packages:
                eco_packages[eco] = {}
            for pkg_name, ver, rel_type in parsed:
                key = (pkg_name, ver)
                if key not in eco_packages[eco]:
                    eco_packages[eco][key] = rel_type

        if pom_contents:
            shared_props: Dict[str, str] = {}
            shared_managed: Dict[Tuple[str, str], str] = {}
            visited_external: set = set()

            for _, content in pom_contents:
                _, _, parent_coords, _ = _extract_pom_metadata(content, shared_props, shared_managed)
                if parent_coords:
                    shared_props, shared_managed = self._resolve_external_pom_chain(
                        parent_coords, shared_props, shared_managed, visited_external
                    )
                shared_props, shared_managed, _, bom_imports = _extract_pom_metadata(
                    content, shared_props, shared_managed
                )
                for bom_coords in bom_imports:
                    shared_props, shared_managed = self._resolve_external_pom_chain(
                        bom_coords, shared_props, shared_managed, visited_external
                    )

            eco_packages.setdefault("MAVEN", {})
            for _, content in pom_contents:
                for pkg_name, ver, rel_type in parse_pom_xml(
                    content, shared_props=shared_props, shared_managed=shared_managed
                ):
                    key = (pkg_name, ver)
                    if key not in eco_packages["MAVEN"]:
                        eco_packages["MAVEN"][key] = rel_type
            # Drop unversioned duplicate if a versioned entry exists for the same package_name
            versioned_names = {name for (name, ver) in eco_packages["MAVEN"] if ver}
            eco_packages["MAVEN"] = {
                (name, ver): rel
                for (name, ver), rel in eco_packages["MAVEN"].items()
                if ver or name not in versioned_names
            }

        return eco_packages, fetched_paths

    def _fetch_and_parse_repository(
        self, owner: str, repo: str, canonical_url: str, use_tarball: bool = True
    ) -> Dict[str, Any]:
        """Fetch repo metadata, manifests, and packages over HTTP without touching the DB."""
        project_name = f"{owner}/{repo}"
        repo_meta = self._fetch_repo_metadata(owner, repo)
        default_branch = repo_meta.get("default_branch") or "main"

        tarball_manifests = (
            self._fetch_manifests_from_tarball(owner, repo, default_branch)
            if use_tarball
            else None
        )
        if tarball_manifests is not None:
            manifest_paths = list(tarball_manifests.keys())
            eco_packages, fetched_paths = self._extract_ecosystem_packages(
                owner, repo, default_branch, manifest_paths, preloaded_manifests=tarball_manifests
            )
        else:
            manifest_paths = self._fetch_manifest_paths(owner, repo, default_branch)
            eco_packages, fetched_paths = self._extract_ecosystem_packages(
                owner, repo, default_branch, manifest_paths
            )

        if not fetched_paths:
            raise ValueError(
                f"No supported manifests (pom.xml, requirements.txt, pyproject.toml) found in '{project_name}'."
            )

        return {
            "project_name": project_name,
            "canonical_url": canonical_url,
            "default_branch": default_branch,
            "repo_meta": repo_meta,
            "eco_packages": eco_packages,
            "fetched_paths": fetched_paths,
        }

    def _persist_repository_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Persist a fetched repository payload into Project and ProjectPackage tables."""
        project_name = payload["project_name"]
        canonical_url = payload["canonical_url"]
        default_branch = payload["default_branch"]
        repo_meta = payload["repo_meta"]
        eco_packages = payload["eco_packages"]
        fetched_paths = payload["fetched_paths"]

        license_name = ""
        if isinstance(repo_meta.get("license"), dict):
            license_name = repo_meta["license"].get("spdx_id") or repo_meta["license"].get("name") or ""

        created_or_updated: List[Project] = []
        with transaction.atomic():
            for eco, pkg_map in eco_packages.items():
                existing = Project.objects.filter(ecosystem=eco, project_name=project_name).first()
                if existing and existing.is_benchmark:
                    continue

                project, _ = Project.objects.update_or_create(
                    ecosystem=eco,
                    project_name=project_name,
                    defaults={
                        "project_type": "GITHUB",
                        "project_match_status": "RESOLVED",
                        "source_type": "GITHUB",
                        "is_benchmark": False,
                        "open_issues_count": repo_meta.get("open_issues_count"),
                        "stars_count": repo_meta.get("stargazers_count"),
                        "forks_count": repo_meta.get("forks_count"),
                        "licenses": license_name,
                        "description": (repo_meta.get("description") or "")[:2000],
                        "homepage": canonical_url,
                    },
                )

                ProjectPackage.objects.filter(project=project).delete()
                pkg_objs = [
                    ProjectPackage(
                        project=project,
                        package_name=pkg_name,
                        version=ver,
                        relation_type=rel_type,
                        relation_provenance=f"GITHUB_MANIFEST:{default_branch}",
                    )
                    for (pkg_name, ver), rel_type in pkg_map.items()
                ]
                if pkg_objs:
                    ProjectPackage.objects.bulk_create(pkg_objs, ignore_conflicts=True)

                unique_names = {pkg_name for (pkg_name, _) in pkg_map.keys()}
                project.package_count = len(unique_names)
                project.version_count = len(pkg_map)
                project.relationship_count = len(pkg_objs)
                project.save(update_fields=["package_count", "version_count", "relationship_count", "updated_at"])
                created_or_updated.append(project)

        return {
            "status": "imported",
            "url": canonical_url,
            "manifests_found": fetched_paths,
            "projects": created_or_updated,
        }

    def import_repository(self, raw_url: str, use_tarball: bool = False) -> Dict[str, Any]:
        """Validate a GitHub URL, resolve manifests, and persist Project/ProjectPackage rows."""
        owner, repo, canonical_url = parse_github_url(raw_url)
        project_name = f"{owner}/{repo}"

        # Protect existing VEX-Bench / benchmark records from being overwritten
        if Project.objects.filter(project_name=project_name, is_benchmark=True).exists():
            return {
                "status": "skipped_duplicate",
                "url": canonical_url,
                "projects": [],
                "reason": "Repository is already tracked as an isolated benchmark project.",
            }

        payload = self._fetch_and_parse_repository(owner, repo, canonical_url, use_tarball=use_tarball)
        return self._persist_repository_payload(payload)

    @staticmethod
    def _extract_urls_from_rows(rows: List[List[str]]) -> List[Tuple[int, str]]:
        """Auto-detect the GitHub URL column and return [(1_based_row_num, cell_value)]."""
        if not rows:
            return []

        header = [str(c or "").strip().lower() for c in rows[0]]
        col_idx: Optional[int] = None
        start_row = 0

        for idx, col_name in enumerate(header):
            if col_name in _URL_COLUMN_CANDIDATES:
                col_idx = idx
                start_row = 1
                break

        if col_idx is None:
            # Scan first 10 rows for any cell containing github.com/
            for r_idx, row in enumerate(rows[:10]):
                for c_idx, cell in enumerate(row):
                    if "github.com/" in str(cell or "").lower():
                        col_idx = c_idx
                        start_row = 1 if (r_idx == 0 and "http" not in str(row[c_idx]).lower()) else 0
                        break
                if col_idx is not None:
                    break

        if col_idx is None:
            col_idx = 0
            # Treat row 0 as header if it doesn't look like a URL
            if rows[0] and "http" not in str(rows[0][0] or "").lower() and "github.com" not in str(rows[0][0] or "").lower():
                start_row = 1

        extracted: List[Tuple[int, str]] = []
        for r_idx in range(start_row, len(rows)):
            row = rows[r_idx]
            val = str(row[col_idx]).strip() if col_idx < len(row) and row[col_idx] is not None else ""
            if not val:
                continue
            extracted.append((r_idx + 1, val))
        return extracted

    @classmethod
    def read_spreadsheet_urls(cls, file_obj: Any, filename: str) -> List[Tuple[int, str]]:
        """Read GitHub URLs from an uploaded .xlsx or .csv file."""
        lower_name = (filename or "").lower()
        if lower_name.endswith(".csv"):
            raw_bytes = file_obj.read()
            text = raw_bytes.decode("utf-8-sig", errors="replace") if isinstance(raw_bytes, bytes) else str(raw_bytes)
            reader = csv.reader(io.StringIO(text))
            rows = [list(r) for r in reader]
            return cls._extract_urls_from_rows(rows)

        if lower_name.endswith(".xlsx"):
            wb = openpyxl.load_workbook(file_obj, read_only=True, data_only=True)
            try:
                ws = wb.active
                rows = [[cell for cell in row] for row in ws.iter_rows(values_only=True)]
            finally:
                wb.close()
            return cls._extract_urls_from_rows(rows)

        raise ValueError("Unsupported file format. Please upload a .xlsx or .csv file.")

    @classmethod
    def preview_spreadsheet_urls(cls, file_obj: Any, filename: str) -> Dict[str, Any]:
        """Parse, validate, and deduplicate GitHub URLs from a spreadsheet without network calls."""
        url_rows = cls.read_spreadsheet_urls(file_obj, filename)
        seen_repos = set()
        existing_non_bench = {
            name.lower()
            for name in Project.objects.filter(is_benchmark=False).values_list("project_name", flat=True)
        }
        existing_bench = {
            name.lower()
            for name in Project.objects.filter(is_benchmark=True).values_list("project_name", flat=True)
        }

        items: List[Dict[str, Any]] = []
        for row_num, raw_url in url_rows:
            try:
                owner, repo, canonical_url = parse_github_url(raw_url)
            except ValueError as e:
                items.append({"row": row_num, "url": raw_url, "status": "failed", "error": str(e)})
                continue

            repo_key = f"{owner.lower()}/{repo.lower()}"
            if repo_key in seen_repos:
                items.append({
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "error": "Duplicate repository URL in uploaded sheet.",
                })
                continue
            seen_repos.add(repo_key)

            if repo_key in existing_non_bench:
                items.append({
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "error": "Repository already exists in workspace.",
                })
                continue

            if repo_key in existing_bench:
                items.append({
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "error": "Repository is already tracked as an isolated benchmark project.",
                })
                continue

            items.append({"row": row_num, "url": canonical_url, "status": "pending", "error": None})

        return {"total_rows": len(url_rows), "items": items}

    def import_from_spreadsheet(self, file_obj: Any, filename: str) -> Dict[str, Any]:
        """Batch-import GitHub repositories from an uploaded .xlsx or .csv file."""
        url_rows = self.read_spreadsheet_urls(file_obj, filename)
        seen_repos = set()
        existing_non_bench = {
            name.lower()
            for name in Project.objects.filter(is_benchmark=False).values_list("project_name", flat=True)
        }
        existing_bench = {
            name.lower()
            for name in Project.objects.filter(is_benchmark=True).values_list("project_name", flat=True)
        }

        imported_count = 0
        skipped_duplicate = 0
        failed_count = 0
        row_results: List[Optional[Dict[str, Any]]] = [None] * len(url_rows)
        imported_projects: List[Project] = []
        fetch_jobs: List[Tuple[int, int, str, str, str]] = []

        for idx, (row_num, raw_url) in enumerate(url_rows):
            try:
                owner, repo, canonical_url = parse_github_url(raw_url)
            except ValueError as e:
                failed_count += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": raw_url,
                    "status": "failed",
                    "projects": [],
                    "error": str(e),
                }
                continue

            repo_key = f"{owner.lower()}/{repo.lower()}"
            if repo_key in seen_repos:
                skipped_duplicate += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "projects": [],
                    "error": "Duplicate repository URL in uploaded sheet.",
                }
                continue
            seen_repos.add(repo_key)

            if repo_key in existing_non_bench:
                skipped_duplicate += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "projects": [],
                    "error": "Repository already exists in workspace.",
                }
                continue

            if repo_key in existing_bench:
                skipped_duplicate += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "skipped_duplicate",
                    "projects": [],
                    "error": "Repository is already tracked as an isolated benchmark project.",
                }
                continue

            fetch_jobs.append((idx, row_num, owner, repo, canonical_url))

        # For batch imports (>3 repos), use lightweight Tree + raw manifest fetch instead of full multi-MB tarballs
        use_tarball = len(fetch_jobs) <= 3
        fetched_payloads: Dict[int, Tuple[Optional[Dict[str, Any]], Optional[str]]] = {}
        if fetch_jobs:
            try:
                with ThreadPoolExecutor(max_workers=10) as executor:
                    fut_map = {
                        executor.submit(
                            self._fetch_and_parse_repository,
                            owner,
                            repo,
                            canonical_url,
                            use_tarball,
                        ): (idx, row_num, canonical_url)
                        for idx, row_num, owner, repo, canonical_url in fetch_jobs
                    }
                    for fut in as_completed(fut_map):
                        idx, row_num, canonical_url = fut_map[fut]
                        try:
                            fetched_payloads[idx] = (fut.result(), None)
                        except Exception as e:
                            fetched_payloads[idx] = (None, str(e))
            except RuntimeError:
                for idx, row_num, owner, repo, canonical_url in fetch_jobs:
                    if idx in fetched_payloads:
                        continue
                    try:
                        fetched_payloads[idx] = (
                            self._fetch_and_parse_repository(owner, repo, canonical_url, use_tarball),
                            None,
                        )
                    except Exception as e:
                        fetched_payloads[idx] = (None, str(e))

        for idx, row_num, owner, repo, canonical_url in fetch_jobs:
            payload, err = fetched_payloads[idx]
            if err is not None or payload is None:
                failed_count += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "failed",
                    "projects": [],
                    "error": err or "Unknown error",
                }
                continue

            try:
                res = self._persist_repository_payload(payload)
                imported_count += 1
                imported_projects.extend(res["projects"])
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "imported",
                    "projects": [
                        {"id": p.id, "ecosystem": p.ecosystem, "project_name": p.project_name}
                        for p in res["projects"]
                    ],
                    "error": None,
                }
            except Exception as e:
                failed_count += 1
                row_results[idx] = {
                    "row": row_num,
                    "url": canonical_url,
                    "status": "failed",
                    "projects": [],
                    "error": str(e),
                }

        return {
            "summary": {
                "total_rows": len(url_rows),
                "imported": imported_count,
                "skipped_duplicate": skipped_duplicate,
                "failed": failed_count,
            },
            "projects": imported_projects,
            "results": [r for r in row_results if r is not None],
        }
