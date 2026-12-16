"""In-memory GitHub API client for fetching project trees and source files with zero disk footprint."""

import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import requests

logger = logging.getLogger(__name__)


class GitHubClient:
    """Fetches repository tree and source files directly into RAM via GitHub API."""

    BASE_API_URL = "https://api.github.com"
    RAW_BASE_URL = "https://raw.githubusercontent.com"

    IGNORED_PATH_PREFIXES = (
        "test/", "tests/", "src/test/", "src/it/", "target/", "testing/", "doc/", "docs/",
        "docs_src/", "doc_src/", "venv/", "env/", ".venv/", ".env/", "build/", "dist/",
        ".github/", ".git/", ".jbang/", "ci/", "site-packages/", "examples/", "example/",
        ".mvn/", "gradle/wrapper/", "benchmark/", "benchmarks/", "perf/",
        "demo/", "demos/", "sample/", "samples/", "datasets/", "llama-datasets/",
        "scripts/", "integration-tests/", "e2e/", "fixtures/", "testdata/", "test_data/",
        "mock/", "mocks/", "stubs/",
    )

    # Segments that may validly appear as Java package names inside `src/main/...`
    # and must NOT trigger directory-level ignoring when inside a production source root.
    _PACKAGE_SAFE_SEGMENTS = {
        "test", "tests", "testing", "mock", "mocks", "stubs",
        "sample", "samples", "demo", "demos", "example", "examples",
        "benchmark", "benchmarks", "perf", "scripts", "fixtures", "testdata",
    }

    MAVEN_RESOURCE_EXTS = (".properties", ".yml", ".yaml", ".conf")
    MAVEN_RESOURCE_XML_NAMES = (
        "applicationcontext", "spring", "logback", "log4j", "persistence.xml",
        "beans.xml", "web.xml", "ehcache", "hibernate.cfg.xml",
    )

    UNSUPPORTED_SOURCE_EXTS_BY_ECO = {
        "MAVEN": (".kt", ".kts", ".scala", ".groovy", ".gvy", ".jsp", ".jspx", ".tag", ".tagx", ".clj", ".cljc", ".aj"),
        "PYPI": (".pyx", ".pxd"),
    }

    def __init__(self, token: Optional[str] = None):
        self.token = token or os.getenv("GITHUB_TOKEN", "").strip()
        self.last_tree_truncated: bool = False
        self.last_tarball_stats: Dict[str, Any] = {}
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "SupplyChain-ReachabilityAnalyzer/1.0",
        })
        if self.token:
            self.session.headers["Authorization"] = f"Bearer {self.token}"

    @classmethod
    def is_ignored_path(
        cls,
        path: str,
        extra_test_roots: Optional[List[str]] = None,
    ) -> bool:
        """Returns True when path falls inside non-production tests, docs, build, or fixture directories.

        Preserves production packages whose Java package name contains segments like
        `test`, `mock`, `sample`, or `demo` under `src/main/java/...` or `src/main/resources/...`.
        """
        lower = path.replace("\\", "/").lower().lstrip("/")
        if extra_test_roots:
            for tr in extra_test_roots:
                norm_tr = tr.replace("\\", "/").lower().strip("/") + "/"
                if lower.startswith(norm_tr) or f"/{norm_tr}" in lower:
                    return True

        # Determine whether the path enters a main Maven source/resource root; any segments *after*
        # `src/main/(java|resources)/` are Java package segments, not repository test/demo dirs.
        main_root_match = re.search(r"(?:^|/)src/main/(?:java|resources)/", lower)
        path_to_check = lower[: main_root_match.end()] if main_root_match else lower

        for prefix in cls.IGNORED_PATH_PREFIXES:
            seg = prefix.rstrip("/")
            if main_root_match and seg in cls._PACKAGE_SAFE_SEGMENTS and f"/{prefix}" in lower[main_root_match.end() - 1 :]:
                # Only reject if it appeared *before* `src/main/...`
                if path_to_check.startswith(prefix) or f"/{prefix}" in path_to_check:
                    return True
                continue
            if path_to_check.startswith(prefix) or f"/{prefix}" in path_to_check:
                return True
        return False

    @classmethod
    def is_maven_resource_file(cls, path: str) -> bool:
        """Return True if path is a Maven config/SPI resource potentially referencing library classes."""
        low = path.replace("\\", "/").lower().lstrip("/")
        if cls.is_ignored_path(low):
            return False
        if "/meta-inf/services/" in f"/{low}" and not low.endswith("/"):
            return True
        if low.endswith(cls.MAVEN_RESOURCE_EXTS):
            return True
        if low.endswith(".xml") and not low.endswith("pom.xml"):
            fname = low.rsplit("/", 1)[-1]
            if any(tok in fname for tok in cls.MAVEN_RESOURCE_XML_NAMES) or "/resources/" in f"/{low}":
                return True
        return False

    @classmethod
    def count_unsupported_source_files(cls, file_paths: List[str], ecosystem: str = "PYPI") -> int:
        """Counts non-ignored source files in companion languages outside the analyzer's parser scope."""
        eco = (ecosystem or "PYPI").upper()
        exts = cls.UNSUPPORTED_SOURCE_EXTS_BY_ECO.get(eco, ())
        if not exts:
            return 0
        count = 0
        for p in file_paths:
            if cls.is_ignored_path(p):
                continue
            low = p.lower()
            if low.endswith(exts):
                count += 1
        return count

    @classmethod
    def parse_repo_coords(cls, url_or_name: str) -> Optional[Tuple[str, str]]:
        """Extracts (owner, repo) from a GitHub URL or 'owner/repo' string."""
        if not url_or_name:
            return None

        clean = url_or_name.strip()
        # Handle full URL e.g. https://github.com/pallets/flask(.git)?
        match = re.search(r"github\.com[/:]([a-zA-Z0-9_\-\.]+)/([a-zA-Z0-9_\-\.]+)", clean)
        if match:
            owner, repo = match.group(1), match.group(2)
            if repo.endswith(".git"):
                repo = repo[:-4]
            return owner, repo

        # Handle 'owner/repo'
        parts = clean.split("/")
        if len(parts) == 2 and parts[0] and parts[1]:
            return parts[0], parts[1].replace(".git", "")

        return None

    def download_and_extract_tarball(
        self,
        owner: str,
        repo: str,
        ref: str = "HEAD",
        target_dir: Optional[str] = None,
        extract_all_files: bool = False,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Download full repository archive at ref/commit into a target directory in 1 HTTP request."""
        if not target_dir:
            import tempfile
            target_dir = tempfile.mkdtemp(prefix="repo_tarball_")

        # Bypass Windows 260-char path limit using extended path prefix
        if os.name == "nt" and not target_dir.startswith("\\\\?\\"):
            target_dir = "\\\\?\\" + os.path.abspath(target_dir)

        url = f"{self.BASE_API_URL}/repos/{owner}/{repo}/tarball/{ref}"
        try:
            resp = self.session.get(url, stream=True, timeout=90)
            if resp.status_code == 404:
                return None, f"Repository or reference '{ref}' not found on GitHub for {owner}/{repo}."
            if resp.status_code in (401, 403):
                msg = resp.json().get("message", "Rate limited or unauthorized") if resp.headers.get("Content-Type", "").startswith("application/json") else "Forbidden"
                return None, f"GitHub API error ({resp.status_code}): {msg}"
            if resp.status_code != 200:
                return None, f"GitHub API error {resp.status_code}: {resp.text[:200]}"

            import hashlib
            import io
            import tarfile

            raw_payload = resp.content
            if not raw_payload:
                return None, f"Downloaded empty archive for {owner}/{repo}@{ref}."
            archive_sha256 = hashlib.sha256(raw_payload).hexdigest()

            unsupported_count = 0
            symlink_count = 0
            tar_commit_sha = ""
            resolved_target = os.path.abspath(target_dir)

            with tarfile.open(fileobj=io.BytesIO(raw_payload), mode="r:gz") as tar:
                # GitHub tarballs store the exact resolved 40-char commit SHA in the PAX global header comment
                pax_headers = getattr(tar, "pax_headers", None) or {}
                if isinstance(pax_headers, dict) and pax_headers.get("comment"):
                    cand_sha = str(pax_headers["comment"]).strip()
                    if re.fullmatch(r"[0-9a-fA-F]{40}", cand_sha):
                        tar_commit_sha = cand_sha.lower()

                def _is_safe_member_path(member_name: str) -> bool:
                    dest = os.path.abspath(os.path.join(resolved_target, member_name))
                    return dest == resolved_target or dest.startswith(resolved_target + os.sep)

                def _is_valid_member(m: tarfile.TarInfo) -> bool:
                    nonlocal unsupported_count, symlink_count, tar_commit_sha
                    if m.type == tarfile.XGLTYPE and not tar_commit_sha:
                        pass
                    if not _is_safe_member_path(m.name):
                        return False

                    name = m.name.replace("\\", "/").lower()
                    rel_part = name.split("/", 1)[1] if "/" in name else name

                    if not (m.isreg() or m.isdir()):
                        if m.issym():
                            symlink_count += 1
                        return False

                    if extract_all_files:
                        # Skip only VCS directory metadata inside archives if present;
                        # keep all repo files so full inventory + custom POM roots can be evaluated after extraction.
                        if rel_part == ".git" or rel_part.startswith(".git/"):
                            return False
                        return True

                    is_ignored = self.is_ignored_path(rel_part)
                    if is_ignored:
                        return False
                    if m.isdir():
                        return True
                    valid_exts = (
                        ".java", ".py", ".xml", ".gradle", ".kts", ".txt", ".toml",
                        ".pipfile", ".cfg", ".properties", ".yml", ".yaml", ".conf",
                    )
                    if any(name.endswith(ext) for ext in valid_exts) or "/meta-inf/services/" in f"/{rel_part}":
                        return True
                    if any(name.endswith(ext) for ext in cls.UNSUPPORTED_SOURCE_EXTS_BY_ECO.get("MAVEN", ()) + cls.UNSUPPORTED_SOURCE_EXTS_BY_ECO.get("PYPI", ())):
                        unsupported_count += 1
                    return False

                members_to_extract = [m for m in tar.getmembers() if _is_valid_member(m)]
                tar.extractall(path=target_dir, members=members_to_extract)

            entries = os.listdir(target_dir)
            subdirs = [os.path.join(target_dir, d) for d in entries if os.path.isdir(os.path.join(target_dir, d))]
            root_dir = subdirs[0] if subdirs else target_dir
            if not tar_commit_sha:
                base_name = os.path.basename(root_dir)
                m_sha = re.search(r"-([0-9a-fA-F]{7,40})$", base_name)
                if m_sha:
                    tar_commit_sha = m_sha.group(1).lower()

            req_clean = (ref or "").strip()
            if (
                req_clean
                and re.fullmatch(r"[0-9a-fA-F]{7,40}", req_clean)
                and tar_commit_sha
                and not (tar_commit_sha.startswith(req_clean.lower()) or req_clean.lower().startswith(tar_commit_sha))
            ):
                return (
                    None,
                    f"Archive commit SHA mismatch for {owner}/{repo}: requested '{req_clean}', got '{tar_commit_sha}'.",
                )

            self.last_tarball_stats = {
                "unsupported_source_files": unsupported_count,
                "symlink_files": symlink_count,
                "commit_sha": tar_commit_sha,
                "archive_sha256": archive_sha256,
                "archive_size_bytes": len(raw_payload),
                "extract_all_files": extract_all_files,
            }
            return root_dir, None
        except Exception as e:
            logger.error("Failed to download tarball for %s/%s@%s: %s", owner, repo, ref, e)
            return None, str(e)

    def shallow_clone_repo(
        self,
        owner: str,
        repo: str,
        ref: str = "HEAD",
        target_dir: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str], str]:
        """Complete shallow clone fallback (`git clone --depth 1`) returning `(root_dir, error, commit_sha)`."""
        import shutil
        import subprocess
        import tempfile

        git_bin = shutil.which("git")
        if not git_bin:
            return None, "git executable unavailable for shallow clone fallback.", ""

        dest_parent = Path(target_dir) if target_dir else Path(tempfile.mkdtemp(prefix="repo_clone_"))
        clone_dir = dest_parent / "repo"
        clone_dir.parent.mkdir(parents=True, exist_ok=True)
        remote_url = f"https://github.com/{owner}/{repo}.git"
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"

        try:
            is_commit_sha = bool(ref and re.fullmatch(r"[0-9a-fA-F]{7,40}", ref.strip()))
            if ref and ref != "HEAD" and not is_commit_sha:
                cmd = [git_bin, "clone", "--depth", "1", "--branch", ref, remote_url, str(clone_dir)]
            else:
                cmd = [git_bin, "clone", "--depth", "1", remote_url, str(clone_dir)]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or "git clone failed").strip()[:400]
                return None, f"Shallow clone failed for {owner}/{repo}: {err_msg}", ""

            if is_commit_sha:
                # Verify whether HEAD already equals requested SHA; otherwise fetch depth 1 for that SHA
                head_p = subprocess.run(
                    [git_bin, "-C", str(clone_dir), "rev-parse", "HEAD"],
                    capture_output=True, text=True, timeout=15, env=env,
                )
                cur_sha = (head_p.stdout or "").strip().lower()
                if not cur_sha.startswith(ref.lower()):
                    fetch_p = subprocess.run(
                        [git_bin, "-C", str(clone_dir), "fetch", "--depth", "1", "origin", ref],
                        capture_output=True, text=True, timeout=120, env=env,
                    )
                    if fetch_p.returncode != 0:
                        return None, f"Shallow fetch for commit '{ref}' failed: {(fetch_p.stderr or '').strip()[:300]}", ""
                    co_p = subprocess.run(
                        [git_bin, "-C", str(clone_dir), "checkout", "FETCH_HEAD"],
                        capture_output=True, text=True, timeout=30, env=env,
                    )
                    if co_p.returncode != 0:
                        return None, f"Checkout FETCH_HEAD '{ref}' failed: {(co_p.stderr or '').strip()[:300]}", ""

            sha_p = subprocess.run(
                [git_bin, "-C", str(clone_dir), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=15, env=env,
            )
            commit_sha = (sha_p.stdout or "").strip().lower()
            if is_commit_sha and (not commit_sha or not commit_sha.startswith(ref.strip().lower())):
                return None, f"Shallow clone commit SHA mismatch for {owner}/{repo}: requested '{ref}', checked out '{commit_sha}'.", ""
            return str(clone_dir), None, commit_sha
        except subprocess.TimeoutExpired:
            return None, f"Shallow clone timed out for {owner}/{repo}@{ref}.", ""
        except Exception as exc:
            return None, f"Shallow clone error for {owner}/{repo}: {exc}", ""

    def get_repo_tree(self, owner: str, repo: str, branch: str = "HEAD") -> Tuple[List[str], Optional[str]]:
        """Fetches the recursive file tree for a repository.

        Returns (file_paths, error_message). Sets self.last_tree_truncated when GitHub truncates the tree.
        """
        url = f"{self.BASE_API_URL}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        self.last_tree_truncated = False
        try:
            resp = self.session.get(url, timeout=12)
            if resp.status_code == 404:
                return [], f"Repository {owner}/{repo} not found on GitHub."
            if resp.status_code in (401, 403):
                msg = resp.json().get("message", "Rate limited or unauthorized")
                return [], f"GitHub API error ({resp.status_code}): {msg}"

            resp.raise_for_status()
            data = resp.json()
            self.last_tree_truncated = bool(data.get("truncated", False))
            tree = data.get("tree", [])

            # Keep only blobs (actual files, not trees/directories)
            files = [item["path"] for item in tree if item.get("type") == "blob"]
            return files, None
        except requests.RequestException as e:
            logger.warning("Error fetching tree for %s/%s: %s", owner, repo, e)
            return [], f"Network error fetching GitHub tree: {str(e)}"

    def filter_source_files(
        self,
        file_paths: List[str],
        ecosystem: str = "PYPI",
        extra_test_roots: Optional[List[str]] = None,
    ) -> Dict[str, List[str]]:
        """Filters paths into manifests, production source files, and resource/config files.

        Excludes tests, docs, build, and virtual environments while preserving production
        subpackages named `test`, `mock`, `sample`, etc. inside `src/main/...`.
        """
        eco = (ecosystem or "PYPI").upper()
        manifests = []
        source_files = []
        resource_files = []

        for path in file_paths:
            lower = path.replace("\\", "/").lower()

            # 1. Skip non-production directories consistently for manifests, sources, and resources
            if self.is_ignored_path(lower, extra_test_roots=extra_test_roots):
                continue

            # 2. Manifest detection
            if eco == "PYPI":
                if lower in ("requirements.txt", "setup.py", "pyproject.toml", "pipfile") or (
                    lower.startswith("requirements") and lower.endswith(".txt")
                ):
                    manifests.append(path)
                    continue
            elif eco == "MAVEN":
                if lower.endswith("pom.xml"):
                    manifests.append(path)
                    continue

            # 3. Code files
            if eco == "PYPI" and lower.endswith(".py"):
                source_files.append(path)
            elif eco == "MAVEN" and lower.endswith(".java"):
                source_files.append(path)
            elif eco == "MAVEN" and self.is_maven_resource_file(lower):
                resource_files.append(path)

        return {
            "manifests": manifests,
            "source_files": source_files,
            "resource_files": resource_files,
        }

    def get_file_content(self, owner: str, repo: str, file_path: str, branch: str = "HEAD") -> Optional[str]:
        """Fetches the raw text content of a single file in memory. Zero disk footprint."""
        url = f"{self.RAW_BASE_URL}/{owner}/{repo}/{branch}/{file_path}"
        try:
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 200:
                return resp.text
            return None
        except requests.RequestException as e:
            logger.warning("Failed to fetch %s from %s/%s: %s", file_path, owner, repo, e)
            return None
