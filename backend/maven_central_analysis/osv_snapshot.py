"""Read-only index over an offline OSV Maven ZIP dump (e.g., Maven/all.zip).

Keeps the exact OSV JSON document schema so Phase 1 scanning and Phase 5
advisory reference extraction run deterministically with zero OSV HTTP calls.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

from apps.vulnerability_analysis.services import mapper


class OsvSnapshot:
    """Lazy, SHA-256-pinned lookup index over an OSV advisory ZIP archive."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(f"OSV snapshot not found: {self.path}")
        with self.path.open("rb") as stream:
            self.sha256 = hashlib.file_digest(stream, "sha256").hexdigest()

        self._by_package: dict[str, list[str]] = defaultdict(list)
        self._by_id: dict[str, str] = {}
        self._doc_cache: dict[str, dict] = {}
        self._query_cache: dict[tuple[str, str], list[dict]] = {}
        self.advisory_count = 0
        self._archive: ZipFile = ZipFile(self.path)

        for entry_name in self._archive.namelist():
            if not entry_name.endswith(".json") or entry_name.endswith("/"):
                continue
            doc = json.loads(self._archive.read(entry_name))
            doc_id = doc.get("id")
            if not doc_id:
                continue
            self.advisory_count += 1
            self._by_id.setdefault(doc_id, entry_name)
            for alias in doc.get("aliases") or []:
                if isinstance(alias, str) and alias:
                    self._by_id.setdefault(alias, entry_name)
            seen_pkgs: set[str] = set()
            for aff in doc.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") == "Maven" and pkg.get("name"):
                    pkg_name = pkg["name"]
                    if pkg_name not in seen_pkgs:
                        seen_pkgs.add(pkg_name)
                        self._by_package[pkg_name].append(entry_name)

    def close(self) -> None:
        if getattr(self, "_archive", None) is not None:
            self._archive.close()
            self._archive = None

    def _read_entry(self, entry_name: str, archive: ZipFile | None = None) -> dict:
        if entry_name in self._doc_cache:
            return self._doc_cache[entry_name]
        zf = archive if archive is not None else self._archive
        if zf is not None:
            doc = json.loads(zf.read(entry_name))
        else:
            with ZipFile(self.path) as reopened:
                doc = json.loads(reopened.read(entry_name))
        self._doc_cache[entry_name] = doc
        return doc

    def metadata(self) -> dict:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "advisory_count": self.advisory_count,
        }

    def query_package(self, package_name: str, version: str) -> list[dict]:
        """Return non-withdrawn OSV docs affecting Maven package_name@version."""
        cache_key = (package_name, version)
        cached = self._query_cache.get(cache_key)
        if cached is not None:
            return cached
        entries = self._by_package.get(package_name, ())
        if not entries:
            self._query_cache[cache_key] = []
            return []
        matches: list[dict] = []
        for entry_name in entries:
            doc = self._read_entry(entry_name)
            if doc.get("withdrawn"):
                continue
            if mapper.check_osv_affected_version([doc], package_name, version) == "AFFECTED":
                matches.append(doc)
        self._query_cache[cache_key] = matches
        return matches

    def get_advisory(self, advisory_id: str) -> dict | None:
        entry_name = self._by_id.get(advisory_id)
        if not entry_name:
            return None
        return self._read_entry(entry_name)

    def get_osv_info(self, advisory_id: str):
        """Return (commits, pulls, affected_maven_pkgs, osv_docs, errors) from snapshot."""
        visited: set[str] = set()
        seen_doc_ids: set[str] = set()
        queue = [advisory_id]
        commits, pulls = [], []
        seen_commits, seen_pulls = set(), set()
        affected_pkgs: set[str] = set()
        docs: list[dict] = []
        errors: list[str] = []

        while queue:
            key = queue.pop(0)
            if key in visited:
                continue
            visited.add(key)
            doc = self.get_advisory(key)
            if doc is None:
                if not (key != advisory_id and docs):
                    errors.append(f"OSV snapshot missing {key}")
                continue
            doc_id = doc.get("id")
            if doc_id and doc_id in seen_doc_ids:
                continue
            if doc_id:
                seen_doc_ids.add(doc_id)
            docs.append(doc)
            for aff in doc.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") == "Maven" and pkg.get("name"):
                    affected_pkgs.add(pkg["name"])
            for ref in doc.get("references") or []:
                url = (ref.get("url") or "").strip()
                rtype = (ref.get("type") or "UNKNOWN").upper()
                m = mapper.GH_COMMIT_RE.match(url)
                if m:
                    repo, sha = m.group(1), m.group(2)
                    if (repo, sha) not in seen_commits:
                        seen_commits.add((repo, sha))
                        commits.append((repo, sha, url, rtype))
                    continue
                mp = mapper.GH_PR_RE.match(url)
                if mp:
                    repo, pr_num = mp.group(1), mp.group(2)
                    if (repo, pr_num) not in seen_pulls:
                        seen_pulls.add((repo, pr_num))
                        pulls.append((repo, pr_num, url, rtype))
            for alias in doc.get("aliases") or []:
                if re.fullmatch(r"GHSA-[\w-]+|CVE-\d{4}-\d+", alias) and alias not in visited:
                    queue.append(alias)
        return commits, pulls, affected_pkgs, docs, errors


_CACHE: dict[Path, OsvSnapshot] = {}


def load_snapshot(path: str | Path | None) -> OsvSnapshot | None:
    if not path:
        return None
    resolved = Path(path).resolve()
    if resolved not in _CACHE:
        _CACHE[resolved] = OsvSnapshot(resolved)
    return _CACHE[resolved]
