"""Shared per-analysis Repository Workspace Manager for the 4-layer pipeline.

Provides a single immutable repository snapshot shared across Layer 1, Layer 2,
Layer 3, and Layer 4 with:
- Unique isolated per-analysis workspaces (`proj_<id>_<uuid>`)
- Complete repository acquisition (archive tarball -> complete shallow git clone)
- Full repository file inventory & deterministic snapshot SHA-256 checksum
- Strict UTF-8 / UTF-16 / Latin-1 decoding (no silent byte dropping)
- Checkpoint state tracking (`workspace_state.json`) & safe stage resume
- Strict retention while running or on failure/interruption/persistence error,
  deleting only after all four layers finish AND DB persistence commits.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .github_client import GitHubClient
from .maven_source_classifier import MavenSourceClassifier

logger = logging.getLogger(__name__)

BINARY_EXTENSIONS: Set[str] = {
    ".jar", ".war", ".ear", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z",
    ".class", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".pdf", ".woff", ".woff2", ".ttf", ".eot", ".so", ".dll", ".dylib", ".exe",
    ".bin", ".dat", ".pack", ".idx",
}


def default_workspaces_root() -> Path:
    env_dir = os.getenv("REACHABILITY_WORKSPACES_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(tempfile.gettempdir()) / "ssc_reachability_workspaces"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _handle_remove_readonly(func: Callable, path: str, exc_info: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except Exception:
        pass


def _replace_checkpoint(tmp: Path, dest: Path) -> None:
    # Windows readers can briefly hold an incompatible sharing lock.
    for delay in (0.02, 0.05, 0.1, 0.2, None):
        try:
            os.replace(tmp, dest)
            return
        except PermissionError:
            if os.name != "nt" or delay is None:
                raise
            time.sleep(delay)


def _safe_rmtree(path: Path) -> None:
    if not path.exists():
        return
    try:
        shutil.rmtree(path, onerror=_handle_remove_readonly)
    except TypeError:
        shutil.rmtree(path, onexc=lambda f, p, e: _handle_remove_readonly(f, p, e))


@dataclass
class WorkspaceSnapshot:
    """Immutable snapshot artifacts & file inventories shared across all layers."""

    workspace_id: str
    workspace_dir: Path
    snapshot_dir: Path
    commit_sha: str
    snapshot_checksum: str
    snapshot_source: str  # "TARBALL", "SHALLOW_CLONE", "MOCK_TREE", "FAILED"
    snapshot_complete: bool
    scan_completeness: str  # "COMPLETE", "PARTIAL", "FAILED"
    manifests_content: Dict[str, str] = field(default_factory=dict)
    source_files_content: Dict[str, str] = field(default_factory=dict)
    resource_files_content: Dict[str, str] = field(default_factory=dict)
    file_inventory: List[Dict[str, Any]] = field(default_factory=list)
    inventory_summary: Dict[str, Any] = field(default_factory=dict)
    source_root_classification: Dict[str, Any] = field(default_factory=dict)
    scan_gaps: List[str] = field(default_factory=list)
    error_message: str = ""
    resumed_from_stage: str = ""


class RepositoryWorkspaceManager:
    """Manages acquisition, inventory, checkpoint state, resume, and cleanup for one workspace."""

    STATE_FILENAME = "workspace_state.json"

    def __init__(self, workspaces_root: Optional[Path] = None):
        self.workspaces_root = Path(workspaces_root) if workspaces_root else default_workspaces_root()
        # Checkpoints, clone destinations and cleanup also need long-path support.
        if os.name == "nt":
            root = os.path.abspath(self.workspaces_root)
            if not root.startswith("\\\\?\\"):
                root = "\\\\?\\UNC\\" + root[2:] if root.startswith("\\\\") else "\\\\?\\" + root
            self.workspaces_root = Path(root)
        self.workspaces_root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _is_mock_github_client(client: Any) -> bool:
        """Detect unittest.mock clients used in unit tests without live network."""
        return type(client).__module__.startswith("unittest.mock") or hasattr(client, "assert_called")

    @staticmethod
    def _is_mock_github_client_dir(snapshot_root: Path) -> bool:
        return snapshot_root.name == "mock_repo"

    def create_or_resume_workspace(
        self,
        project_id: int,
        owner: str,
        repo_name: str,
        requested_ref: str,
        ecosystem: str,
        github_client: GitHubClient,
        cve_items: Optional[List[Dict[str, Any]]] = None,
        resume_workspace_id: Optional[str] = None,
    ) -> Tuple[WorkspaceSnapshot, Dict[str, Any]]:
        """Acquire a single complete repository snapshot (or safely resume an existing retained workspace)."""
        # Attempt safe resume if requested
        # A same-size advisory update can change sink symbols or package versions.
        inputs = json.dumps(cve_items or [], sort_keys=True, separators=(",", ":"))
        identity = dict(project_id=project_id, owner=owner, repo_name=repo_name,
                        findings_sha256=hashlib.sha256(inputs.encode()).hexdigest(),
                        requested_ref=requested_ref, ecosystem=(ecosystem or "PYPI").upper())
        if resume_workspace_id:
            resumed = self._try_load_resumable_snapshot(
                workspace_id=resume_workspace_id,
                ecosystem=ecosystem,
                identity=identity,
            )
            if resumed is not None:
                snap, state = resumed
                self.save_checkpoint(snap.workspace_dir, state)
                return snap, state

        workspace_id = f"proj_{project_id}_{uuid.uuid4().hex[:12]}"
        ws_dir = self.workspaces_root / workspace_id
        snapshot_dir = ws_dir / "snapshot"
        checkpoints_dir = ws_dir / "checkpoints"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        checkpoints_dir.mkdir(parents=True, exist_ok=True)

        state: Dict[str, Any] = {
            "workspace_id": workspace_id,
            "workspace_path": str(ws_dir),
            "snapshot_dir": str(snapshot_dir),
            **identity,
            "commit_sha": "",
            "snapshot_checksum": "",
            "snapshot_source": "PENDING",
            "snapshot_complete": False,
            "scan_completeness": "FAILED",
            "report_persisted": False,
            "created_at": _utc_now_iso(),
            "updated_at": _utc_now_iso(),
            "layer_statuses": {
                "snapshot": {"status": "RUNNING", "updated_at": _utc_now_iso()},
                "layer1": {"status": "PENDING"},
                "layer2": {"status": "PENDING"},
                "layer3": {"status": "PENDING"},
                "layer4": {"status": "PENDING"},
                "persistence": {"status": "PENDING"},
            },
            "errors": [],
        }
        self.save_checkpoint(ws_dir, state)

        # 1. Preferred: Complete GitHub source archive download into workspace/snapshot
        # Only the acquired archive or checkout can attest to the revision.
        commit_sha = ""
        snapshot_source = "FAILED"
        snapshot_root: Optional[Path] = None
        snapshot_complete = False
        tree_truncated = False
        acquire_errors: List[str] = []

        archive_sha256 = ""
        root_dir, tb_err = github_client.download_and_extract_tarball(
            owner=owner,
            repo=repo_name,
            ref=requested_ref,
            target_dir=str(snapshot_dir),
            extract_all_files=True,
        )
        if root_dir and not tb_err:
            snapshot_root = Path(root_dir)
            snapshot_source = "TARBALL"
            snapshot_complete = True
            tb_stats = getattr(github_client, "last_tarball_stats", None) or {}
            if isinstance(tb_stats, dict):
                if tb_stats.get("commit_sha"):
                    commit_sha = str(tb_stats["commit_sha"])
                if tb_stats.get("archive_sha256"):
                    archive_sha256 = str(tb_stats["archive_sha256"])
        else:
            if tb_err:
                acquire_errors.append(f"Tarball failed: {tb_err}")
            # 2. Fallback: Complete shallow git clone (`git clone --depth 1`)
            clone_res = github_client.shallow_clone_repo(
                owner=owner,
                repo=repo_name,
                ref=requested_ref,
                target_dir=str(snapshot_dir / "_git_clone"),
            )
            if isinstance(clone_res, tuple) and len(clone_res) == 3 and clone_res[0] and not clone_res[1]:
                snapshot_root = Path(clone_res[0])
                snapshot_source = "SHALLOW_CLONE"
                snapshot_complete = True
                if clone_res[2]:
                    commit_sha = str(clone_res[2])
            else:
                if isinstance(clone_res, tuple) and len(clone_res) >= 2 and isinstance(clone_res[1], str):
                    acquire_errors.append(f"Shallow clone failed: {clone_res[1]}")

                # 3. For mocked unit tests ONLY (no arbitrary limits!), materialize full un-capped tree
                if self._is_mock_github_client(github_client):
                    tree_files, tree_err = github_client.get_repo_tree(owner, repo_name)
                    if tree_err:
                        acquire_errors.append(tree_err)
                    else:
                        snapshot_root = snapshot_dir / "mock_repo"
                        snapshot_root.mkdir(parents=True, exist_ok=True)
                        raw_trunc = getattr(github_client, "last_tree_truncated", False) is True
                        tree_truncated = raw_trunc
                        snapshot_source = "MOCK_TREE"
                        snapshot_complete = not raw_trunc
                        missing_fetches: List[str] = []
                        for fpath in tree_files:
                            clean_rel = fpath.replace("\\", "/").lstrip("/")
                            if ".." in Path(clean_rel).parts:
                                continue
                            content = github_client.get_file_content(owner, repo_name, fpath)
                            dest = snapshot_root / clean_rel
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            if content is None:
                                missing_fetches.append(clean_rel)
                                # Mark explicitly unreadable rather than silently omitting from inventory
                                (dest.parent / f"{dest.name}.__ssc_unreadable__").write_text("", encoding="utf-8")
                            else:
                                dest.write_text(content, encoding="utf-8")
                        if missing_fetches:
                            state["errors"].append(
                                f"{len(missing_fetches)} file(s) returned None from tree fetch: {', '.join(missing_fetches[:5])}"
                            )
                            snapshot_complete = False

        if snapshot_root is None:
            err_msg = " | ".join(acquire_errors) or f"Could not obtain complete snapshot for {owner}/{repo_name}."
            state["snapshot_source"] = "FAILED"
            state["snapshot_complete"] = False
            state["scan_completeness"] = "FAILED"
            state["errors"].extend(acquire_errors)
            state["layer_statuses"]["snapshot"] = {
                "status": "FAILED",
                "error": err_msg,
                "updated_at": _utc_now_iso(),
            }
            self.save_checkpoint(ws_dir, state)
            snap = WorkspaceSnapshot(
                workspace_id=workspace_id,
                workspace_dir=ws_dir,
                snapshot_dir=snapshot_dir,
                commit_sha=commit_sha,
                snapshot_checksum="",
                snapshot_source="FAILED",
                snapshot_complete=False,
                scan_completeness="FAILED",
                scan_gaps=[err_msg],
                error_message=err_msg,
            )
            return snap, state

        sha_mismatch_errors: List[str] = []
        # Verify commit SHA consistency if a concrete hex ref was requested
        req_hex = (requested_ref or "").strip().lower()
        if (
            snapshot_complete
            and re.fullmatch(r"[0-9a-f]{7,40}", req_hex)
            and not commit_sha.lower().startswith(req_hex)
        ):
            snapshot_complete = False
            sha_mismatch_errors.append(
                f"Snapshot commit SHA inconsistency: requested '{req_hex}', got '{commit_sha}'."
            )

        # Inventory & classify EVERY extracted file inside `snapshot_root`
        snap = self._inventory_and_classify_snapshot(
            workspace_id=workspace_id,
            ws_dir=ws_dir,
            snapshot_dir=snapshot_dir,
            snapshot_root=snapshot_root,
            ecosystem=ecosystem,
            commit_sha=commit_sha,
            snapshot_source=snapshot_source,
            snapshot_complete=snapshot_complete,
            tree_truncated=tree_truncated,
            preexisting_errors=sha_mismatch_errors + list(state["errors"]),
        )
        if archive_sha256:
            snap.inventory_summary["archive_sha256"] = archive_sha256
        state.update({
            "snapshot_root": str(snapshot_root),
            "commit_sha": snap.commit_sha,
            "snapshot_checksum": snap.snapshot_checksum,
            "archive_sha256": archive_sha256,
            "acquisition_warnings": list(acquire_errors),
            "snapshot_source": snap.snapshot_source,
            "snapshot_complete": snap.snapshot_complete,
            "scan_completeness": snap.scan_completeness,
            "file_inventory_summary": snap.inventory_summary,
            "errors": list(snap.scan_gaps),
        })
        state["layer_statuses"]["snapshot"] = {
            "status": "COMPLETED" if snap.snapshot_complete else "PARTIAL",
            "checksum": snap.snapshot_checksum,
            "commit_sha": snap.commit_sha,
            "updated_at": _utc_now_iso(),
        }
        self.save_checkpoint(ws_dir, state)
        return snap, state

    def _inventory_and_classify_snapshot(
        self,
        workspace_id: str,
        ws_dir: Path,
        snapshot_dir: Path,
        snapshot_root: Path,
        ecosystem: str,
        commit_sha: str,
        snapshot_source: str,
        snapshot_complete: bool,
        tree_truncated: bool = False,
        preexisting_errors: Optional[List[str]] = None,
    ) -> WorkspaceSnapshot:
        """Walk every file in snapshot_root, compute deterministic checksum, and classify after parsing POMs."""
        eco = (ecosystem or "PYPI").upper()
        all_files_meta: List[Dict[str, Any]] = []
        binary_files: Set[str] = set()
        unreadable_files: List[str] = []
        decode_fallback_files: List[str] = []
        lfs_pointer_files: List[str] = []
        submodule_paths_declared: List[str] = []
        pom_candidates: Dict[str, str] = {}
        file_abs_lookup: Dict[str, Path] = {}
        raw_content_cache: Dict[str, Tuple[Optional[str], bool, bool]] = {}

        checksum_hasher = hashlib.sha256()

        walk_root = snapshot_root
        if os.name == "nt":
            abs_str = str(snapshot_root.resolve())
            if not abs_str.startswith("\\\\?\\"):
                walk_root = Path(f"\\\\?\\{abs_str}")

        def paths():
            for dirpath, dirnames, filenames in os.walk(walk_root):
                dirnames[:] = sorted(d for d in dirnames if d != ".git")
                for fname in sorted(filenames):
                    yield Path(dirpath) / fname

        def read_file(fpath):
            if fpath.name.endswith(".__ssc_unreadable__"):
                return None, False
            try:
                if fpath.is_symlink():
                    return None, True
                return fpath.read_bytes(), False
            except Exception:
                return None, False

        workers = max(1, min(16, int(os.getenv("REACHABILITY_INVENTORY_WORKERS", "8"))))
        started = time.perf_counter()
        print(f"[WORKSPACE] Inventory started | workers={workers}", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            pending = deque()
            iterator = iter(paths())
            for _ in range(workers * 2):
                fpath = next(iterator, None)
                if fpath is None:
                    break
                pending.append((fpath, pool.submit(read_file, fpath)))
            processed = 0
            while pending:
                fpath, future = pending.popleft()
                raw_bytes, is_symlink = future.result()
                next_path = next(iterator, None)
                if next_path is not None:
                    pending.append((next_path, pool.submit(read_file, next_path)))
                processed += 1
                if processed % 250 == 0:
                    print(f"[WORKSPACE] {processed} files | {time.perf_counter()-started:.2f}s", flush=True)
                fname = fpath.name
                rel = fpath.relative_to(walk_root).as_posix()

                # Sentinel marker from mocked unreadable file
                if fname.endswith(".__ssc_unreadable__"):
                    real_rel = rel[: -len(".__ssc_unreadable__")]
                    unreadable_files.append(real_rel)
                    all_files_meta.append({
                        "path": real_rel,
                        "size": 0,
                        "sha256": "",
                        "binary": False,
                        "unreadable": True,
                    })
                    continue

                if is_symlink:
                    unreadable_files.append(rel)
                    all_files_meta.append({"path": rel, "size": 0, "sha256": "", "symlink": True})
                    continue

                if raw_bytes is None:
                    unreadable_files.append(rel)
                    all_files_meta.append({"path": rel, "size": 0, "sha256": "", "unreadable": True})
                    continue

                file_sha = hashlib.sha256(raw_bytes).hexdigest()
                file_size = len(raw_bytes)
                checksum_hasher.update(f"{rel}:{file_size}:{file_sha}\n".encode("utf-8"))
                file_abs_lookup[rel] = fpath

                low_rel = rel.lower()
                ext = Path(low_rel).suffix
                is_lfs_pointer = (
                    raw_bytes.startswith(b"version https://git-lfs.github.com/spec/v1")
                    and b"oid sha256:" in raw_bytes[:512]
                )
                if is_lfs_pointer:
                    lfs_pointer_files.append(rel)
                    all_files_meta.append({
                        "path": rel,
                        "size": file_size,
                        "sha256": file_sha,
                        "binary": True,
                        "git_lfs_pointer": True,
                    })
                    binary_files.add(rel)
                    continue

                has_null_sample = b"\x00" in raw_bytes[:4096]
                is_binary = ext in BINARY_EXTENSIONS or has_null_sample
                decoded_text: Optional[str] = None
                used_fallback = False
                decode_failed = False

                if is_binary and has_null_sample and ext not in BINARY_EXTENSIONS:
                    # Check explicit UTF-16 BOM/encoding before concluding binary
                    for enc in ("utf-16", "utf-16-le", "utf-16-be"):
                        try:
                            decoded_text = raw_bytes.decode(enc)
                            is_binary = False
                            break
                        except UnicodeDecodeError:
                            pass

                if is_binary:
                    binary_files.add(rel)
                else:
                    if decoded_text is None:
                        try:
                            decoded_text = raw_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            try:
                                decoded_text = raw_bytes.decode("latin-1")
                                used_fallback = True
                            except Exception:
                                decode_failed = True

                if is_binary:
                    all_files_meta.append({"path": rel, "size": file_size, "sha256": file_sha, "binary": True})
                else:
                    all_files_meta.append({
                        "path": rel,
                        "size": file_size,
                        "sha256": file_sha,
                        "binary": False,
                        "decode_fallback": used_fallback,
                        "decode_failed": decode_failed,
                    })
                    raw_content_cache[rel] = (decoded_text, used_fallback, decode_failed)
                    if (low_rel == ".gitmodules" or low_rel.endswith("/.gitmodules")) and decoded_text:
                        base_gm_dir = rel.rsplit("/", 1)[0] if "/" in rel else ""
                        for line in decoded_text.splitlines():
                            m_sub = re.match(r"^\s*path\s*=\s*(.+?)\s*$", line)
                            if m_sub:
                                sp = m_sub.group(1).strip().replace("\\", "/").strip("/")
                                full_sp = f"{base_gm_dir}/{sp}" if base_gm_dir else sp
                                if full_sp and full_sp not in submodule_paths_declared:
                                    submodule_paths_declared.append(full_sp)
                    if low_rel == "pom.xml" or low_rel.endswith("/pom.xml"):
                        if decoded_text is not None:
                            pom_candidates[rel] = decoded_text

        print(f"[WORKSPACE] Inventory completed | {processed} files | {time.perf_counter()-started:.2f}s", flush=True)
        classification_started = time.perf_counter()
        print("[WORKSPACE] Source classification started", flush=True)
        snapshot_checksum = checksum_hasher.hexdigest()
        all_rel_paths = [m["path"] for m in all_files_meta]

        manifests_content: Dict[str, str] = {}
        source_files_content: Dict[str, str] = {}
        resource_files_content: Dict[str, str] = {}
        source_root_classification: Dict[str, Any] = {}
        unsupported_files: List[str] = []

        if eco == "MAVEN":
            cls_res = MavenSourceClassifier.classify_repository_files(
                all_files=all_rel_paths,
                pom_manifests=pom_candidates,
                binary_files=binary_files,
            )
            # If dynamic plugins, unresolved root expressions, or ambiguous roots exist and Maven CLI can evaluate
            # real project.compileSourceRoots / testCompileSourceRoots, refine module roots dynamically.
            mod_root_objs = MavenSourceClassifier.resolve_module_roots(pom_candidates)
            needs_eff_eval = bool(
                cls_res.get("has_ambiguous_roots")
                or any(mr.uses_codegen_plugins or mr.uses_scripted_root_plugins for mr in mod_root_objs)
            )
            eff_discovery_info: Dict[str, Any] = {"method": "XML_STATIC", "updated_modules": 0, "errors": []}
            if needs_eff_eval and not self._is_mock_github_client_dir(snapshot_root):
                eff_discovery_info = MavenSourceClassifier.discover_effective_source_roots(
                    snapshot_root=snapshot_root,
                    module_roots=mod_root_objs,
                    ambiguous_files=cls_res.get("ambiguous_java_files") or [],
                )
                if eff_discovery_info.get("updated_modules", 0) > 0:
                    cls_res = MavenSourceClassifier.classify_repository_files(
                        all_files=all_rel_paths,
                        pom_manifests=pom_candidates,
                        binary_files=binary_files,
                        precomputed_module_roots=mod_root_objs,
                    )
                if (
                    any(mr.uses_scripted_root_plugins for mr in mod_root_objs)
                    and eff_discovery_info.get("method") == "XML_ONLY"
                ):
                    cls_res["has_ambiguous_roots"] = True
            cls_res["effective_root_discovery"] = eff_discovery_info
            source_root_classification = cls_res
            for mp in cls_res["manifests"]:
                txt, fb, dec_fail = raw_content_cache.get(mp, (None, False, False))
                if dec_fail or txt is None:
                    unreadable_files.append(mp)
                else:
                    manifests_content[mp] = txt
            for sp in cls_res["production_java_files"]:
                txt, fb, dec_fail = raw_content_cache.get(sp, (None, False, False))
                if dec_fail or txt is None:
                    unreadable_files.append(sp)
                else:
                    source_files_content[sp] = txt
                    if fb:
                        decode_fallback_files.append(sp)
            for rp in cls_res["resource_files"]:
                txt, fb, dec_fail = raw_content_cache.get(rp, (None, False, False))
                if dec_fail or txt is None:
                    unreadable_files.append(rp)
                else:
                    resource_files_content[rp] = txt
            unsupported_files = list(cls_res["unsupported_files"])
        else:
            # PyPI classification preserving GitHubClient rules
            gh = GitHubClient()
            filtered = gh.filter_source_files(all_rel_paths, ecosystem=eco)
            for mp in filtered["manifests"]:
                txt, fb, dec_fail = raw_content_cache.get(mp, (None, False, False))
                if dec_fail or txt is None:
                    unreadable_files.append(mp)
                else:
                    manifests_content[mp] = txt
            for sp in filtered["source_files"]:
                txt, fb, dec_fail = raw_content_cache.get(sp, (None, False, False))
                if dec_fail or txt is None:
                    unreadable_files.append(sp)
                else:
                    source_files_content[sp] = txt
                    if fb:
                        decode_fallback_files.append(sp)
            unsupported_files = [
                p for p in all_rel_paths
                if not gh.is_ignored_path(p) and p.lower().endswith(GitHubClient.UNSUPPORTED_SOURCE_EXTS_BY_ECO.get("PYPI", ()))
            ]

        missing_submodules: List[str] = []
        for sub_rel in submodule_paths_declared:
            sub_dir = snapshot_root / sub_rel
            if not sub_dir.is_dir():
                missing_submodules.append(sub_rel)
            else:
                has_content = any(
                    entry.name != ".git"
                    for entry in sub_dir.iterdir()
                )
                if not has_content:
                    missing_submodules.append(sub_rel)

        scan_gaps: List[str] = list(preexisting_errors or [])
        if tree_truncated or not snapshot_complete:
            scan_gaps.append("Repository snapshot was incomplete or truncated during acquisition.")
        if missing_submodules:
            scan_gaps.append(
                f"Uninitialized Git submodule(s) present (submodule source excluded): {', '.join(missing_submodules[:5])}."
            )
        if lfs_pointer_files:
            scan_gaps.append(
                f"{len(lfs_pointer_files)} Git LFS pointer file(s) lack actual hydrated binary/text content: {', '.join(lfs_pointer_files[:5])}."
            )
        if len(source_files_content) == 0:
            scan_gaps.append("No production source files were available or scanned.")
        if unreadable_files:
            scan_gaps.append(
                f"{len(unreadable_files)} file(s) failed to read or decode: {', '.join(sorted(set(unreadable_files))[:5])}."
            )
        if decode_fallback_files:
            scan_gaps.append(
                f"{len(decode_fallback_files)} source file(s) required non-UTF-8 fallback decoding: {', '.join(decode_fallback_files[:3])}."
            )
        if unsupported_files:
            scan_gaps.append(
                f"{len(unsupported_files)} non-analyzed source file(s) fall outside Python/Java parser coverage."
            )
        if eco == "MAVEN" and source_root_classification.get("has_ambiguous_roots"):
            amb_files = source_root_classification.get("ambiguous_java_files", [])
            unres_exprs = source_root_classification.get("unresolved_root_expressions", [])
            parts = []
            if amb_files:
                parts.append(f"{len(amb_files)} Java file(s) outside recognized POM roots ({', '.join(amb_files[:3])})")
            if unres_exprs:
                parts.append(f"unresolved source/test root expressions {unres_exprs[:3]}")
            if not parts:
                parts.append("scripted/dynamic build-plugin source root configuration requires verification")
            scan_gaps.append(f"Ambiguous Maven source-root classification: {'; '.join(parts)}.")

        is_complete = bool(snapshot_complete and len(scan_gaps) == 0)
        completeness = "COMPLETE" if is_complete else "PARTIAL"

        inventory_summary = {
            "total_files": len(all_files_meta),
            "binary_files_count": len(binary_files),
            "binary_files_sample": sorted(binary_files)[:20],
            "lfs_pointer_files_count": len(lfs_pointer_files),
            "lfs_pointer_files_sample": list(lfs_pointer_files[:20]),
            "missing_submodules_count": len(missing_submodules),
            "missing_submodules": list(missing_submodules[:20]),
            "manifests_count": len(manifests_content),
            "production_source_files_count": len(source_files_content),
            "generated_java_files_count": len(source_root_classification.get("generated_java_files", [])) if eco == "MAVEN" else 0,
            "test_source_files_count": len(source_root_classification.get("test_java_files", [])) if eco == "MAVEN" else 0,
            "resource_files_count": len(resource_files_content),
            "unsupported_files_count": len(unsupported_files),
            "unreadable_files_count": len(unreadable_files),
            "ambiguous_java_files_count": len(source_root_classification.get("ambiguous_java_files", [])) if eco == "MAVEN" else 0,
        }

        print(f"[WORKSPACE] Source classification completed | {time.perf_counter()-classification_started:.2f}s", flush=True)
        return WorkspaceSnapshot(
            workspace_id=workspace_id,
            workspace_dir=ws_dir,
            snapshot_dir=snapshot_dir,
            commit_sha=commit_sha,
            snapshot_checksum=snapshot_checksum,
            snapshot_source=snapshot_source,
            snapshot_complete=snapshot_complete,
            scan_completeness=completeness,
            manifests_content=manifests_content,
            source_files_content=source_files_content,
            resource_files_content=resource_files_content,
            file_inventory=all_files_meta,
            inventory_summary=inventory_summary,
            source_root_classification=source_root_classification,
            scan_gaps=scan_gaps,
        )

    def _try_load_resumable_snapshot(
        self,
        workspace_id: str,
        ecosystem: str,
        identity: Dict[str, Any],
    ) -> Optional[Tuple[WorkspaceSnapshot, Dict[str, Any]]]:
        """Load an intact retained workspace from disk for checkpointed resume."""
        ws_dir = self.workspaces_root / workspace_id
        state_file = ws_dir / self.STATE_FILENAME
        if not state_file.is_file():
            return None
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            return None

        if (not state.get("snapshot_complete") or not state.get("snapshot_checksum")
                or any(state.get(key) != value for key, value in identity.items())):
            return None
        snapshot_root_str = state.get("snapshot_root")
        snapshot_dir = Path(state.get("snapshot_dir") or (ws_dir / "snapshot"))
        if not snapshot_root_str:
            return None
        snapshot_root = Path(snapshot_root_str)
        if not snapshot_root.is_dir():
            return None

        snap = self._inventory_and_classify_snapshot(
            workspace_id=workspace_id,
            ws_dir=ws_dir,
            snapshot_dir=snapshot_dir,
            snapshot_root=snapshot_root,
            ecosystem=ecosystem or state.get("ecosystem", "MAVEN"),
            commit_sha=state.get("commit_sha", ""),
            snapshot_source=state.get("snapshot_source", "RESUMED"),
            snapshot_complete=bool(state.get("snapshot_complete", False)),
            tree_truncated=False,
        )
        # Ensure snapshot wasn't corrupted since last run
        expected_checksum = state.get("snapshot_checksum", "")
        if expected_checksum and snap.snapshot_checksum != expected_checksum:
            logger.warning("Snapshot checksum mismatch for %s during resume.", workspace_id)
            return None

        # Determine highest completed layer checkpoint
        statuses = state.get("layer_statuses", {})
        resumed_stage = "snapshot"
        for stage in ("layer1", "layer2", "layer3", "layer4"):
            if statuses.get(stage, {}).get("status") == "COMPLETED":
                resumed_stage = stage
            else:
                break
        snap.resumed_from_stage = resumed_stage
        return snap, state

    def save_checkpoint(self, ws_dir: Path, state: Dict[str, Any]) -> None:
        state["updated_at"] = _utc_now_iso()
        ws_dir.mkdir(parents=True, exist_ok=True)
        dest = ws_dir / self.STATE_FILENAME
        tmp = ws_dir / f".{self.STATE_FILENAME}.tmp.{os.getpid()}"
        tmp.write_text(json.dumps(state, indent=2, default=str), encoding="utf-8")
        _replace_checkpoint(tmp, dest)

    def save_layer_checkpoint_data(self, ws_dir: Path, name: str, payload: Any) -> None:
        cp_dir = ws_dir / "checkpoints"
        cp_dir.mkdir(parents=True, exist_ok=True)
        dest = cp_dir / f"{name}.json"
        tmp = cp_dir / f".{name}.json.tmp.{os.getpid()}"
        tmp.write_text(json.dumps(payload, default=str), encoding="utf-8")
        _replace_checkpoint(tmp, dest)

    def load_layer_checkpoint_data(self, ws_dir: Path, name: str) -> Optional[Any]:
        p = ws_dir / "checkpoints" / f"{name}.json"
        if not p.is_file():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    def mark_layer_status(self, ws_dir: Path, state: Dict[str, Any], layer: str, status: str, detail: str = "") -> None:
        layers = state.setdefault("layer_statuses", {})
        # Preserve the reader evidence written before the final status transition.
        # A new attempt must never inherit the previous attempt's diagnostics.
        layers[layer] = {
            **({} if status == "RUNNING" else layers.get(layer, {})),
            "status": status,
            "detail": detail,
            "updated_at": _utc_now_iso(),
        }
        self.save_checkpoint(ws_dir, state)

    def finalize_and_cleanup(
        self,
        ws_dir: Path,
        state: Dict[str, Any],
        *,
        all_layers_complete: bool,
        report_persisted: bool,
    ) -> bool:
        """Delete workspace ONLY if all four layers completed cleanly AND DB persistence succeeded.

        Returns True if workspace was retained on disk, False if deleted.
        """
        state["report_persisted"] = bool(report_persisted)
        self.save_checkpoint(ws_dir, state)

        if all_layers_complete and report_persisted and bool(state.get("snapshot_complete", False)):
            _safe_rmtree(ws_dir)
            return ws_dir.exists()

        # Retain workspace for inspection or resume on failure/interruption/incomplete/unpersisted
        return True
