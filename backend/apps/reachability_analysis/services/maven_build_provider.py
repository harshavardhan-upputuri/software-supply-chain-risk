"""Verified Maven build outputs for JVM reachability analysis."""

from __future__ import annotations

from .maven_resolver import MavenDependencyResolver
import shutil
import stat
import subprocess
import time
import uuid
import os
import hashlib
import json
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict


class MavenBuildError(RuntimeError):
    """Build outputs cannot be safely used for analysis."""


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(
            stream, "sha256"
        ).hexdigest()


def sha256_directory(root: Path) -> str:
    """Deterministic digest of relative paths and file contents."""

    root = Path(root)

    if not root.is_dir() or root.is_symlink():
        raise MavenBuildError(
            f"Invalid artifact directory: {root}"
        )

    records = []

    for path in sorted(root.rglob("*")):

        if path.is_symlink():
            raise MavenBuildError(
                f"Unexpected symbolic link: {path}"
            )

        if path.is_file():
            records.append({
                "path": path.relative_to(root).as_posix(),
                "sha256": sha256_file(path),
            })

    payload = json.dumps(
        records,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()


@dataclass
class MavenBuildResult:

    status: str = "UNVERIFIED"

    commit_sha: str = ""
    snapshot_checksum: str = ""

    image_digest: str = ""

    compiled_dirs: Dict[str, Path] = field(
        default_factory=dict
    )

    artifact_digests: Dict[str, str] = field(
        default_factory=dict
    )

    java_targets: Dict[str, int] = field(
        default_factory=dict
    )

    gaps: list[str] = field(default_factory=list)

    elapsed_seconds: float = 0.0

    def verify_artifacts(self) -> None:
        """Reject missing or modified compiled artifacts."""

        if not self.compiled_dirs:
            raise MavenBuildError(
                "No compiled module outputs"
            )

        if set(self.compiled_dirs) != set(
            self.artifact_digests
        ):
            raise MavenBuildError(
                "Artifact manifest does not match modules"
            )

        for pom, directory in self.compiled_dirs.items():

            directory = Path(directory)

            if not directory.is_dir():
                raise MavenBuildError(
                    f"Missing compiled output: {pom}"
                )

            if not any(directory.rglob("*.class")):
                raise MavenBuildError(
                    f"No JVM classes found: {pom}"
                )

            actual = sha256_directory(directory)
            expected = self.artifact_digests[pom]

            if actual != expected:
                raise MavenBuildError(
                    f"Compiled artifact changed: {pom}"
                )
    
def docker_host_path(path: Path) -> str:
    """Convert Windows extended paths for Docker bind mounts."""

    value = str(Path(path).resolve())

    if os.name == "nt":
        if value.startswith("\\\\?\\UNC\\"):
            value = "\\\\" + value[8:]
        elif value.startswith("\\\\?\\"):
            value = value[4:]

    return value


def run_maven_build(
    build_root: Path,
    image: str,
    timeout_seconds: int = 1200,
    *, reuse_isolated_repository: bool = False,
) -> dict:
    """Compile a disposable Maven workspace inside Docker."""

    build_root = Path(build_root).resolve()

    if not (build_root / "pom.xml").is_file():
        raise MavenBuildError("Root pom.xml not found")

    repository_dir = build_root.parent / (
        f"{build_root.name}_repository"
    )

    repository_dir.mkdir(parents=True, exist_ok=reuse_isolated_repository)
    if repository_dir.resolve() != repository_dir:
        raise MavenBuildError("Linked build repository")

    container_name = f"ssc-maven-{uuid.uuid4().hex[:12]}"

    command = [
        "docker", "run",
        "--rm",
        "--name", container_name,
        "--pull", "never",
        "--memory", "4g",
        "--cpus", "2",
        "--pids-limit", "512",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--mount",
        f"type=bind,source={docker_host_path(build_root)},target=/workspace",
        "--mount",
        f"type=bind,source={docker_host_path(repository_dir)},target=/build-repository",
        "--workdir", "/workspace",
        image,
        "mvn",
        "-B",
        "-ntp",
        "-Dmaven.repo.local=/build-repository",
        "-DskipTests",
        "-Dformatter.skip=true",
        "-Dimpsort.skip=true",
        "-Dsort.skip=true",
        "-Dstyle.color=never",
        "clean",
        "compile",
        "dependency:tree",
        "-DoutputType=text",
        "help:active-profiles",
    ]

    started = time.monotonic()

    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
        )

    except subprocess.TimeoutExpired as exc:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass

        raise MavenBuildError(
            f"Maven build timed out after {timeout_seconds}s"
        ) from exc

    except OSError as exc:
        raise MavenBuildError(
            f"Docker execution failed: {exc}"
        ) from exc

    elapsed = round(time.monotonic() - started, 3)

    if process.returncode != 0:
        raise MavenBuildError(
            f"Maven compilation failed:\n"
            f"{process.stdout[-4000:]}\n"
            f"{process.stderr[-2000:]}"
        )

    return {
        "status": "BUILD_SUCCESS",
        "elapsed_seconds": elapsed,
        "stdout": process.stdout,
        "stderr": process.stderr,
        "image": image,
        "repository_dir": repository_dir,
    }

def validate_snapshot_identity(snapshot, ws_state) -> Path:
    """Validate snapshot identity before preparing a build."""

    if not snapshot.snapshot_complete:
        raise MavenBuildError(
            "Repository snapshot is incomplete"
        )

    if not snapshot.commit_sha:
        raise MavenBuildError(
            "Missing repository commit SHA"
        )

    if not snapshot.snapshot_checksum:
        raise MavenBuildError(
            "Missing snapshot checksum"
        )

    if snapshot.commit_sha != ws_state.get("commit_sha"):
        raise MavenBuildError(
            "Snapshot commit mismatch"
        )

    if snapshot.snapshot_checksum != ws_state.get(
        "snapshot_checksum"
    ):
        raise MavenBuildError(
            "Snapshot checksum mismatch"
        )

    root_value = ws_state.get("snapshot_root")

    if not root_value:
        raise MavenBuildError(
            "Missing repository snapshot root"
        )

    root = Path(root_value).resolve()
    workspace = Path(snapshot.workspace_dir).resolve()

    if not root.is_dir():
        raise MavenBuildError(
            "Repository snapshot directory missing"
        )

    if not root.is_relative_to(workspace):
        raise MavenBuildError(
            "Snapshot root outside analysis workspace"
        )

    return root
def verify_snapshot_files(root: Path, snapshot) -> str:
    """Verify actual repository files against the original inventory."""

    root = Path(root)

    expected = {}

    for item in snapshot.file_inventory:
        rel = item["path"]

        if (
            item.get("unreadable")
            or item.get("symlink")
            or item.get("git_lfs_pointer")
            or not item.get("sha256")
        ):
            raise MavenBuildError(
                f"Incomplete snapshot input: {rel}"
            )

        if rel in expected:
            raise MavenBuildError(
                f"Duplicate inventory entry: {rel}"
            )

        expected[rel] = item

    if not expected:
        raise MavenBuildError("Empty snapshot inventory")

    checksum = hashlib.sha256()
    seen = set()

    def check_path(path):
        info = path.lstat()

        if path.is_symlink() or (
            getattr(info, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        ):
            raise MavenBuildError(
                f"Unsupported linked path: {path}"
            )

        return info

    check_path(root)

    def walk_error(exc):
        raise MavenBuildError(
            f"Snapshot traversal failed: {exc}"
        ) from exc

    for dirpath, dirnames, filenames in os.walk(
        root, onerror=walk_error
    ):
        dirnames[:] = sorted(
            d for d in dirnames if d != ".git"
        )

        for dirname in dirnames:
            check_path(Path(dirpath) / dirname)

        for filename in sorted(filenames):

            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()

            info = check_path(path)

            if not stat.S_ISREG(info.st_mode):
                raise MavenBuildError(
                    f"Unsupported file: {rel}"
                )

            if rel not in expected:
                raise MavenBuildError(
                    f"Unexpected snapshot file: {rel}"
                )

            raw = path.read_bytes()

            size = len(raw)
            digest = hashlib.sha256(raw).hexdigest()

            record = expected[rel]

            if (
                size != record["size"]
                or digest != record["sha256"]
            ):
                raise MavenBuildError(
                    f"Snapshot file modified: {rel}"
                )

            checksum.update(
                f"{rel}:{size}:{digest}\n".encode("utf-8")
            )

            seen.add(rel)

    missing = set(expected) - seen

    if missing:
        raise MavenBuildError(
            f"Missing snapshot files: {sorted(missing)[:10]}"
        )

    actual = checksum.hexdigest()

    if actual != snapshot.snapshot_checksum:
        raise MavenBuildError(
            "Repository snapshot checksum mismatch"
        )

    return actual


def prepare_build_workspace(snapshot, ws_state) -> Path:
    """Create a separate, verified copy of the repository."""

    root = validate_snapshot_identity(
        snapshot, ws_state
    )

    verify_snapshot_files(root, snapshot)

    build_root = (
        Path(snapshot.workspace_dir)
        / f"maven_build_{uuid.uuid4().hex[:12]}"
    )

    try:
        shutil.copytree(
            root,
            build_root,
            ignore=shutil.ignore_patterns(".git"),
            symlinks=True,
        )

        # Verify copied bytes independently.
        verify_snapshot_files(build_root, snapshot)

        return build_root

    except Exception:
        if build_root.exists():
            shutil.rmtree(build_root)

        raise
    
def discover_compiled_modules(
    build_root: Path,
    resolution,
) -> MavenBuildResult:
    """Collect compiled outputs for resolved Maven modules."""

    build_root = Path(build_root).resolve()
    result = MavenBuildResult()

    for module in resolution.modules:

        pom = module["source_pom"]
        packaging = module.get("packaging", "jar")

        # Aggregator modules do not produce JVM classes.
        if packaging == "pom":
            continue

        if packaging not in ("jar", "bundle", "war"):
            result.gaps.append(
                f"{pom}: Unsupported packaging {packaging}"
            )
            continue

        pom_path = (build_root / pom).resolve()

        if not pom_path.is_relative_to(build_root):
            raise MavenBuildError(
                f"Module outside build workspace: {pom}"
            )

        if not pom_path.is_file():
            result.gaps.append(
                f"{pom}: Module POM missing"
            )
            continue

        target = module.get("java_target")

        if not isinstance(target, int) or target <= 0:
            result.gaps.append(
                f"{pom}: Java target unresolved"
            )
            continue

        if pom not in resolution.module_trees:
            result.gaps.append(
                f"{pom}: Dependency tree unavailable"
            )
            continue

        output = pom_path.parent / "target" / "classes"

        if not output.is_dir():
            result.gaps.append(
                f"{pom}: Compiled output missing"
            )
            continue

        if not output.resolve().is_relative_to(build_root):
            raise MavenBuildError(
                f"Compiled output outside workspace: {pom}"
            )

        artifact_digest = sha256_directory(output)
        class_files = list(output.rglob("*.class"))

        if not class_files:
            result.gaps.append(
                f"{pom}: No compiled classes"
            )
            continue

        invalid = False

        for artifact in class_files:

            with artifact.open("rb") as stream:
                header = stream.read(8)

            if (
                len(header) != 8
                or header[:4] != bytes.fromhex("CAFEBABE")
            ):
                result.gaps.append(
                    f"{pom}: Invalid class file {artifact.name}"
                )
                invalid = True
                break

            major = int.from_bytes(header[6:8], "big")
            minor = int.from_bytes(header[4:6], "big")

            if major < 45 or major > target + 44:
                result.gaps.append(
                    f"{pom}: Incompatible class version {major}"
                )
                invalid = True
                break

            if minor == 65535:
                result.gaps.append(
                    f"{pom}: Preview bytecode unsupported"
                )
                invalid = True
                break

        if invalid:
            continue

        result.compiled_dirs[pom] = output
        result.java_targets[pom] = target
        result.artifact_digests[pom] = artifact_digest

    if result.compiled_dirs:
        result.verify_artifacts()
        result.status = (
            "PARTIAL" if result.gaps
            else "OUTPUTS_VALIDATED"
        )
    else:
        result.status = "UNVERIFIED"

    return result

def dependency_tree_signature(tree: dict) -> str:
    """Fingerprint a module's resolved dependency identities.

    Preserve dependency order because classpath ordering
    can influence class resolution.
    """

    dependencies = []

    for node in tree["nodes"]:

        dependencies.append({
            "group_id": node["group_id"],
            "artifact_id": node["artifact_id"],
            "version": node["version"],
            "dep_type": node["dep_type"],
            "classifier": node.get("classifier") or "",
            "scope": node["scope"],
        })

    payload = {
        "group_id": tree["group_id"],
        "artifact_id": tree["artifact_id"],
        "version": tree["version"],
        "dependencies": dependencies,
    }

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def verify_dependency_equivalence(
    resolution,
    build_trees: list[dict],
) -> dict[str, str]:
    """Compare resolved module dependency identities."""

    indexed = {}

    for tree in build_trees:

        coordinate = ":".join(
            tree[key]
            for key in (
                "group_id",
                "artifact_id",
                "version",
            )
        )

        if coordinate in indexed:
            raise MavenBuildError(
                f"Duplicate build dependency tree: {coordinate}"
            )

        indexed[coordinate] = tree

    verified = {}

    for module in resolution.modules:

        pom = module["source_pom"]

        if module.get("packaging") == "pom":
            continue

        coordinate = module["module"]

        expected = resolution.module_trees.get(pom)

        if expected is None:
            raise MavenBuildError(
                f"Original dependency tree missing: {pom}"
            )

        actual = indexed.get(coordinate)

        if actual is None:
            raise MavenBuildError(
                f"Build dependency tree missing: {coordinate}"
            )

        expected_hash = dependency_tree_signature(expected)
        actual_hash = dependency_tree_signature(actual)

        if expected_hash != actual_hash:
            raise MavenBuildError(
                f"Dependency tree mismatch: {pom}"
            )

        verified[pom] = actual_hash

    if not verified:
        raise MavenBuildError(
            "No module dependency trees verified"
        )

    return verified

def verify_build_dependencies(
    build_result: dict,
    resolution,
) -> dict[str, str]:
    """Validate dependency identities reported by Maven."""

    output = build_result["stdout"]

    combined = (
        output + "\n" + build_result.get("stderr", "")
    )

    gaps = MavenDependencyResolver._extract_tree_warning_gaps(
        combined
    )

    if gaps:
        raise MavenBuildError(
            f"Incomplete build dependency resolution: {gaps}"
        )

    tree_text = (
        MavenDependencyResolver
        ._extract_tree_blocks_from_stdout(output)
    )

    if not tree_text.strip():
        raise MavenBuildError(
            "No dependency tree output from Maven"
        )

    trees = (
        MavenDependencyResolver
        ._parse_dependency_tree_text(tree_text)
    )

    if not trees:
        raise MavenBuildError(
            "No parsed Maven dependency trees"
        )

    signatures = verify_dependency_equivalence(
        resolution, trees
    )

    actual_profiles = set(
        MavenDependencyResolver
        ._parse_active_profiles_output(output)
    )

    expected_profiles = set(
        resolution.active_profiles
    )

    if actual_profiles != expected_profiles:
        raise MavenBuildError(
            "Active Maven profiles differ: "
            f"expected={sorted(expected_profiles)}, "
            f"actual={sorted(actual_profiles)}"
        )

    return signatures
class BuildArtifactResolver:
    """Resolve artifacts exclusively from the build repository."""

    def __init__(self, repository_dir: Path):

        self.repository_dir = Path(repository_dir).resolve()

        if not self.repository_dir.is_dir():
            raise MavenBuildError(
                "Build Maven repository missing"
            )

        self.digests = {}

    def _locate_local_jar(
        self,
        group_id: str,
        artifact_id: str,
        version: str,
        classifier: str = "",
        dep_type: str = "jar",
    ) -> Path | None:

        if dep_type not in ("jar", "bundle"):
            return None

        values = [
            group_id,
            artifact_id,
            version,
        ]

        if classifier:
            values.append(classifier)

        for value in values:
            if (
                not value
                or "/" in value
                or "\\" in value
                or ":" in value
                or "${" in value
                or value in (".", "..")
            ):
                return None

        group_parts = group_id.split(".")

        if any(not part for part in group_parts):
            return None

        suffix = f"-{classifier}" if classifier else ""

        filename = (
            f"{artifact_id}-{version}{suffix}.jar"
        )

        candidate = (
            self.repository_dir
            / Path(*group_parts)
            / artifact_id
            / version
            / filename
        )

        resolved = candidate.resolve()

        if not resolved.is_relative_to(
            self.repository_dir
        ):
            raise MavenBuildError(
                f"Artifact outside build repository: {candidate}"
            )

        if not resolved.is_file():
            return None

        digest = sha256_file(resolved)

        previous = self.digests.get(resolved)

        if previous is not None and previous != digest:
            raise MavenBuildError(
                f"Build dependency modified: {resolved}"
            )

        self.digests[resolved] = digest

        return resolved

    def verify_artifacts(self):

        for path, expected in self.digests.items():

            if not path.is_file():
                raise MavenBuildError(
                    f"Build dependency missing: {path}"
                )

            if sha256_file(path) != expected:
                raise MavenBuildError(
                    f"Build dependency modified: {path}"
                )

PINNED_MAVEN_IMAGE = (
    "maven@sha256:"
    "3a4ab3276a087bf276f79cae96b1af04f53731bec53fb2e651aca79e4b10211e"
)


def build_verified_reactor(
    snapshot,
    ws_state,
    resolution,
    *,
    trusted_build=False,
    timeout_seconds=1200,
):

    if not trusted_build:
        raise MavenBuildError(
            "Repository build requires explicit authorization"
        )

    build_root = prepare_build_workspace(
        snapshot, ws_state
    )

    repository_dir = build_root.parent / (
        f"{build_root.name}_repository"
    )

    try:
        execution = run_maven_build(
            build_root=build_root,
            image=PINNED_MAVEN_IMAGE,
            timeout_seconds=timeout_seconds,
        )

        signatures = verify_build_dependencies(
            execution,
            resolution,
        )

        result = discover_compiled_modules(
            build_root,
            resolution,
        )

        if result.status != "OUTPUTS_VALIDATED":
            raise MavenBuildError(
                f"Incomplete compiled outputs: {result.gaps}"
            )

        if set(signatures) != set(result.compiled_dirs):
            raise MavenBuildError(
                "Verified dependency trees and modules differ"
            )

        result.commit_sha = snapshot.commit_sha
        result.snapshot_checksum = snapshot.snapshot_checksum
        result.image_digest = PINNED_MAVEN_IMAGE
        result.elapsed_seconds = execution["elapsed_seconds"]

        resolver = BuildArtifactResolver(
            execution["repository_dir"]
        )

        result.verify_artifacts()

        return result, resolver, build_root

    except Exception:
        shutil.rmtree(build_root, ignore_errors=True)
        shutil.rmtree(repository_dir, ignore_errors=True)
        raise                
