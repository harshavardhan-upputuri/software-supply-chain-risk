"""Bind one trusted operator build to one imported Maven revision."""
import hashlib
import json
import re

from .profile import REVISION_ALIASES, TARGET


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_directory(repository, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid revision")
    # Keep Windows paths short even for deeply nested anonymous classes.
    key = hashlib.sha256(f"{repository.lower()}@{revision}".encode()).hexdigest()
    return TARGET / "builds" / key[:24]


def fingerprint(status):
    fields = ("identity", "scope", "module", "classes_sha256", "jars")
    payload = json.dumps({key: status[key] for key in fields}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def bundle_directory(key):
    # The fingerprint includes repository, commit, module and all artifact hashes.
    return TARGET / "builds" / ("b-" + key[:24])


def resolve_refs(repository, refs):
    if not refs or any(not ref.startswith("GITHUB_MANIFEST:") or ref == "GITHUB_MANIFEST:" for ref in refs):
        return None, "REVISION_MISSING"
    if len(refs) != 1:
        return None, "REVISION_AMBIGUOUS"
    ref = refs.pop().split(":", 1)[1]
    ref = REVISION_ALIASES.get((repository.lower(), ref), ref)
    if not re.fullmatch("[0-9a-f]{40}", ref):
        return None, "REVISION_MISMATCH"
    return ref, None


def imported_revision(project):
    return resolve_refs(project.project_name, set(project.packages.values_list("relation_provenance", flat=True)))


def classes_digest(directory):
    digest = hashlib.sha256()
    files = sorted(directory.rglob("*.class"))
    if not files:
        raise ValueError("No compiled consumer classes")
    for path in files:
        digest.update(path.relative_to(directory).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def match(project, identity, package=None, version=None):
    """Validate a single snapshot of all imported package rows before analysis."""
    if not isinstance(identity, dict) or not all(
        isinstance(identity.get(key), str) and identity[key]
        for key in ("repository", "revision", "release", "pom_sha256", "source_sha256")
    ):
        return "BUILD_IDENTITY_MISSING"
    if not re.fullmatch("[0-9a-f]{40}", identity["revision"]):
        return "INVALID_BUILD_REVISION"
    repo = identity["repository"].lower()
    url = project.homepage.lower().rstrip("/").removesuffix(".git")
    if project.project_name.lower() != repo or url != "https://github.com/" + repo:
        return "REPOSITORY_MISMATCH"

    rows = list(project.packages.values_list("package_name", "version", "relation_provenance"))
    ref, error = resolve_refs(repo, {ref for _, _, ref in rows})
    if error:
        return error
    if ref != identity["revision"]:
        return "REVISION_MISMATCH"

    group, artifact, release = identity["release"].split(":")
    own = f"{group}:{artifact}"
    if any(name == own and v != release for name, v, _ in rows):
        return "METADATA_MISMATCH"
    versions = {v for name, v, _ in rows if name == package}
    if versions and versions != {version}:
        return "METADATA_MISMATCH"
    return None
