"""Acquire one published Maven release or a CSV without invoking an application lifecycle."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from zipfile import ZipFile
from xml.etree import ElementTree

from .dataset import coordinates, digest, save
from .pipeline import CACHE

ROOT = CACHE / "maven-central"
SOURCE = Path(__file__).with_name("ResolveArtifacts.java")


def check_file(path, expected):
    if not path.is_file():
        raise FileNotFoundError(f"Missing artifact or metadata: {path}")
    if digest(path) != expected:
        raise ValueError(f"SHA-256 mismatch: {path}")


def verify_repository_file(path, repo):
    if not path.resolve().is_relative_to(repo.resolve()):
        raise ValueError(f"Artifact outside local repository: {path}")
    for algorithm in ("sha512", "sha256", "sha1"):
        sidecar = Path(str(path) + "." + algorithm)
        if sidecar.is_file():
            parts = sidecar.read_text(encoding="ascii").split()
            with path.open("rb") as stream:
                actual = hashlib.file_digest(stream, algorithm).hexdigest()
            if not parts or actual != parts[0].lower():
                raise ValueError(f"{algorithm} mismatch: {path}")
            return digest(path)
    raise ValueError(f"Missing repository checksum: {path}")


def resolve(stage, repo, gav, offline):
    mvn = shutil.which("mvn.cmd" if os.name == "nt" else "mvn")
    if not mvn:
        raise RuntimeError("Maven 3.9 installation required on PATH")
    lib = Path(mvn).resolve().parents[1] / "lib"
    if not list(lib.glob("maven-resolver-transport-http-*.jar")):
        raise RuntimeError(f"Maven Resolver HTTP transport missing from {lib}")
    java = Path(os.environ["JAVA_HOME"]) / "bin/java" if os.environ.get("JAVA_HOME") else "java"
    cmd = [java, "-cp", lib/"*", SOURCE, stage, repo, *gav, str(offline).lower()]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", timeout=600)
    if result.returncode:
        details = [line for line in result.stdout.splitlines() if not line.lstrip().startswith("at ")]
        causes = [line for line in details if line.startswith(('Exception in thread', 'Caused by:'))]
        if causes:
            details = causes
        raise RuntimeError("Maven resolution failed: " + "\n".join(details)[:4000])
    return result.stdout


def inventory(stage, repo, files):
    entries = {}
    for line in (stage/"resolved.txt").read_text(encoding="utf8").splitlines():
        path = Path(line)
        if path.parent == stage and path.name in files:
            continue
        entries[str(path)] = verify_repository_file(path, repo)
    for name in files:
        path = stage/name
        if name.endswith(".jar"):
            with ZipFile(path) as jar:
                bad = jar.testzip()
                if bad:
                    raise ValueError(f"Invalid JAR entry {bad} in {name}")
        elif name.endswith(".pom"):
            ElementTree.parse(path)
        entries[name] = digest(path)
    cp = (stage/"runtime.cp").read_text(encoding="utf8").strip()
    paths = cp.split(os.pathsep) if cp else []
    if len(set(paths)) != len(paths) or any(p not in entries for p in paths):
        raise ValueError("Runtime classpath contains duplicate or unverified artifacts")
    lines = (stage/"dependency-tree.txt").read_text(encoding="utf8").splitlines()[1:]
    parsed = [line.split(" (optional)")[0].split(" (", 1)[0].lstrip("| +-\\").split(":") for line in lines]
    scopes = Counter(parts[-1] for parts in parsed)
    expected_runtime = sum(parts[2] != "pom" and parts[-1] in ("compile", "runtime") for parts in parsed)
    if expected_runtime != len(paths):
        raise ValueError("Runtime classpath and scoped tree disagree")
    direct = sum(line.startswith(("+- ", "\\- ")) for line in lines)
    return entries, dict(direct=direct, transitive=len(lines)-direct, scopes=dict(scopes),
                         runtime=len(paths), repository_poms=sum(k.endswith(".pom") and Path(k).is_absolute()
                                                               for k in entries))


def acquire(group, artifact, version, *, offline=False):
    gav = (group, artifact, version)
    for token in gav:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", token) or ".." in token:
            raise ValueError(f"Invalid Maven coordinate: {token}")
    if version.upper().endswith("-SNAPSHOT") or version.upper() in {"LATEST", "RELEASE"}:
        raise ValueError("A pinned Maven Central release is required")
    folder = ROOT.joinpath("applications", *gav)
    manifest, receipt = folder/"sha256.json", folder/"acquisition.json"
    name = ":".join(gav)
    files = [f"{artifact}-{version}{ext}" for ext in (".pom", ".jar", "-sources.jar")]
    outputs = [*files, "runtime.cp", "dependency-tree.txt"]
    if receipt.is_file():
        saved = json.loads(receipt.read_text(encoding="utf8"))
        hashes = saved["sha256"]
        if saved["application"] != name or not set(outputs + ["sha256.json"]).issubset(hashes):
            raise ValueError(f"Incomplete or mismatched acquisition record: {receipt}")
        if not json.loads(manifest.read_text(encoding="utf8")).items() <= hashes.items():
            raise ValueError(f"Cache manifest disagrees with acquisition record: {manifest}")
        for key, expected in hashes.items():
            check_file(folder/key, expected)
        return dict(application=name, status="cached", downloaded=0, **saved["counts"])

    # Import existing pilot releases without changing their manifests or analysis records.
    legacy = manifest.exists()
    repo = Path.home()/".m2/repository" if legacy else ROOT/"repository"
    folder.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        stage = Path(tmp)
        if legacy:
            old = json.loads(manifest.read_text(encoding="utf8"))
            for key in outputs:
                if key not in old:
                    raise ValueError(f"Missing original hash for {key}")
            for key, expected in old.items():
                check_file(folder/key, expected)
            for key in files:
                shutil.copyfile(folder/key, stage/key)
        log = resolve(stage, repo, gav, offline)
        hashes, counts = inventory(stage, repo, outputs)
        if legacy:
            for key in ("runtime.cp", "dependency-tree.txt"):
                if (stage/key).read_text(encoding="utf8").strip() != (folder/key).read_text(encoding="utf8").strip():
                    raise ValueError(f"Resolver disagrees with existing {key} for {name}")
                hashes[key] = old[key]
        else:
            folder.mkdir(exist_ok=True)
            for key in outputs:
                (stage/key).replace(folder/key)
            save(manifest, hashes)
        hashes["sha256.json"] = digest(manifest)
        save(receipt, dict(application=name, repository=str(repo), counts=counts, sha256=hashes))
        return dict(application=name, status="verified_existing" if legacy else "acquired",
                    downloaded=sum(line.startswith("Downloaded ") for line in log.splitlines()), **counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gav", nargs="*", metavar="GAV")
    parser.add_argument("--csv", type=Path)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if not ((args.csv and not args.gav) or (not args.csv and len(args.gav) == 3)):
        parser.error("Supply GROUP ARTIFACT VERSION or --csv FILE")
    releases = dict.fromkeys(coordinates(args.csv)) if args.csv else [args.gav]
    failed = False
    for gav in releases:
        start = time.perf_counter()
        try:
            row = acquire(*gav, offline=args.offline)
        except Exception as exc:
            failed = True
            row = dict(application=":".join(gav), status="failed", error=str(exc))
        print(json.dumps(dict(row, offline=args.offline, seconds=round(time.perf_counter()-start, 3))),
              flush=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
