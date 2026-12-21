"""Build a trusted, pinned Maven archive in a new isolated workspace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

from runner import TARGET, digest, fingerprint, long_path, maven_classpath, runtime

PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:"


def unpack(archive, checkout, revision, expected):
    if not re.fullmatch("[0-9a-f]{40}", revision) or digest(archive) != expected:
        raise ValueError("invalid revision or source hash mismatch")
    with zipfile.ZipFile(archive) as z:
        if z.comment != revision.encode():
            raise ValueError("archive revision mismatch")
        prefix = z.namelist()[0].split("/")[0] + "/"
        if not prefix.endswith("-" + revision + "/"):
            raise ValueError("invalid archive root")
        seen = set()
        entries = []
        for entry in z.infolist():
            rel = entry.filename.removeprefix(prefix).rstrip("/")
            if not entry.filename.startswith(prefix) or (entry.external_attr >> 28) == 10:
                raise ValueError("unexpected archive root or symbolic link")
            if not rel:
                continue
            if (any(p in ("", ".", "..") or p.endswith((" ", ".")) or Path(p).is_reserved()
                    for p in rel.split("/"))
                    or re.search(r"[:\\]", rel) or os.path.normcase(rel) in seen):
                raise ValueError("unsafe or duplicate archive entry: " + rel)
            seen.add(os.path.normcase(rel))
            entries.append((entry, long_path(checkout / rel)))
        checkout.mkdir()
        def write(pair):
            entry, out = pair
            if entry.is_dir():
                out.mkdir(parents=True, exist_ok=True)
            else:
                if not out.parent.is_dir():
                    out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(entry) as src, out.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                if os.name != "nt" and entry.external_attr >> 16 & 0o111:
                    out.chmod(0o755)
        with ThreadPoolExecutor(max_workers=8) as pool:
            for _ in pool.map(write, entries):
                pass


def maven_launcher(checkout, record):
    """Use a checksum-pinned wrapper distribution when the archive supplies one."""
    name = "mvn.cmd" if os.name == "nt" else "mvn"
    props = checkout/".mvn/wrapper/maven-wrapper.properties"
    if props.is_file():
        values = dict(re.findall(r"(?m)^\s*(distributionUrl|distributionSha256Sum)\s*=\s*(\S+)",
                                 props.read_text(encoding="latin1")))
        if "distributionSha256Sum" in values:
            url = values.get("distributionUrl", "").replace("\\:", ":")
            expected = values["distributionSha256Sum"].lower()
            if not url.startswith("https://") or not re.fullmatch("[a-f0-9]{64}", expected):
                raise ValueError("invalid Maven distribution pin")
            archive = checkout.parent/"maven.zip"
            with urllib.request.urlopen(url, timeout=120) as response, archive.open("xb") as dst:
                shutil.copyfileobj(response, dst)
            if digest(archive) != expected:
                raise ValueError("Maven distribution digest mismatch")
            home = checkout.parent/"maven"
            with zipfile.ZipFile(archive) as z:
                z.extractall(home)
            launcher, = home.glob("*/bin/" + name)
            if os.name != "nt":
                launcher.chmod(0o755)
            record["distribution_sha256"] = expected
            return str(launcher)
    return shutil.which(name)


def configure_checkout(checkout):
    """Keep archive bytes independent of machine-wide Git checkout conversion."""
    if (checkout/".git").exists():
        raise ValueError("archive contains Git metadata")
    subprocess.run(["git", "init", "--quiet", "--template="], cwd=checkout, check=True)
    for key, value in [("core.autocrlf", "input"), ("core.eol", "lf")]:
        subprocess.run(["git", "config", "--local", key, value], cwd=checkout, check=True)
    return digest(checkout/".git/config")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("module")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--threads", type=int, default=1, help="Maven reactor parallelism")
    args = parser.parse_args()
    if args.threads < 1:
        parser.error("--threads must be positive")
    if args.module != "." and not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", args.module):
        parser.error("expected a reactor-relative module path")
    if ".." in args.module.split("/") or args.output.exists():
        parser.error("unsafe module path or existing output")
    TARGET.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=TARGET, prefix="m"))
    checkout, repo = work/"src", work/"repo"
    print("Workspace", work, flush=True)
    started = time.monotonic()
    record = dict(schema="maven-build-v1", status="UNVERIFIED", revision=args.revision,
                  module_path=args.module, source_sha256=args.sha256, workspace=work.name,
                  stage="extract")
    log = work/"build.log"
    try:
        unpack(args.archive, checkout, args.revision, args.sha256)
        module = checkout/args.module
        if not (module/"pom.xml").is_file():
            raise ValueError("module POM absent")
        record["git_config_sha256"] = configure_checkout(checkout)
        record["stage"] = "maven"
        mvn = maven_launcher(checkout, record)
        if not mvn:
            raise ValueError("Maven unavailable")
        select = ["-pl", args.module, "-am"] if args.module != "." else ["-N"]
        # Scope filtering during tree construction can prune transitive branches
        # before Maven mediates their scopes. Filter the complete tree in runtime().
        parallel = ["-T", str(args.threads)] if args.threads > 1 else []
        opts = ["-V", "-B", "-ntp", "-C", *parallel, "-Dmaven.repo.local=" + str(repo), *select,
                "-DskipTests", "clean", "install", PLUGIN+"tree", PLUGIN+"build-classpath",
                "-DincludeScope=runtime", "-DoutputFile=target/runtime.txt",
                "-Dmdep.outputFile=target/runtime.cp"]
        record.update(command=["mvn", *opts], jdk=digest(Path(os.environ["JAVA_HOME"])/"release"),
                      pom_sha256=digest(module/"pom.xml"), builder_sha256=digest(Path(__file__)),
                      maven_launcher_sha256=digest(Path(mvn)))
        print("Building", args.module, flush=True)
        with log.open("wb") as stream:
            # Wait for the launcher itself. Killing mvn.cmd on a timer can leave
            # its JVM writing files without a verifiable process exit status.
            run = subprocess.run([mvn, *opts], stdout=stream, stderr=subprocess.STDOUT,
                                 cwd=checkout)
        record.update(exit_code=run.returncode, log_sha256=digest(log))
        if run.returncode:
            raise ValueError("Maven failed; see build.log")
        record["stage"] = "classpath"
        if digest(args.archive) != args.sha256 or digest(module/"pom.xml") != record["pom_sha256"]:
            raise ValueError("archive or module POM changed during build")
        verify_build(record, module, repo)
        record.update(stage="complete", status="BUILT")
    except (OSError, subprocess.SubprocessError, ValueError, zipfile.BadZipFile) as exc:
        record["error"] = str(exc)
        print(exc, file=sys.stderr)
    finally:
        record["seconds"] = round(time.monotonic()-started, 3)
        with args.output.open("x", encoding="utf8") as out:
            json.dump(record, out, indent=2)
            out.write("\n")
    return int(record["status"] != "BUILT")


def verify_build(record, module, repo):
    tree, cp = module/"target/runtime.txt", module/"target/runtime.cp"
    own, paths, gaps = runtime(tree, module, [repo], None)
    if gaps or not paths:
        raise ValueError(f"runtime resolution incomplete: {gaps}")
    order = maven_classpath(paths, own, cp, repo.parent/"src")
    record["runtime_order"] = order
    record.update(module=own, tree_sha256=digest(tree), classpath_sha256=digest(cp),
                  artifacts={g: fingerprint(p) for g, p in paths.items()})


if __name__ == "__main__":
    sys.exit(main())
