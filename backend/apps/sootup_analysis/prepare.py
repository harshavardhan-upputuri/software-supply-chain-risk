"""Operator-only Maven preparation. Only build reviewed sources with the service stopped."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from .profile import JAVA, TARGET, PLEXUS
from .revision import build_directory, bundle_directory, classes_digest, file_digest, fingerprint

PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:"
EFFECTIVE = "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom"


def build(directory, *goals):
    subprocess.run([shutil.which("mvn"), "-B", "-ntp", *goals], cwd=directory,
                   check=True, timeout=420)


def checkout_identity(checkout, revision):
    def git(*args):
        return subprocess.check_output(["git", "-C", checkout, *args], text=True, timeout=30).strip()

    remote = git("remote", "get-url", "origin").removesuffix("/").removesuffix(".git")
    repo = re.fullmatch(r"(?:https://github\.com/|git@github\.com:)([\w.-]+/[\w.-]+)", remote)
    if not repo or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Expected a GitHub origin and a full lowercase commit SHA")
    if git("rev-parse", "--verify", revision + "^{commit}") != revision:
        raise ValueError("Commit does not match")
    return {"repository": repo[1].lower(), "revision": revision}


def sources(root, identity, checkout, cache):
    archive = root.parent / "source.zip"
    if checkout:
        subprocess.run(["git", "-C", checkout, "-c", "core.autocrlf=false", "-c", "core.eol=lf",
                        "archive", "--format=zip",
                        "-o", archive, identity["revision"]], check=True, timeout=120)
    else:
        group, name, version = identity["release"].split(":")
        base = f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{name}/{version}/{name}-{version}"
        for suffix, dest, key in [(".pom", root / "pom.xml", "pom_sha256"),
                                  ("-sources.jar", archive, "source_sha256")]:
            if cache:
                shutil.copyfile(cache / ("consumer" + suffix), dest)
            else:
                with urllib.request.urlopen(base + suffix, timeout=45) as response, dest.open("wb") as out:
                    shutil.copyfileobj(response, out)
            if file_digest(dest) != identity[key]:
                raise ValueError("Release artifact hash mismatch")
    with zipfile.ZipFile(archive) as z:
        for item in z.infolist():
            if not checkout and (not item.filename.endswith(".java") or item.filename.startswith("META-INF/")):
                continue
            if (item.external_attr >> 16) & 0o170000 == 0o120000:
                if "/src/test/" in "/" + item.filename:
                    continue
                raise ValueError("Symlink in source archive")
            z.extract(item, root if checkout else root / "src/main/java")
    identity["source_sha256"] = file_digest(archive)


def coordinates(report):
    """Read dependency:list records including classifiers and Windows drive letters."""
    for line in report.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line in ("The following files have been resolved:", "none", "None"):
            continue
        parts = re.split(r":(compile|provided|system|runtime|test):", line, maxsplit=1)
        if len(parts) != 3:
            raise ValueError("Malformed Maven dependency record")
        fields = parts[0].split(":")
        if len(fields) not in (4, 5):
            raise ValueError("Malformed Maven coordinates")
        path = Path(parts[2].split(" -- module ", 1)[0])
        if not path.is_absolute() or not path.exists():
            raise ValueError("Missing resolved artifact")
        yield {"gav": ":".join([fields[0], fields[1], fields[-1]]),
               "type": fields[2], "classifier": fields[3] if len(fields) == 5 else "",
               "scope": parts[1]}, path.resolve()


def effective_projects(report):
    # Maven Help may emit a declaration both above the banner and before
    # each model. Strip only standalone declarations in its UTF-8 report.
    xml = report.read_text(encoding="utf-8-sig")
    model = ET.fromstring(re.sub(r"(?m)^[ \t]*<\?xml\s+[^?]*\?>[ \t]*$", "", xml))
    return model.findall("{*}project") or [model]


def effective_module(report, pom, projects=None):
    artifact = ET.parse(pom).findtext("{*}artifactId")
    projects = projects or effective_projects(report)
    selected = [p for p in projects if p.findtext("{*}artifactId") == artifact]
    if len(selected) != 1:
        raise ValueError("Missing or ambiguous reactor module")
    project = selected[0]
    gav = ":".join(project.findtext("{*}" + key) for key in ("groupId", "artifactId", "version"))
    return gav, Path(project.findtext("{*}build/{*}outputDirectory")).resolve()


def select_module(root, selected, report, entry_class):
    """Pick a compiled reactor module without combining unrelated classpaths."""
    projects = effective_projects(report)
    if entry_class and not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", entry_class):
        raise ValueError("Expected a fully qualified entry class")
    candidates = []
    reports = (root.rglob("target/sootup-dependencies.txt") if selected == root
               else [selected / "target/sootup-dependencies.txt"])
    for deps in reports:
        module = deps.parent.parent
        pom = module / "pom.xml"
        if not pom.is_file() or ET.parse(pom).findtext("{*}packaging") == "pom":
            continue
        gav, output = effective_module(report, pom, projects)
        if not output.is_relative_to(root):
            raise ValueError("External reactor output")
        if entry_class and not (output / (entry_class.replace(".", "/") + ".class")).is_file():
            continue
        if any(output.rglob("*.class")):
            candidates.append((module, gav, output))
    if len(candidates) != 1:
        raise ValueError("No unique compiled module. Specify --entry-class or --module.")
    return candidates[0]


def collect(root, output, report, bundle):
    """Flatten only selected reactor class directories, never unrelated siblings."""
    classes = bundle / "classes"
    classes.mkdir()
    jars = []
    directories = [output]
    for record, path in coordinates(report):
        if path.is_dir():
            directories.append(path)
        elif path.suffix == ".jar":
            name = f"{len(jars)}-{path.name}"
            shutil.copyfile(path, bundle / name)
            jars.append(dict(record, file=name, sha256=file_digest(bundle / name)))
        elif record["type"] != "pom":
            raise ValueError("Unsupported classpath artifact")
    for directory in dict.fromkeys(directories):
        if not directory.is_relative_to(root) or not any(directory.rglob("*.class")):
            raise ValueError("Missing or external reactor output")
        for src in directory.rglob("*.class"):
            relative = src.relative_to(directory)
            if relative.name == "module-info.class":
                continue
            dest = classes / relative
            if dest.exists():
                raise ValueError(f"Duplicate reactor class: {relative}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
    return jars


def publish(directory, status):
    temporary = directory / "status.tmp"
    temporary.write_text(json.dumps(status), encoding="utf-8")
    temporary.replace(directory / "status.json")


def prepare(cache=None, *, profile=PLEXUS, checkout=None, revision=None, module=".", scope="compile",
            entry_class=None):
    identity = checkout_identity(checkout, revision) if checkout else dict(profile)
    directory = build_directory(identity["repository"], identity["revision"])
    directory.mkdir(parents=True, exist_ok=True)
    phase = "SOURCE_UNAVAILABLE"
    publish(directory, {"reason": "PREPARING"})
    try:
        with tempfile.TemporaryDirectory(prefix="s-", dir=TARGET) as tmp:
            root = Path(tmp).resolve() / "src"
            root.mkdir()
            sources(root, identity, checkout, cache)
            selected = (root / module).resolve()
            if not selected.is_relative_to(root) or scope not in ("compile", "runtime"):
                raise ValueError("Invalid module or scope")
            if not (selected / "pom.xml").is_file():
                raise ValueError("Missing module POM")
            phase = "COMPILATION_FAILED"
            effective = root.parent / "effective.xml"
            goals = ["compile"]
            if selected != root:
                goals = ["-pl", "./" + selected.relative_to(root).as_posix(), "-am", *goals]
            if not checkout and profile == PLEXUS:
                # Preserve the reviewed release's compiler settings.
                goals = ["org.apache.maven.plugins:maven-compiler-plugin:3.13.0:compile",
                         "-Dmaven.compiler.release=8"]
            # Read the model before lifecycle plugins add properties whose names
            # cannot be serialized as XML (for example, a trailing question mark).
            build(root, EFFECTIVE, *goals, PLUGIN + "list", "-DoutputAbsoluteArtifactFilename=true",
                  "-DoutputFile=target/sootup-dependencies.txt", "-DoutputEncoding=UTF-8",
                  f"-Doutput={effective}", f"-DincludeScope={scope}")
            phase = "CLASSPATH_INVALID"
            selected, release, output = select_module(root, selected, effective, entry_class)
            identity["pom_sha256"] = file_digest(selected / "pom.xml")
            if identity.get("release", release) != release:
                raise ValueError("Unexpected Maven coordinates")
            identity["release"] = release
            bundle = root.parent / "bundle"
            bundle.mkdir()
            jars = collect(root, output, selected / "target/sootup-dependencies.txt", bundle)
            status = dict(reason="READY", identity=identity, jars=jars, scope=scope,
                          module=selected.relative_to(root).as_posix(),
                          classes_sha256=classes_digest(bundle / "classes"))
            key = fingerprint(status)
            status["fingerprint"] = key
            phase = "WORKER_BUILD_FAILED"
            build(JAVA, "compile", PLUGIN + "build-classpath", "-Dmdep.outputFile=target/cp.txt")
            phase = "PUBLICATION_FAILED"
            destination = bundle_directory(key)
            if destination.exists():
                if (classes_digest(destination / "classes") != status["classes_sha256"]
                        or any(file_digest(destination / j["file"]) != j["sha256"] for j in jars)):
                    raise ValueError("Conflicting build contents")
            else:
                bundle.rename(destination)
            publish(directory, status)
            print(f"Prepared {release} at {identity['revision']} ({len(jars)} JARs, {scope})")
            return status
    except Exception as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            phase = "BUILD_TIMEOUT"
        publish(directory, {"reason": phase})
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", nargs="?", type=Path, help="Pinned Plexus release cache")
    parser.add_argument("--checkout", type=Path, help="Trusted local Git checkout with GitHub origin")
    parser.add_argument("--revision", help="Full commit SHA")
    parser.add_argument("--module", default=".", help="Reactor module relative to the root")
    parser.add_argument("--entry-class", help="Select the reactor module declaring this class")
    parser.add_argument("--scope", choices=["compile", "runtime"], default="compile")
    options = parser.parse_args()
    if bool(options.checkout) != bool(options.revision) or (options.checkout and options.cache):
        parser.error("Use --checkout and --revision together without the Plexus cache")
    prepare(**vars(options))
