"""Content-addressed JDK runtime overlays. Keep analysis files isolated from cache writes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from zipfile import ZipFile, BadZipFile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def configuration(jdk, helper):
    release = jdk.parent / "release"
    version = next((line.partition("=")[2].strip('"') for line in release.read_text().splitlines()
                    if line.startswith("JAVA_VERSION=")), None)
    if not version:
        raise ValueError("Missing Java version in JDK release")
    # RuntimeJar uses JarFile.runtimeVersion(). Include all launcher overrides
    # (including jdk.util.jar.version and jdk.util.jar.enableMultiRelease)
    # without recording raw option strings, which may contain secrets.
    options = [os.environ.get(k, "") for k in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")]
    return dict(jdk=version, release=digest(release), helper=digest(helper),
                multi_release="JarFile.runtimeVersion",
                options_sha256=hashlib.sha256(json.dumps(options).encode()).hexdigest())


def cache_key(config, source_hash):
    raw = json.dumps(dict(config, source=source_hash), sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def restore(root, key, target):
    try:
        receipt = json.loads((root / (key + ".json")).read_text(encoding="utf8"))
        if receipt["key"] != key:
            return False
        # Check the actual local copy, including any concurrent replacement.
        shutil.copyfile(root / (key + ".jar"), target)
        if digest(target) == receipt["sha256"]:
            return True
    except (OSError, ValueError, TypeError, KeyError):
        pass
    target.unlink(missing_ok=True)
    return False


def publish(root, key, target):
    try:
        with ZipFile(target) as jar:
            if jar.testzip() is not None:
                raise ValueError("Runtime overlay CRC mismatch")
    except BadZipFile as exc:
        raise ValueError("Invalid runtime overlay") from exc
    expected = digest(target)
    # Publish only after successful helper exit. A torn pair is a cache miss.
    with TemporaryDirectory(dir=root) as tmp:
        payload, receipt = Path(tmp)/"payload", Path(tmp)/"receipt"
        shutil.copyfile(target, payload)
        if digest(payload) != expected:
            raise ValueError("Runtime cache write mismatch")
        receipt.write_text(json.dumps(dict(key=key, sha256=expected)), encoding="utf8")
        payload.replace(root / (key + ".jar"))
        receipt.replace(root / (key + ".json"))


def materialize(work, paths, jars, root, jdk, flags, execute, remaining):
    config = configuration(jdk, work/"RuntimeJar.class")
    root.mkdir(parents=True, exist_ok=True)
    misses = []
    keys = []
    for gav, source in paths.items():
        remaining()
        source_hash = digest(source)
        key = cache_key(config, source_hash)
        keys.append(key)
        target = jars[gav]
        if target.exists():
            raise ValueError("Runtime overlay already exists in analysis directory")
        if not restore(root, key, target):
            misses.append((source, target, key, source_hash))
    if misses:
        batch = work/"runtime-misses.tsv"
        batch.write_text("".join(f"{s}\t{t}\n" for s, t, _, _ in misses), encoding="utf8")
        execute([jdk/"java", *flags, "-Xmx512m", "-cp", work, "RuntimeJar", batch])
        for source, target, key, source_hash in misses:
            remaining()
            if digest(source) != source_hash:
                raise ValueError("Runtime input changed during preparation")
            publish(root, key, target)
    remaining()
    return dict(hits=len(keys)-len(misses), misses=len(misses), configuration=config, keys=keys)
