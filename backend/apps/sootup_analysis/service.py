import json
import os
from pathlib import Path
import subprocess
from threading import BoundedSemaphore
from time import perf_counter
from zipfile import BadZipFile, ZipFile

from .profile import DIGEST, ENTRIES, MAPPINGS, PACKAGE, TARGET, VERSION
from .revision import (build_directory, bundle_directory, classes_digest, file_digest,
                       fingerprint, imported_revision, match)

SLOT = BoundedSemaphore(1)
TIMEOUT = 60


def prepared_build(project):
    revision, error = imported_revision(project)
    if error:
        return {"reason": error}
    directory = build_directory(project.project_name, revision)
    manifest = directory / "status.json"
    if not manifest.is_file():
        return {"reason": "BUILD_NOT_PREPARED"}
    status = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(status, dict):
        raise ValueError("Invalid build manifest")
    if status["reason"] == "READY":
        if fingerprint(status) != status["fingerprint"]:
            return {"reason": "BUILD_IDENTITY_MISMATCH"}
        if status["identity"]["revision"] != revision:
            return {"reason": "REVISION_MISMATCH"}
    return status


def worker(root, sink, status, *, mapped):
    directory = bundle_directory(status["fingerprint"])
    classes = directory / "classes"
    jars, targets = [], []
    resource = sink[1:].split(":", 1)[0].replace(".", "/") + ".class"
    for artifact in status["jars"]:
        path = (directory / artifact["file"]).resolve()
        if (path.parent != directory.resolve() or not path.is_file()
                or file_digest(path) != artifact["sha256"]):
            return {"reason": "CLASSPATH_INVALID"}
        jars.append(str(path))
        if mapped:
            if (artifact["gav"] == f"{PACKAGE}:{VERSION}" and artifact["type"] == "jar"
                    and not artifact["classifier"] and artifact["sha256"] == DIGEST):
                targets.append((str(path), artifact["gav"]))
        else:
            with ZipFile(path) as jar:
                if resource in jar.NameToInfo:
                    targets.append((str(path), artifact["gav"]))
    if not classes.is_dir():
        return {"reason": "CLASSPATH_INVALID"}
    if classes_digest(classes) != status.get("classes_sha256"):
        return {"reason": "BYTECODE_MISMATCH"}
    if not mapped and (classes / resource).is_file():
        targets.append((None, None))
    if not targets:
        return {"reason": "CLASSPATH_INVALID" if mapped else "SINK_UNRESOLVED"}
    if len(targets) != 1:
        return {"reason": "AMBIGUOUS_TARGET"}
    dep, gav = targets[0]
    cp = (TARGET / "cp.txt").read_text().strip()
    java = str(Path(os.environ["JAVA_HOME"]) / "bin/java") if os.getenv("JAVA_HOME") else "java"
    request = dict(root=root, sink=sink, classes=str(classes), jars=jars, dependency=dep)
    proc = subprocess.run(
        [java, "-Xmx1g", "-cp", str(TARGET / "classes") + os.pathsep + cp, "Worker"],
        input=json.dumps(request), capture_output=True, encoding="utf-8", errors="replace",
        timeout=TIMEOUT, cwd=TARGET, check=True,
    )
    result = json.loads(proc.stdout)
    if not isinstance(result, dict):
        raise ValueError("Invalid worker response")
    if result["reason"] not in {"VERIFIED_PATH", "NO_PATH", "ENTRY_UNRESOLVED",
                                "SINK_UNRESOLVED", "EDGE_UNVERIFIED"}:
        raise ValueError("Invalid worker status")
    for field in ("nodes", "calls", "analysisMs", "graphMs"):
        if type(result[field]) is not int or result[field] < 0:
            raise ValueError(field)
    for field in ("path", "unresolved", "missing", "lines"):
        if not isinstance(result[field], list):
            raise ValueError(field)
    path = result["path"]
    if result["reason"] == "VERIFIED_PATH":
        if (len(path) < 2 or path[0] != root or path[-1] != sink
                or len(result["lines"]) != len(path) - 1 or not result["calls"]):
            raise ValueError("Invalid witness")
    elif path:
        raise ValueError("Unexpected path")
    result["dependency"] = gav
    return result


def evaluate(project, root, mapping, target, revision):
    if not mapping and not target:
        return {"reason": "NO_VERIFIED_MAPPING"}
    if not project.homepage:
        return {"reason": "MISSING_REPOSITORY"}
    if project.ecosystem.upper() != "MAVEN" or project.is_benchmark:
        return {"reason": "UNSUPPORTED_PROJECT"}
    if not SLOT.acquire(blocking=False):
        return {"reason": "BUSY"}
    try:
        if revision:
            imported, error = imported_revision(project)
            if error or imported != revision:
                return {"reason": error or "REVISION_MISMATCH"}
        status = prepared_build(project)
        if status["reason"] != "READY":
            return {"reason": status["reason"]}
        identity = status.get("identity")
        error = match(project, identity, PACKAGE, VERSION) if mapping else match(project, identity)
        if error:
            return {"reason": error}
        if revision and identity["revision"] != revision:
            return {"reason": "REVISION_MISMATCH"}
        result = worker(root, target or mapping["method"], status, mapped=bool(mapping))
        if "analysisMs" in result:
            result["identity"] = identity
            result["scope"] = status["scope"]
            result["fingerprint"] = status["fingerprint"]
            result["module"] = status["module"]
        return result
    except subprocess.TimeoutExpired:
        return {"reason": "TIMEOUT"}
    except subprocess.CalledProcessError:
        return {"reason": "WORKER_FAILED"}
    except BadZipFile:
        return {"reason": "CLASSPATH_INVALID"}
    except OSError:
        return {"reason": "INPUT_OR_RUNTIME_MISSING"}
    except (ValueError, TypeError, KeyError):
        return {"reason": "INVALID_CONTRACT"}
    finally:
        SLOT.release()


def analyze(project, entry, cve=None, target=None, revision=None):
    started = perf_counter()
    root = ENTRIES.get(entry, entry)
    mapping = MAPPINGS.get((cve, PACKAGE, VERSION), {}) if cve else {}
    result = evaluate(project, root, mapping, target, revision)
    identity = result.get("identity", {})
    reason = result["reason"]
    owners, methods = result.get("unresolved", []), result.get("missing", [])
    return {
        "project_id": project.pk, "repository": project.homepage, "release": identity.get("release"),
        "revision": identity.get("revision"), "source_sha256": identity.get("source_sha256"),
        "cve": cve, "dependency": result.get("dependency"), "entry_point": root,
        "target_method": target or mapping.get("method") if identity else None,
        "module": result.get("module"),
        "analysis_type": "CVE" if cve else "METHOD",
        "vulnerable_method": mapping.get("method") if identity else None,
        "evidence": mapping.get("evidence") if identity else None,
        "classification": "REACHABLE" if reason == "VERIFIED_PATH" and result.get("path") else "UNVERIFIED",
        "reason": reason, "call_path": result.get("path", []), "caller_lines": result.get("lines", []),
        "diagnostics": {
            "graph_complete": False,
            "scope": result["scope"].upper() + "_CLASSPATH_WITHOUT_JDK" if "scope" in result else None,
            "build_fingerprint": result.get("fingerprint"),
            "nodes": result.get("nodes"), "calls": result.get("calls"),
            "unresolved_classes": owners, "missing_methods": methods,
            "unresolved_class_count": len(owners) if "unresolved" in result else None,
            "unresolved_method_count": len(methods) if "missing" in result else None,
        },
        "graph_ms": result.get("graphMs"), "analysis_ms": result.get("analysisMs"),
        "elapsed_ms": round((perf_counter() - started) * 1000, 2),
    }
