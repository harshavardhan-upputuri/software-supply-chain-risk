"""Automated OSV commit-diff -> tree-sitter-java -> Maven-resolved JAR-verified method mapper."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import requests
import tree_sitter
import tree_sitter_java
from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
load_dotenv(BACKEND_DIR / ".env")

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import mapper as legacy_mapper  # noqa: E402
from apps.reachability_analysis.services.maven_resolver import MavenDependencyResolver  # noqa: E402

OSV_API = "https://api.osv.dev/v1/vulns/"
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GH_COMMIT_RE = re.compile(
    r"^https?://github\.com/([^/]+/[^/]+)/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)
GH_PR_RE = re.compile(
    r"^https?://github\.com/([^/]+/[^/]+)/pull/(\d+)(?:[/?#].*)?$"
)
GH_REPO_RE = re.compile(r"^https?://github\.com/([^/]+/[^/]+?)(?:\.git|/)?$")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

JAVA_LANG = tree_sitter.Language(tree_sitter_java.language())


def _gh_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ssc-diff-mapper",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def is_non_prod_java_path(path: str) -> bool:
    """Exclude tests, examples, and benchmarks from Java source paths."""
    p = "/" + path.replace("\\", "/").lower()
    return (
        "/src/test/" in p
        or "/test/" in p
        or "/tests/" in p
        or "/it/" in p
        or "/examples/" in p
        or "/example/" in p
        or "/src/examples/" in p
        or "/benchmark/" in p
        or "/benchmarks/" in p
        or "/jmh/" in p
        or p.endswith("test.java")
        or p.endswith("tests.java")
        or p.endswith("testcase.java")
        or p.endswith("it.java")
        or p.endswith("example.java")
        or p.endswith("examples.java")
        or p.endswith("bench.java")
        or p.endswith("benchmark.java")
    )


def parse_unified_diff_old_lines(patch: str) -> set[int]:
    """Return 1-indexed pre-fix line numbers touched by deletions or additions."""
    touched: set[int] = set()
    old_line = 0
    in_hunk = False
    for line in patch.splitlines():
        m = HUNK_RE.match(line)
        if m:
            old_line = int(m.group(1))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            touched.add(max(1, old_line))
            old_line += 1
        elif line.startswith("+"):
            touched.add(max(1, old_line))
        elif line.startswith("\\"):
            continue
        else:
            old_line += 1
    return touched


def _node_text(node: tree_sitter.Node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _erase_java_type(raw_type: str) -> str:
    t = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", raw_type).strip()
    t = re.sub(r"\bfinal\s+", "", t).strip()
    out = []
    depth = 0
    for ch in t:
        if ch == "<":
            depth += 1
        elif ch == ">":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            out.append(ch)
    t = "".join(out).strip()
    t = re.sub(r"\s*\[\s*\]", "[]", t)
    t = re.sub(r"\s*\.\.\.$", "[]", t)
    return " ".join(t.split())


def _extract_param_types(formal_params_node: tree_sitter.Node | None, src: bytes) -> list[str]:
    if formal_params_node is None:
        return []
    params: list[str] = []
    for child in formal_params_node.children:
        if child.type == "formal_parameter":
            type_node = child.child_by_field_name("type")
            dims = "".join(
                _node_text(c, src) for c in child.children if c.type == "dimensions"
            )
            if type_node is not None:
                params.append(_erase_java_type(_node_text(type_node, src) + dims))
        elif child.type == "spread_parameter":
            type_children = [
                c for c in child.children
                if c.type not in ("...", "variable_declarator", "modifiers")
            ]
            if type_children:
                params.append(_erase_java_type(_node_text(type_children[0], src)) + "[]")
    return params


def extract_methods_at_lines(java_bytes: bytes, target_lines: set[int] | None,
                             *, observer=None) -> list[dict[str, Any]]:
    """Parse Java source with tree-sitter-java and return methods overlapping target_lines."""
    if target_lines is not None and not target_lines:
        return []
    parser = tree_sitter.Parser(JAVA_LANG)
    tree = parser.parse(java_bytes)
    root = tree.root_node

    pkg = ""
    for child in root.children:
        if child.type == "package_declaration":
            raw = _node_text(child, java_bytes)
            m = re.search(r"package\s+([\w.]+)\s*;", raw)
            if m:
                pkg = m.group(1)
            break

    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()

    TYPE_NODES = {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
    }

    def walk(node: tree_sitter.Node, class_stack: list[str]) -> None:
        if node.type in TYPE_NODES:
            name_node = node.child_by_field_name("name")
            cls_name = _node_text(name_node, java_bytes) if name_node else "Anonymous"
            class_stack = [*class_stack, cls_name]

        if node.type in ("method_declaration", "constructor_declaration"):
            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            if target_lines is None or any(start_line <= ln <= end_line for ln in target_lines):
                name_node = node.child_by_field_name("name")
                m_name = "<init>" if node.type == "constructor_declaration" else (
                    _node_text(name_node, java_bytes) if name_node else ""
                )
                params_node = node.child_by_field_name("parameters")
                param_types = _extract_param_types(params_node, java_bytes)
                ret_node = node.child_by_field_name("type")
                ret_type = _erase_java_type(_node_text(ret_node, java_bytes)) if ret_node else "void"
                inner_cls = "$".join(class_stack)
                class_fqn = f"{pkg}.{inner_cls}" if pkg and inner_cls else inner_cls
                key = (class_fqn, m_name, tuple(param_types))
                if observer is not None:
                    observer(key, node)
                if class_fqn and m_name and key not in seen:
                    seen.add(key)
                    hits.append(
                        {
                            "class_fqn": class_fqn,
                            "method_name": m_name,
                            "param_types": param_types,
                            "return_type": ret_type,
                            "start_line": start_line,
                            "end_line": end_line,
                        }
                    )

        for child in node.children:
            walk(child, class_stack)

    walk(root, [])
    return hits


def _type_matches(ast_type: str, bytecode_type: str) -> bool:
    if ast_type == bytecode_type:
        return True
    return bytecode_type.rsplit(".", 1)[-1].replace("$", ".") == ast_type.replace("$", ".")


class JarBytecodeVerifier:
    """Caches JAR bytes and javap class outputs across multi-module artifacts."""

    def __init__(self) -> None:
        self._jars: dict[str, bytes | Exception] = {}
        self._javap_cache: dict[tuple[str, str], list[str]] = {}

    def load_jar(self, group: str, artifact: str, version: str) -> tuple[bool, str]:
        coord = f"{group}:{artifact}:{version}"
        if coord not in self._jars:
            try:
                _, data = legacy_mapper.jar_input(group, artifact, version)
                self._jars[coord] = data
            except Exception as exc:
                self._jars[coord] = exc
        val = self._jars[coord]
        if isinstance(val, Exception):
            return False, str(val)
        return True, "OK"

    def _class_javap(self, coord: str, class_fqn: str) -> list[str]:
        key = (coord, class_fqn)
        if key in self._javap_cache:
            return self._javap_cache[key]
        jar_bytes = self._jars.get(coord)
        if not isinstance(jar_bytes, (bytes, bytearray)):
            self._javap_cache[key] = []
            return []
        class_entry = class_fqn.replace(".", "/") + ".class"
        with zipfile.ZipFile(io.BytesIO(jar_bytes)) as z:
            if class_entry not in z.namelist():
                self._javap_cache[key] = []
                return []
            class_bytes = z.read(class_entry)
        with tempfile.TemporaryDirectory() as tmp:
            cfile = Path(tmp) / "Target.class"
            cfile.write_bytes(class_bytes)
            lines = subprocess.check_output(
                ["javap", "-p", "-s", str(cfile)],
                timeout=15,
                text=True,
                errors="replace",
            ).splitlines()
        self._javap_cache[key] = lines
        return lines

    def verify_method(
        self, coord: str, class_fqn: str, method_name: str, param_types: list[str]
    ) -> list[str]:
        lines = self._class_javap(coord, class_fqn)
        if not lines:
            return []
        soot_sigs: list[str] = []
        search_name = class_fqn.rsplit(".", 1)[-1] if method_name == "<init>" else method_name
        for i, line in enumerate(lines):
            if i == 0:
                continue
            s = line.strip()
            if not s.startswith("descriptor: ("):
                continue
            header = lines[i - 1]
            if method_name == "<init>":
                if f"{search_name}(" not in header and f"{class_fqn}(" not in header:
                    continue
            elif not re.search(r"\s" + re.escape(method_name) + r"\(", header):
                continue
            desc = s.split()[-1]
            sig = legacy_mapper.soot(class_fqn, method_name, desc)
            inside = sig[sig.rfind("(") + 1 : sig.rfind(")")]
            bc_params = [p.strip() for p in inside.split(",")] if inside else []
            if len(bc_params) == len(param_types) and all(
                _type_matches(a, b) for a, b in zip(param_types, bc_params)
            ):
                if sig not in soot_sigs:
                    soot_sigs.append(sig)
        return soot_sigs


def collect_osv_info(
    cve_id: str, session: requests.Session
) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str]], set[str], list[dict[str, Any]], list[str]]:
    """Query OSV (+ aliases) for GitHub /commit/ and /pull/ URLs, affected Maven packages, and OSV docs."""
    visited: set[str] = set()
    queue = [cve_id]
    commits: list[tuple[str, str, str, str]] = []
    seen_commits: set[tuple[str, str]] = set()
    pulls: list[tuple[str, str, str, str]] = []
    seen_pulls: set[tuple[str, str]] = set()
    affected_maven_pkgs: set[str] = set()
    osv_docs: list[dict[str, Any]] = []
    errors: list[str] = []

    while queue:
        key = queue.pop(0)
        if key in visited:
            continue
        visited.add(key)
        try:
            r = session.get(OSV_API + key, timeout=15)
            if r.status_code != 200:
                errors.append(f"OSV {key}: HTTP {r.status_code}")
                continue
            doc = r.json()
        except Exception as exc:
            errors.append(f"OSV {key}: {exc}")
            continue

        osv_docs.append(doc)
        for aff in doc.get("affected") or []:
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem") == "Maven" and pkg.get("name"):
                affected_maven_pkgs.add(pkg["name"])

        for ref in doc.get("references") or []:
            url = (ref.get("url") or "").strip()
            rtype = (ref.get("type") or "UNKNOWN").upper()
            m = GH_COMMIT_RE.match(url)
            if m:
                repo, sha = m.group(1), m.group(2)
                if (repo, sha) not in seen_commits:
                    seen_commits.add((repo, sha))
                    commits.append((repo, sha, url, rtype))
                continue
            mp = GH_PR_RE.match(url)
            if mp:
                repo, pr_num = mp.group(1), mp.group(2)
                if (repo, pr_num) not in seen_pulls:
                    seen_pulls.add((repo, pr_num))
                    pulls.append((repo, pr_num, url, rtype))

        for alias in doc.get("aliases") or []:
            if re.fullmatch(r"GHSA-[\w-]+|CVE-\d{4}-\d+", alias) and alias not in visited:
                queue.append(alias)

    return commits, pulls, affected_maven_pkgs, osv_docs, errors


def check_osv_affected_version(
    osv_docs: list[dict[str, Any]], package_name: str, version: str
) -> str:
    """Verify whether package_name@version is affected in OSV docs."""
    found = uncertain = False
    for doc in osv_docs:
        if doc.get("withdrawn"):
            continue
        for aff in doc.get("affected") or []:
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem") != "Maven" or pkg.get("name") != package_name:
                continue
            found = True
            versions = aff.get("versions") or []
            if isinstance(versions, list) and version in versions:
                return "AFFECTED"
            ranges = aff.get("ranges") or []
            if not versions and not ranges or not isinstance(versions, list):
                uncertain = True
            for span in ranges:
                if (not isinstance(span, dict) or span.get("type") not in ("ECOSYSTEM", "SEMVER")
                        or not span.get("events")):
                    uncertain = True
                    continue
                try:
                    if legacy_mapper.in_range(version, span):
                        return "AFFECTED"
                except Exception:
                    uncertain = True
    if not found:
        return "UNSPECIFIED_IN_OSV"
    return "UNVERIFIED_VERSION" if uncertain else "NOT_AFFECTED"


def partition_jar_matches(result: dict, matches: list[dict]) -> None:
    """Gate by exact owner before collapsing signatures across versions/modules."""
    statuses = {}
    for record in result["resolved_artifact_records"]:
        statuses.setdefault(record["artifact"], set()).add(record.get("osv_affected_status"))
    buckets = {"AFFECTED": [], "NOT_AFFECTED": [], "UNKNOWN": []}
    for match in matches:
        owner = match["owner_artifact"]
        evidence = statuses.get(owner, set()).copy()
        if "osv_affected_status" in match:
            evidence.add(match["osv_affected_status"])
        status = next(iter(evidence)) if len(evidence) == 1 else "UNVERIFIED_VERSION"
        if len(owner.split(":")) != 3 or not all(owner.split(":")):
            status = "UNVERIFIED_VERSION"
        if owner not in statuses:
            status = "UNSPECIFIED_IN_OSV"
        if match.get("method_existence_status") != "JAR_VERIFIED":
            raise ValueError(f"Missing JAR verification for {owner}")
        bucket = status if status in ("AFFECTED", "NOT_AFFECTED") else "UNKNOWN"
        buckets[bucket].append(dict(match, osv_affected_status=status))

    accepted = buckets["AFFECTED"]
    signatures = list(dict.fromkeys(m["soot_signature"] for m in accepted))
    result.update(verified_methods=accepted, unaffected_methods=buckets["NOT_AFFECTED"],
                  unknown_version_methods=buckets["UNKNOWN"], soot_signatures=signatures,
                  unique_verified_methods_count=len(signatures),
                  verified_method_artifact_pairs_count=len(accepted))
    if result["maven_resolution_completeness"] != "COMPLETE":
        result["status"] = "UNVERIFIED"
    elif accepted:
        result["status"] = "VERIFIED"
    elif matches:
        result["status"] = "NO_AFFECTED_JAR_MATCH"
    else:
        result["status"] = "AST_EXTRACTED_NO_JAR_MATCH"


def resolve_project_maven_dependencies(
    repo_url: str,
    commit_sha: str,
    session: requests.Session,
    tree_cache: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    """Fetch pom.xml manifests at commit_sha and resolve exact Maven dependency versions."""
    cache_key = (repo_url, commit_sha)
    if cache_key in tree_cache:
        return tree_cache[cache_key]

    m = GH_REPO_RE.match(repo_url.strip())
    if not m:
        res = {"status": "UNSUPPORTED_REPO_URL", "deps": [], "errors": [repo_url]}
        tree_cache[cache_key] = res
        return res
    repo = m.group(1)

    tree_url = f"https://api.github.com/repos/{repo}/git/trees/{commit_sha}?recursive=1"
    try:
        tr = session.get(tree_url, timeout=30)
        if tr.status_code != 200:
            res = {
                "status": f"TREE_HTTP_{tr.status_code}",
                "resolution_completeness": "INCOMPLETE",
                "deps": [],
                "errors": [tr.text[:200]],
            }
            tree_cache[cache_key] = res
            return res
        # Fetch ALL pom.xml and .mvn/* files so Maven reactor <modules> never breaks
        pom_paths = [
            item["path"]
            for item in tr.json().get("tree", [])
            if item.get("type") == "blob"
            and (
                item["path"] == "pom.xml"
                or item["path"].endswith("/pom.xml")
                or item["path"].startswith(".mvn/")
            )
        ]
    except Exception as exc:
        res = {
            "status": "TREE_ERROR",
            "resolution_completeness": "INCOMPLETE",
            "deps": [],
            "errors": [str(exc)],
        }
        tree_cache[cache_key] = res
        return res

    if not pom_paths:
        res = {
            "status": "NO_POM_FILES",
            "resolution_completeness": "INCOMPLETE",
            "deps": [],
            "errors": [],
        }
        tree_cache[cache_key] = res
        return res

    manifests: dict[str, str] = {}
    errors: list[str] = []

    def fetch_pom(path: str) -> tuple[str, str | None, str | None]:
        raw_url = f"https://raw.githubusercontent.com/{repo}/{commit_sha}/{path}"
        try:
            r = session.get(raw_url, timeout=20)
            if r.status_code == 200:
                return path, r.text, None
            return path, None, f"{path}: HTTP {r.status_code}"
        except Exception as exc:
            return path, None, f"{path}: {exc}"

    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(fetch_pom, p) for p in pom_paths]
        for fut in as_completed(futs):
            p, content, err = fut.result()
            if content is not None:
                manifests[p] = content
            elif err:
                errors.append(err)

    if not manifests:
        res = {
            "status": "POM_FETCH_FAILED",
            "resolution_completeness": "INCOMPLETE",
            "deps": [],
            "errors": errors,
        }
        tree_cache[cache_key] = res
        return res

    # Primary: Run authoritative Maven CLI `mvn -B -T 1C dependency:tree -DoutputType=text`
    dep_tree_re = re.compile(
        r"^\[INFO\]\s+[+|\\\-\s]*([\w.-]+):([\w.-]+):([\w.-]+):(?:([\w.-]+):)?([^\s:]+):(compile|runtime|provided|test|system)\b"
    )
    building_re = re.compile(r"^\[INFO\]\s+Building\s+(.+?)(?:\s+\[\d+/\d+\])?$")
    deps_map: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    cli_rc = -1
    cli_err = ""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for rel_path, content in manifests.items():
                out_f = tmp_root / rel_path
                out_f.parent.mkdir(parents=True, exist_ok=True)
                out_f.write_text(content, encoding="utf-8")
            proc = subprocess.Popen(
                "mvn -B dependency:tree -DoutputType=text",
                cwd=str(tmp_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                shell=True,
            )
            try:
                stdout_txt, stderr_txt = proc.communicate(timeout=900)
                cli_rc = proc.returncode
            except subprocess.TimeoutExpired:
                subprocess.run(
                    f"taskkill /F /T /PID {proc.pid}",
                    capture_output=True,
                    shell=True,
                )
                stdout_txt, stderr_txt = proc.communicate()
                cli_rc = -1
                cli_err = "Maven CLI dependency:tree timed out after 900s"

            current_module = "root"
            for line in (stdout_txt or "").splitlines():
                stripped = line.rstrip()
                bm = building_re.match(stripped)
                if bm:
                    current_module = bm.group(1).strip()
                    continue
                m_dep = dep_tree_re.match(stripped)
                if not m_dep:
                    continue
                grp, art, _typ, _cls, ver, scope = m_dep.groups()
                if not ver or "${" in ver:
                    continue
                k = (current_module, grp, art, ver, scope)
                if k not in deps_map:
                    deps_map[k] = {
                        "module": current_module,
                        "group_id": grp,
                        "artifact_id": art,
                        "version": ver,
                        "role": scope.upper(),
                        "in_resolved_graph": True,
                    }
            if cli_rc != 0 and not cli_err:
                err_lines = [l for l in ((stdout_txt or "") + "\n" + (stderr_txt or "")).splitlines() if "[ERROR]" in l]
                cli_err = "; ".join(err_lines[:5])
    except Exception as exc:
        cli_err = str(exc)

    if cli_rc == 0 and deps_map:
        res = {
            "status": "OK",
            "pom_count": len(manifests),
            "resolution_method": "MAVEN_CLI_DEPENDENCY_TREE",
            "resolution_completeness": "COMPLETE",
            "deps": list(deps_map.values()),
            "errors": errors,
        }
        tree_cache[cache_key] = res
        return res

    # Fallback: XML-only resolver (disable repeated Maven CLI execution)
    resolver = MavenDependencyResolver(allow_maven_cli=False, offline=False)
    resolution = resolver.resolve_project(manifests=manifests)
    deps = list(deps_map.values())
    seen_fb = {(d["module"], d["group_id"], d["artifact_id"], d["version"], d["role"]) for d in deps}
    for rec in resolution.application_dependencies.values():
        if rec.resolved_version and "${" not in rec.resolved_version:
            mod = rec.source_module or rec.source_pom or "root"
            k = (mod, rec.group_id, rec.artifact_id, rec.resolved_version, rec.dependency_role)
            if k not in seen_fb:
                seen_fb.add(k)
                deps.append(
                    {
                        "module": mod,
                        "group_id": rec.group_id,
                        "artifact_id": rec.artifact_id,
                        "version": rec.resolved_version,
                        "role": rec.dependency_role,
                        "in_resolved_graph": rec.in_resolved_graph,
                    }
                )

    if cli_err:
        errors.append(f"Maven CLI rc={cli_rc}: {cli_err}")
    res = {
        "status": "OK",
        "pom_count": len(manifests),
        "resolution_method": resolution.resolution_method,
        "resolution_completeness": "INCOMPLETE" if cli_rc != 0 else resolution.resolution_completeness,
        "deps": deps,
        "errors": errors,
    }
    tree_cache[cache_key] = res
    return res


def map_cve_from_diff(
    cve_id: str,
    repo_url: str | None = None,
    commit_sha: str | None = None,
    session: requests.Session | None = None,
    jar_verifier: JarBytecodeVerifier | None = None,
    maven_tree_cache: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Map a CVE to JAR-verified Java methods using exact project Maven-resolved versions."""
    own_session = session is None
    if own_session:
        session = requests.Session()
        session.headers.update(_gh_headers())
    if jar_verifier is None:
        jar_verifier = JarBytecodeVerifier()
    if maven_tree_cache is None:
        maven_tree_cache = {}

    result: dict[str, Any] = {
        "cve_id": cve_id,
        "status": "NO_COMMIT",
        "vulnerability_confirmation_status": "UNCONFIRMED_DIFF_ONLY",
        "affected_maven_packages": [],
        "maven_resolution_status": None,
        "maven_resolution_method": None,
        "maven_resolution_completeness": None,
        "resolved_target_artifacts": [],
        "resolved_artifact_records": [],
        "jar_load_results": {},
        "commits_checked": [],
        "prs_checked": [],
        "ast_methods": [],
        "verified_methods": [],
        "unaffected_methods": [],
        "unknown_version_methods": [],
        "soot_signatures": [],
        "unique_verified_methods_count": 0,
        "verified_method_artifact_pairs_count": 0,
        "unverified_ast_methods": [],
        "errors": [],
    }

    try:
        commits, pulls, affected_pkgs, osv_docs, errs = collect_osv_info(cve_id, session)
        result["affected_maven_packages"] = sorted(affected_pkgs)
        result["errors"].extend(errs)
        if not commits and not pulls:
            return result

        # Step 1: Extract AST methods from production Java files (excluding tests, examples, benchmarks)
        ast_methods: list[dict[str, Any]] = []
        seen_commit_shas: set[tuple[str, str]] = set()

        def extract_from_files(
            repo: str,
            parent_sha: str,
            files: list[dict[str, Any]],
            source_url: str,
            source_kind: str,
            ref_type: str,
            provenance: str,
            is_merged: bool | None = None,
        ) -> list[str]:
            prod_files = [
                f for f in files
                if f.get("filename", "").endswith(".java")
                and not is_non_prod_java_path(f["filename"])
            ]
            for f in prod_files:
                patch = f.get("patch")
                fname = f["filename"]
                if not patch:
                    continue
                old_lines = parse_unified_diff_old_lines(patch)
                if not old_lines:
                    continue
                raw_url = f"https://raw.githubusercontent.com/{repo}/{parent_sha}/{fname}"
                try:
                    rf = session.get(raw_url, timeout=20)
                    if rf.status_code != 200:
                        result["errors"].append(f"Raw {fname}@{parent_sha[:8]}: HTTP {rf.status_code}")
                        continue
                    methods = extract_methods_at_lines(rf.content, old_lines)
                except Exception as exc:
                    result["errors"].append(f"Parse {fname}: {exc}")
                    continue

                for m in methods:
                    m["commit_url"] = source_url
                    m["source_kind"] = source_kind
                    m["ref_type"] = ref_type
                    m["provenance"] = provenance
                    if is_merged is not None:
                        m["is_merged"] = is_merged
                    m["vulnerability_confirmation_status"] = "UNCONFIRMED_DIFF_ONLY"
                    m["file"] = fname
                    ast_methods.append(m)
            return [f["filename"] for f in prod_files]

        for repo, sha, url, rtype in commits:
            seen_commit_shas.add((repo, sha))
            api_url = f"https://api.github.com/repos/{repo}/commits/{sha}"
            try:
                r = session.get(api_url, timeout=20)
                if r.status_code != 200:
                    result["errors"].append(f"{url}: HTTP {r.status_code}")
                    continue
                cdata = r.json()
            except Exception as exc:
                result["errors"].append(f"{url}: {exc}")
                continue

            parents = cdata.get("parents") or []
            parent_sha = parents[0]["sha"] if parents else None
            prod_names = (
                extract_from_files(
                    repo,
                    parent_sha,
                    cdata.get("files") or [],
                    url,
                    "commit",
                    rtype,
                    "DIRECT_COMMIT_REF",
                )
                if parent_sha
                else []
            )
            result["commits_checked"].append(
                {
                    "url": url,
                    "ref_type": rtype,
                    "provenance": "DIRECT_COMMIT_REF",
                    "parent_sha": parent_sha,
                    "prod_java_files": prod_names,
                }
            )

        # Also inspect published GitHub PR references as additional advisory evidence
        for repo, pr_num, pr_url, rtype in pulls:
            pr_api = f"https://api.github.com/repos/{repo}/pulls/{pr_num}"
            try:
                r = session.get(pr_api, timeout=20)
                if r.status_code != 200:
                    result["errors"].append(f"{pr_url}: HTTP {r.status_code}")
                    continue
                pdata = r.json()
            except Exception as exc:
                result["errors"].append(f"{pr_url}: {exc}")
                continue

            is_merged = bool(pdata.get("merged"))
            merge_sha = pdata.get("merge_commit_sha") if is_merged else None
            base_sha = (pdata.get("base") or {}).get("sha")
            pr_record: dict[str, Any] = {
                "url": pr_url,
                "ref_type": rtype,
                "merged": is_merged,
                "merge_commit_sha": merge_sha,
                "base_sha": base_sha,
                "prod_java_files": [],
                "provenance": "PR_MERGE_COMMIT" if merge_sha else "PR_FILES_DIFF_UNCERTAIN",
            }

            if merge_sha and (repo, merge_sha) not in seen_commit_shas:
                seen_commit_shas.add((repo, merge_sha))
                c_api = f"https://api.github.com/repos/{repo}/commits/{merge_sha}"
                try:
                    rc = session.get(c_api, timeout=20)
                    if rc.status_code == 200:
                        cdata = rc.json()
                        parents = cdata.get("parents") or []
                        parent_sha = parents[0]["sha"] if parents else base_sha
                        if parent_sha:
                            pr_record["prod_java_files"] = extract_from_files(
                                repo,
                                parent_sha,
                                cdata.get("files") or [],
                                pr_url,
                                "pull_request",
                                rtype,
                                "PR_MERGE_COMMIT",
                                is_merged=is_merged,
                            )
                except Exception as exc:
                    result["errors"].append(f"{pr_url} merge commit: {exc}")
            elif not merge_sha and base_sha:
                # Unmerged PR: inspect files diff against base.sha, explicitly preserving uncertainty
                files_api = f"https://api.github.com/repos/{repo}/pulls/{pr_num}/files?per_page=100"
                try:
                    rf = session.get(files_api, timeout=20)
                    if rf.status_code == 200:
                        pr_record["prod_java_files"] = extract_from_files(
                            repo,
                            base_sha,
                            rf.json() or [],
                            pr_url,
                            "pull_request",
                            rtype,
                            "PR_UNMERGED_DIFF_UNCERTAIN",
                            is_merged=False,
                        )
                except Exception as exc:
                    result["errors"].append(f"{pr_url} files: {exc}")

            result["prs_checked"].append(pr_record)

        result["ast_methods"] = ast_methods
        if not ast_methods:
            if result["commits_checked"] or result["prs_checked"]:
                result["status"] = "NO_PROD_JAVA_PATCH"
            return result

        # Step 2: Resolve exact Maven dependency versions from the target project
        if not (repo_url and commit_sha):
            result["status"] = "AST_EXTRACTED_NO_PROJECT"
            return result

        maven_res = resolve_project_maven_dependencies(
            repo_url, commit_sha, session, maven_tree_cache
        )
        result["maven_resolution_status"] = maven_res.get("status")
        result["maven_resolution_method"] = maven_res.get("resolution_method")
        result["maven_resolution_completeness"] = maven_res.get("resolution_completeness")
        if maven_res.get("status") != "OK":
            result["status"] = "UNVERIFIED"
            result["errors"].extend(maven_res.get("errors", []))
            return result

        # Match exact affected packages AND sibling modules sharing an affected groupId
        # Preserve module-level artifact ownership and verify OSV affected-version membership
        affected_groups = {p.split(":", 1)[0] for p in affected_pkgs if ":" in p}
        candidate_artifacts: list[tuple[str, str, str]] = []
        seen_coords: set[tuple[str, str, str]] = set()
        artifact_modules: dict[str, list[dict[str, str]]] = {}
        osv_status_by_coord: dict[str, str] = {}

        for dep in maven_res["deps"]:
            ga = f"{dep['group_id']}:{dep['artifact_id']}"
            if ga in affected_pkgs or dep["group_id"] in affected_groups:
                coord = (dep["group_id"], dep["artifact_id"], dep["version"])
                coord_str = f"{coord[0]}:{coord[1]}:{coord[2]}"
                if coord_str not in osv_status_by_coord:
                    osv_status_by_coord[coord_str] = check_osv_affected_version(
                        osv_docs, ga, dep["version"]
                    )
                artifact_modules.setdefault(coord_str, []).append(
                    {"module": dep.get("module", "root"), "scope": dep.get("role", "UNKNOWN")}
                )
                if coord not in seen_coords:
                    seen_coords.add(coord)
                    candidate_artifacts.append(coord)

        result["resolved_target_artifacts"] = [
            f"{g}:{a}:{v}" for g, a, v in candidate_artifacts
        ]
        result["resolved_artifact_records"] = [
            {
                "artifact": f"{g}:{a}:{v}",
                "osv_affected_status": osv_status_by_coord[f"{g}:{a}:{v}"],
                "modules": artifact_modules[f"{g}:{a}:{v}"],
            }
            for g, a, v in candidate_artifacts
        ]
        if not candidate_artifacts:
            if maven_res.get("resolution_completeness") == "COMPLETE":
                result["status"] = "NOT_IN_MAVEN_TREE"
            else:
                result["status"] = "UNVERIFIED"
            return result

        # Step 3: Load all candidate JARs and verify methods while preserving artifact & module ownership
        loaded_coords: list[str] = []
        for g, a, v in candidate_artifacts:
            coord_str = f"{g}:{a}:{v}"
            ok, msg = jar_verifier.load_jar(g, a, v)
            result["jar_load_results"][coord_str] = msg
            if ok:
                loaded_coords.append(coord_str)

        verified_methods: list[dict[str, Any]] = []
        unverified_ast: list[dict[str, Any]] = []
        seen_verified_pairs: set[tuple[str, str]] = set()

        for m in ast_methods:
            matched_any = False
            for coord_str in loaded_coords:
                sigs = jar_verifier.verify_method(
                    coord_str, m["class_fqn"], m["method_name"], m["param_types"]
                )
                for sig in sigs:
                    matched_any = True
                    if (coord_str, sig) not in seen_verified_pairs:
                        seen_verified_pairs.add((coord_str, sig))
                        verified_methods.append(
                            {
                                "soot_signature": sig,
                                "owner_artifact": coord_str,
                                "osv_affected_status": osv_status_by_coord[coord_str],
                                "modules": artifact_modules[coord_str],
                                "class_fqn": m["class_fqn"],
                                "method_name": m["method_name"],
                                "file": m["file"],
                                "commit_url": m["commit_url"],
                                "source_kind": m.get("source_kind", "commit"),
                                "provenance": m.get("provenance", "DIRECT_COMMIT_REF"),
                                "method_existence_status": "JAR_VERIFIED",
                                "vulnerability_confirmation_status": "UNCONFIRMED_DIFF_ONLY",
                            }
                        )
            if not matched_any:
                unverified_ast.append(
                    {
                        "class_fqn": m["class_fqn"],
                        "method_name": m["method_name"],
                        "param_types": m["param_types"],
                        "file": m["file"],
                    }
                )

        partition_jar_matches(result, verified_methods)
        result["unverified_ast_methods"] = unverified_ast

        if maven_res.get("resolution_completeness") != "COMPLETE":
            result["errors"].extend(maven_res.get("errors", []))
        return result
    finally:
        if own_session:
            session.close()


def main() -> None:
    target_ids = set(sys.argv[1:])
    vex_path = REPO_ROOT / "data" / "vex_bench.jsonl"
    java_tasks = []
    for line in vex_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if (row.get("metadata") or {}).get("language") == "java":
            if not target_ids or row["task_id"] in target_ids:
                java_tasks.append(row)

    session = requests.Session()
    session.headers.update(_gh_headers())
    jar_verifier = JarBytecodeVerifier()
    maven_tree_cache: dict[tuple[str, str], dict[str, Any]] = {}

    results = []
    for t in java_tasks:
        res = map_cve_from_diff(
            cve_id=t["cve_id"],
            repo_url=t["repo_url"],
            commit_sha=t["commit_sha"],
            session=session,
            jar_verifier=jar_verifier,
            maven_tree_cache=maven_tree_cache,
        )
        res["task_id"] = t["task_id"]
        res["ground_truth"] = t["ground_truth"]
        res["ground_truth_category"] = t.get("ground_truth_category")
        results.append(res)
        print(
            f"{t['task_id']} | {t['cve_id']} | {res['status']} | "
            f"ast={len(res['ast_methods'])} | uniq_methods={res['unique_verified_methods_count']} | "
            f"pairs={res['verified_method_artifact_pairs_count']} | "
            f"osv_arts={[(a['artifact'], a['osv_affected_status']) for a in res['resolved_artifact_records'][:3]]}",
            flush=True,
        )

    out_name = "results_vex_bench_3_recheck.json" if target_ids else "results_vex_bench_maven_resolved.json"
    out_path = HERE / out_name
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved {out_path}", flush=True)


if __name__ == "__main__":
    main()
