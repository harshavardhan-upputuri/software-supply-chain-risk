"""POM-guided Maven source, test, generated, resource, and ambiguous root classifier.

Parses workspace Maven POMs (inheriting parent properties and build plugins) BEFORE
classifying extracted repository files into production, generated, test, resource,
documentation/build, unsupported, or ambiguous source categories.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


def _windows_maven_path(path: str) -> str:
    """cmd.exe rejects extended drive paths as UNC, unlike Python file APIs."""
    if path.lower().startswith("\\\\?\\unc\\"):
        return "\\\\" + path[8:]
    if re.match(r"^\\\\\?\\[A-Za-z]:\\", path):
        return path[4:]
    return path


_PROP_RE = re.compile(r"\$\{([A-Za-z0-9_.\-]+)\}")

CODEGEN_PLUGIN_HINTS = (
    "antlr4-maven-plugin",
    "antlr3-maven-plugin",
    "protobuf-maven-plugin",
    "openapi-generator-maven-plugin",
    "swagger-codegen-maven-plugin",
    "jaxb2-maven-plugin",
    "maven-jaxb2-plugin",
    "cxf-codegen-plugin",
    "jooq-codegen-maven",
    "avro-maven-plugin",
    "grpc-maven-plugin",
    "javacc-maven-plugin",
    "modello-maven-plugin",
    "xjc-maven-plugin",
    "apt-maven-plugin",
)

SCRIPTED_ROOT_PLUGIN_HINTS = (
    "gmavenplus-plugin",
    "groovy-maven-plugin",
    "exec-maven-plugin",
    "maven-antrun-plugin",
    "kotlin-maven-plugin",
)

UNSUPPORTED_JVM_EXTS = (
    ".kt", ".kts", ".scala", ".groovy", ".gvy", ".jsp", ".jspx",
    ".tag", ".tagx", ".clj", ".cljc", ".aj",
)

MAVEN_RESOURCE_EXTS = (".properties", ".yml", ".yaml", ".conf")
MAVEN_RESOURCE_XML_TOKENS = (
    "applicationcontext", "spring", "logback", "log4j", "persistence.xml",
    "beans.xml", "web.xml", "ehcache", "hibernate.cfg.xml",
)

STANDARD_NON_PROD_DIRS = (
    ".git/", ".github/", ".mvn/", ".m2/", ".idea/", ".vscode/", ".settings/",
    "gradle/wrapper/", "doc/", "docs/", "docs_src/", "doc_src/",
    "site/", "ci/", "venv/", ".venv/", "env/", ".env/",
)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _child(elem: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    if elem is None:
        return None
    for ch in elem:
        if _strip_ns(ch.tag) == name:
            return ch
    return None


def _children(elem: Optional[ET.Element], name: str) -> List[ET.Element]:
    if elem is None:
        return []
    return [ch for ch in elem if _strip_ns(ch.tag) == name]


def _child_text(elem: Optional[ET.Element], name: str) -> str:
    ch = _child(elem, name)
    return ch.text.strip() if (ch is not None and ch.text) else ""


def _norm_rel(path: str) -> str:
    cleaned = (path or "").replace("\\", "/").lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _resolve_dir_token(raw_dir: str, mod_dir: str, props: Dict[str, str]) -> Tuple[str, bool]:
    """Resolve POM `<sourceDirectory>` / `<testSourceDirectory>` relative to repository root."""
    if not raw_dir:
        return "", False
    val = raw_dir.strip().replace("\\", "/")
    # Iteratively interpolate POM properties and basedir placeholders
    base_prefix = f"{mod_dir}/" if mod_dir else ""
    for _ in range(6):
        val = val.replace("${project.basedir}/", base_prefix).replace("${basedir}/", base_prefix)
        val = val.replace("${project.basedir}", mod_dir or ".").replace("${basedir}", mod_dir or ".")
        val = val.replace("${project.build.directory}/", f"{base_prefix}target/")
        val = val.replace("${project.build.directory}", f"{base_prefix}target")
        unresolved = _PROP_RE.findall(val)
        if not unresolved:
            break
        changed = False
        for key in unresolved:
            if key in props and props[key]:
                val = val.replace(f"${{{key}}}", props[key])
                changed = True
        if not changed:
            break

    if _PROP_RE.search(val):
        return val, True

    val = val.strip("/")
    if val in ("", "."):
        return mod_dir, False
    # If val wasn't already rooted with mod_dir, qualify under module directory
    if mod_dir and not (val == mod_dir or val.startswith(mod_dir + "/")):
        val = f"{mod_dir}/{val}"
    # Normalize `..` segments cleanly
    parts: List[str] = []
    for seg in val.split("/"):
        if seg in ("", "."):
            continue
        if seg == ".." and parts:
            parts.pop()
        elif seg != "..":
            parts.append(seg)
    return "/".join(parts), False


@dataclass
class MavenModuleSourceRoots:
    """Resolved source/test/resource/generated roots for a single Maven module POM."""

    pom_path: str
    module_dir: str
    packaging: str = "jar"
    production_source_roots: List[str] = field(default_factory=list)
    test_source_roots: List[str] = field(default_factory=list)
    production_generated_roots: List[str] = field(default_factory=list)
    generated_inputs: Dict[str, str] = field(default_factory=dict)
    test_generated_roots: List[str] = field(default_factory=list)
    production_resource_roots: List[str] = field(default_factory=list)
    test_resource_roots: List[str] = field(default_factory=list)
    unresolved_root_expressions: List[str] = field(default_factory=list)
    uses_codegen_plugins: List[str] = field(default_factory=list)
    uses_scripted_root_plugins: List[str] = field(default_factory=list)

    def to_metadata_dict(self) -> Dict[str, Any]:
        return {
            "pom_path": self.pom_path,
            "module_dir": self.module_dir,
            "packaging": self.packaging,
            "production_source_roots": list(self.production_source_roots),
            "test_source_roots": list(self.test_source_roots),
            "production_generated_roots": list(self.production_generated_roots),
            "test_generated_roots": list(self.test_generated_roots),
            "production_resource_roots": list(self.production_resource_roots),
            "test_resource_roots": list(self.test_resource_roots),
            "unresolved_root_expressions": list(self.unresolved_root_expressions),
            "uses_codegen_plugins": list(self.uses_codegen_plugins),
            "uses_scripted_root_plugins": list(self.uses_scripted_root_plugins),
        }


class MavenSourceClassifier:
    """Classifies full-repository files using parsed Maven module POM build configurations."""

    @classmethod
    def resolve_module_roots(cls, pom_manifests: Dict[str, str]) -> List[MavenModuleSourceRoots]:
        """Parse POM hierarchy (parents first) to extract custom, default, and generated roots."""
        raw_trees: Dict[str, ET.Element] = {}
        for p, xml_text in (pom_manifests or {}).items():
            np = _norm_rel(p)
            if not np.lower().endswith("pom.xml") or np.lower().endswith("dependency-reduced-pom.xml"):
                continue
            try:
                raw_trees[np] = ET.fromstring(xml_text)
            except ET.ParseError:
                continue

        # Sort shallowest first so parent properties are resolved before children
        ordered_poms = sorted(raw_trees.keys(), key=lambda x: (x.count("/"), x))
        ga_to_pom: Dict[Tuple[str, str], str] = {}
        props_by_pom: Dict[str, Dict[str, str]] = {}
        roots_out: List[MavenModuleSourceRoots] = []

        for pom_path in ordered_poms:
            root = raw_trees[pom_path]
            parent_el = _child(root, "parent")
            gid = _child_text(root, "groupId") or _child_text(parent_el, "groupId")
            aid = _child_text(root, "artifactId")
            if gid and aid:
                ga_to_pom[(gid.lower(), aid.lower())] = pom_path

        for pom_path in ordered_poms:
            root = raw_trees[pom_path]
            mod_dir = pom_path.rsplit("/", 1)[0] if "/" in pom_path else ""
            pkg = (_child_text(root, "packaging") or "jar").lower()

            # Inherit properties along workspace parent
            props: Dict[str, str] = {}
            parent_el = _child(root, "parent")
            parent_pom = ""
            if parent_el is not None:
                pg = _child_text(parent_el, "groupId").lower()
                pa = _child_text(parent_el, "artifactId").lower()
                rel_p = _child_text(parent_el, "relativePath") or "../pom.xml"
                cand_parent = _resolve_dir_token(rel_p, mod_dir, {})[0] if rel_p else ""
                parent_pom = cand_parent if cand_parent in props_by_pom else ga_to_pom.get((pg, pa), "")
                if parent_pom in props_by_pom:
                    props.update(props_by_pom[parent_pom])

            props_el = _child(root, "properties")
            if props_el is not None:
                for pchild in props_el:
                    pname = _strip_ns(pchild.tag)
                    if pchild.text is not None:
                        props[pname] = pchild.text.strip()
            props_by_pom[pom_path] = props

            mod_roots = MavenModuleSourceRoots(pom_path=pom_path, module_dir=mod_dir, packaging=pkg)
            prefix = f"{mod_dir}/" if mod_dir else ""
            build_el = _child(root, "build")

            # Custom or default sourceDirectory / testSourceDirectory
            custom_src = _child_text(build_el, "sourceDirectory")
            custom_test = _child_text(build_el, "testSourceDirectory")
            if custom_src:
                res_s, unres = _resolve_dir_token(custom_src, mod_dir, props)
                if unres:
                    mod_roots.unresolved_root_expressions.append(custom_src)
                elif res_s:
                    mod_roots.production_source_roots.append(res_s)
            if f"{prefix}src/main/java" not in mod_roots.production_source_roots and not custom_src:
                mod_roots.production_source_roots.append(f"{prefix}src/main/java")

            if custom_test:
                res_t, unres_t = _resolve_dir_token(custom_test, mod_dir, props)
                if unres_t:
                    mod_roots.unresolved_root_expressions.append(custom_test)
                elif res_t:
                    mod_roots.test_source_roots.append(res_t)
            if f"{prefix}src/test/java" not in mod_roots.test_source_roots and not custom_test:
                mod_roots.test_source_roots.append(f"{prefix}src/test/java")

            # Custom or default <resources> and <testResources>
            res_el = _child(build_el, "resources")
            for r_node in _children(res_el, "resource"):
                rdir = _child_text(r_node, "directory")
                if rdir:
                    rr, unres_r = _resolve_dir_token(rdir, mod_dir, props)
                    if unres_r:
                        mod_roots.unresolved_root_expressions.append(rdir)
                    elif rr and rr not in mod_roots.production_resource_roots:
                        mod_roots.production_resource_roots.append(rr)
            if not mod_roots.production_resource_roots:
                mod_roots.production_resource_roots.append(f"{prefix}src/main/resources")

            tres_el = _child(build_el, "testResources")
            for tr_node in _children(tres_el, "testResource"):
                trdir = _child_text(tr_node, "directory")
                if trdir:
                    trr, unres_tr = _resolve_dir_token(trdir, mod_dir, props)
                    if unres_tr:
                        mod_roots.unresolved_root_expressions.append(trdir)
                    elif trr and trr not in mod_roots.test_resource_roots:
                        mod_roots.test_resource_roots.append(trr)
            if not mod_roots.test_resource_roots:
                mod_roots.test_resource_roots.append(f"{prefix}src/test/resources")

            # Standard generated directories
            mod_roots.production_generated_roots.append(f"{prefix}target/generated-sources")
            mod_roots.test_generated_roots.append(f"{prefix}target/generated-test-sources")

            # Inspect <plugins> for build-helper-maven-plugin, codegen plugins, and scripted root plugins
            # Only recognize checked-in generator outputs when the file trigger
            # and add-source directory agree. Do not activate other profile settings.
            candidates = [root]
            if parent_pom in raw_trees:
                parent = raw_trees[parent_pom]
                if (_child_text(parent, "groupId") == _child_text(parent_el, "groupId")
                        and _child_text(parent, "artifactId") == _child_text(parent_el, "artifactId")
                        and _child_text(parent, "version") == _child_text(parent_el, "version")):
                    candidates.append(parent)
            for candidate in candidates:
                for profile in _children(_child(candidate, "profiles"), "profile"):
                    activation = _child(profile, "activation")
                    trigger = _child_text(_child(activation, "file"), "exists")
                    if not trigger.startswith("src/main/") or not trigger.endswith("-gen-java") or len(activation) != 1:
                        continue
                    for plugin in _children(_child(_child(profile, "build"), "plugins"), "plugin"):
                        if (_child_text(plugin, "artifactId") != "build-helper-maven-plugin"
                                or _child_text(plugin, "inherited") == "false"):
                            continue
                        for ex in _children(_child(plugin, "executions"), "execution"):
                            if (_child_text(_child(ex, "goals"), "goal") == "add-source"
                                    and _child_text(ex, "inherited") != "false"
                                    and _child_text(ex, "phase") == "generate-sources"
                                    and _child_text(_child(_child(ex, "configuration"), "sources"), "source") == trigger):
                                mod_roots.production_generated_roots.append(prefix + trigger)
            filtered = {}
            added = set()
            plugins_containers = [_child(build_el, "plugins"), _child(_child(build_el, "pluginManagement"), "plugins")]
            for p_cont in plugins_containers:
                for pl in _children(p_cont, "plugin"):
                    p_aid = _child_text(pl, "artifactId").lower()
                    if any(hint in p_aid for hint in SCRIPTED_ROOT_PLUGIN_HINTS):
                        if p_aid not in mod_roots.uses_scripted_root_plugins:
                            mod_roots.uses_scripted_root_plugins.append(p_aid)
                    if any(hint in p_aid for hint in CODEGEN_PLUGIN_HINTS):
                        if p_aid not in mod_roots.uses_codegen_plugins:
                            mod_roots.uses_codegen_plugins.append(p_aid)

                    # Extract any common codegen / compiler source-root config tags from plugin or execution configs
                    pl_configs: List[Tuple[ET.Element, Set[str]]] = []
                    direct_cfg = _child(pl, "configuration")
                    if direct_cfg is not None:
                        pl_configs.append((direct_cfg, set()))
                    for ex in _children(_child(pl, "executions"), "execution"):
                        ex_goals = {g.text.strip() for g in _children(_child(ex, "goals"), "goal") if g.text}
                        ecfg = _child(ex, "configuration")
                        if ecfg is not None:
                            pl_configs.append((ecfg, ex_goals))

                    for cfg_el, ex_goals in pl_configs:
                        if (p_cont is plugins_containers[0] and p_aid == "maven-resources-plugin"
                                and "copy-resources" in ex_goals):
                            out, err = _resolve_dir_token(_child_text(cfg_el, "outputDirectory"), mod_dir, props)
                            for resource in _children(_child(cfg_el, "resources"), "resource"):
                                src, bad = _resolve_dir_token(_child_text(resource, "directory"), mod_dir, props)
                                if (out and src and not err and not bad and _child_text(resource, "filtering") == "true"
                                        and src.startswith(prefix + "src/main/") and out.startswith(prefix + "target/")):
                                    filtered[src] = out
                        is_test_phase = any("test" in g.lower() for g in ex_goals)
                        for prod_tag in (
                            "outputDirectory",
                            "generatedSourcesDirectory",
                            "generatedSourceDirectory",
                            "sourcesDirectory",
                            "sourceDir",
                        ):
                            tag_val = _child_text(cfg_el, prod_tag)
                            if tag_val:
                                gd, u_gd = _resolve_dir_token(tag_val, mod_dir, props)
                                if u_gd:
                                    mod_roots.unresolved_root_expressions.append(tag_val)
                                elif gd:
                                    target_list = (
                                        mod_roots.test_generated_roots
                                        if is_test_phase
                                        else (
                                            mod_roots.production_generated_roots
                                            if ("generated" in prod_tag.lower() or "generated" in gd.lower() or p_aid in CODEGEN_PLUGIN_HINTS)
                                            else mod_roots.production_source_roots
                                        )
                                    )
                                    if gd not in target_list:
                                        target_list.append(gd)
                        for test_tag in (
                            "testOutputDirectory",
                            "generatedTestSourcesDirectory",
                            "testSourcesDirectory",
                            "testSourceDir",
                        ):
                            tt_val = _child_text(cfg_el, test_tag)
                            if tt_val:
                                gtd, u_gtd = _resolve_dir_token(tt_val, mod_dir, props)
                                if u_gtd:
                                    mod_roots.unresolved_root_expressions.append(tt_val)
                                elif gtd:
                                    target_list = (
                                        mod_roots.test_generated_roots
                                        if "generated" in test_tag.lower() or "generated" in gtd.lower()
                                        else mod_roots.test_source_roots
                                    )
                                    if gtd not in target_list:
                                        target_list.append(gtd)

                        if p_aid == "build-helper-maven-plugin":
                            srcs = [s.text.strip() for s in _children(_child(cfg_el, "sources"), "source") if s.text]
                            rdirs = [
                                _child_text(r, "directory")
                                for r in _children(_child(cfg_el, "resources"), "resource")
                                if _child_text(r, "directory")
                            ]
                            for sdir in srcs:
                                rs, urs = _resolve_dir_token(sdir, mod_dir, props)
                                if urs:
                                    mod_roots.unresolved_root_expressions.append(sdir)
                                elif rs:
                                    if "add-test-source" in ex_goals or is_test_phase:
                                        if rs not in mod_roots.test_source_roots:
                                            mod_roots.test_source_roots.append(rs)
                                    else:
                                        if "add-source" in ex_goals and p_cont is plugins_containers[0]:
                                            added.add(rs)
                                        if "generated" in rs.lower() or rs.endswith("-gen-java"):
                                            if rs not in mod_roots.production_generated_roots:
                                                mod_roots.production_generated_roots.append(rs)
                                        elif rs not in mod_roots.production_source_roots:
                                            mod_roots.production_source_roots.append(rs)
                            for rdir in rdirs:
                                rr, urr = _resolve_dir_token(rdir, mod_dir, props)
                                if urr:
                                    mod_roots.unresolved_root_expressions.append(rdir)
                                elif rr:
                                    if "add-test-resource" in ex_goals or is_test_phase:
                                        if rr not in mod_roots.test_resource_roots:
                                            mod_roots.test_resource_roots.append(rr)
                                    elif rr not in mod_roots.production_resource_roots:
                                        mod_roots.production_resource_roots.append(rr)

            for src, out in filtered.items():
                if out in added:
                    mod_roots.generated_inputs[src] = out
                    mod_roots.production_generated_roots.append(out)
            roots_out.append(mod_roots)

        return roots_out

    @classmethod
    def discover_effective_source_roots(
        cls,
        snapshot_root: Any,
        module_roots: List[MavenModuleSourceRoots],
        *,
        ambiguous_files: Optional[List[str]] = None,
        run_generate_sources: bool = True,
        timeout_seconds: int = 45,
    ) -> Dict[str, Any]:
        """Use Maven CLI (`help:evaluate` / optional `generate-sources`) to expose dynamic source roots."""
        import os
        import shutil
        import subprocess
        from concurrent.futures import ThreadPoolExecutor, as_completed
        from pathlib import Path

        root_path = Path(snapshot_root) if snapshot_root else None
        if not root_path or not root_path.is_dir():
            return {"method": "XML_ONLY", "updated_modules": 0, "errors": []}

        # Filter to ONLY modules that actually need effective Maven evaluation;
        # avoid treating root aggregator ("") as owning files inside child module directories.
        child_prefixes = tuple(f"{mr.module_dir}/" for mr in module_roots if mr.module_dir)
        amb_list = [_norm_rel(f) for f in (ambiguous_files or []) if f]
        target_modules: List[MavenModuleSourceRoots] = []
        for mr in module_roots:
            mod_prefix = f"{mr.module_dir}/" if mr.module_dir else ""
            if mod_prefix:
                has_amb_in_mod = any(f.startswith(mod_prefix) for f in amb_list)
            else:
                has_amb_in_mod = any(not f.startswith(child_prefixes) for f in amb_list)
            is_root_aggregator = (not mr.module_dir and len(module_roots) > 1 and not has_amb_in_mod)
            if not is_root_aggregator and (
                mr.uses_codegen_plugins or mr.uses_scripted_root_plugins or mr.unresolved_root_expressions or has_amb_in_mod
            ):
                target_modules.append(mr)

        if not target_modules:
            return {"method": "XML_STATIC", "updated_modules": 0, "errors": []}

        mvn_bin = shutil.which("mvn")
        if not mvn_bin:
            return {"method": "XML_ONLY", "updated_modules": 0, "errors": ["Maven CLI unavailable for effective source-root discovery."]}

        updated_modules = 0
        errors: List[str] = []
        method_used = "XML_ONLY"

        def _parse_strings_xml(stdout: str, mod_root: Path) -> List[str]:
            tag_name = "list" if "<list>" in stdout else ("strings" if "<strings>" in stdout else "")
            if not tag_name:
                return []
            start = stdout.find(f"<{tag_name}>")
            end = stdout.rfind(f"</{tag_name}>")
            if start < 0 or end < 0:
                return []
            frag = stdout[start : end + len(f"</{tag_name}>")]
            found_rels: List[str] = []
            try:
                el = ET.fromstring(frag)
                for s_el in _children(el, "string"):
                    if not s_el.text:
                        continue
                    cand_abs = Path(s_el.text.strip())
                    base = root_path
                    if os.name == "nt":
                        base = Path(_windows_maven_path(str(base)))
                        cand_abs = Path(_windows_maven_path(str(cand_abs)))
                    try:
                        rel = cand_abs.resolve().relative_to(base.resolve()).as_posix()
                    except Exception:
                        continue  # A root outside the snapshot is not source evidence.
                    rel = _norm_rel(rel).rstrip("/")
                    if rel and not rel.startswith(".."):
                        found_rels.append(rel)
            except Exception:
                return []
            return found_rels

        def _process_module(mr: MavenModuleSourceRoots) -> Tuple[bool, str, List[str]]:
            pom_abs = root_path / mr.pom_path
            if not pom_abs.is_file():
                return False, "XML_ONLY", []
            mod_abs = pom_abs.parent
            project_args = []
            if os.name == "nt":
                mod_abs = Path(_windows_maven_path(str(mod_abs)))
                if str(mod_abs).startswith("\\\\"):
                    # A real network share cannot be cmd.exe's current directory.
                    project_args = ["-f", str(mod_abs / "pom.xml")]
                    mod_abs = Path(os.environ["SystemRoot"])
            local_errors: List[str] = []
            local_method = "XML_ONLY"
            local_updated = False

            def _eval_expr(expr: str, with_gen: bool) -> Tuple[Optional[List[str]], str]:
                cmd = [mvn_bin, "-o", "-B", "-N", *project_args]
                if with_gen:
                    cmd.extend(["generate-sources", "generate-test-sources"])
                cmd.extend(["help:evaluate", f"-Dexpression={expr}", "-DforceStdout", "-q"])
                try:
                    # Use Popen + taskkill /T on Windows when subprocess.run isn't mocked, preventing orphaned mvn.cmd -> java.exe pipe deadlocks
                    if os.name == "nt" and getattr(subprocess.run, "__module__", "") == "subprocess":
                        proc_p = subprocess.Popen(
                            cmd,
                            cwd=mod_abs,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                        try:
                            out_s, err_s = proc_p.communicate(timeout=timeout_seconds)
                            rc = proc_p.returncode
                        except subprocess.TimeoutExpired:
                            subprocess.run(
                                ["taskkill", "/F", "/T", "/PID", str(proc_p.pid)],
                                capture_output=True,
                                timeout=10,
                            )
                            try:
                                proc_p.communicate(timeout=3)
                            except Exception:
                                proc_p.kill()
                            return None, f"Maven help:evaluate timed out after {timeout_seconds}s"
                        proc = subprocess.CompletedProcess(cmd, rc, out_s, err_s)
                    else:
                        proc = subprocess.run(cmd, cwd=mod_abs, capture_output=True, text=True, timeout=timeout_seconds)
                    if proc.returncode == 0 and ("<list>" in (proc.stdout or "") or "<strings>" in (proc.stdout or "")):
                        return _parse_strings_xml(proc.stdout, mod_abs), ""
                    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
                    errors = [line for line in output.splitlines() if "[ERROR]" in line or "[FATAL]" in line]
                    err_txt = " ".join(errors) or output.strip() or f"exit {proc.returncode}"
                    return None, err_txt[:650]
                except Exception as exc:
                    return None, str(exc)[:220]

            def _is_fatal_offline_err(err_s: str) -> bool:
                low = (err_s or "").lower()
                return any(
                    tok in low
                    for tok in (
                        "offline mode",
                        "has not been downloaded",
                        "non-resolvable parent pom",
                        "non-resolvable import pom",
                        "could not find artifact",
                        "pluginresolutionexception",
                    )
                )

            try_gen = bool(run_generate_sources and (mr.uses_codegen_plugins or mr.uses_scripted_root_plugins or mr.unresolved_root_expressions))
            comp_roots, comp_err = _eval_expr("project.compileSourceRoots", with_gen=try_gen)
            used_gen = try_gen and comp_roots is not None
            if comp_roots is None and try_gen and not _is_fatal_offline_err(comp_err):
                comp_roots, comp_err = _eval_expr("project.compileSourceRoots", with_gen=False)

            if comp_roots is None and _is_fatal_offline_err(comp_err):
                test_roots, test_err = None, ""
            else:
                test_roots, test_err = _eval_expr("project.testCompileSourceRoots", with_gen=False)

            if comp_roots is not None:
                local_method = "MAVEN_GENERATE_AND_EVALUATE" if used_gen else "MAVEN_HELP_EVALUATE"
                changed = False
                for r in comp_roots:
                    if "generated" in r.lower():
                        if r not in mr.production_generated_roots:
                            mr.production_generated_roots.append(r)
                            changed = True
                    elif r not in mr.production_source_roots:
                        mr.production_source_roots.append(r)
                        changed = True
                if changed:
                    local_updated = True
                    mr.unresolved_root_expressions = []
            elif comp_err:
                local_errors.append(f"{mr.pom_path} compileSourceRoots: {comp_err}")

            if test_roots is not None:
                if local_method == "XML_ONLY":
                    local_method = "MAVEN_HELP_EVALUATE"
                for tr in test_roots:
                    if "generated" in tr.lower():
                        if tr not in mr.test_generated_roots:
                            mr.test_generated_roots.append(tr)
                            local_updated = True
                    elif tr not in mr.test_source_roots:
                        mr.test_source_roots.append(tr)
                        local_updated = True
            elif test_err:
                local_errors.append(f"{mr.pom_path} testCompileSourceRoots: {test_err}")

            return local_updated, local_method, local_errors

        if len(target_modules) <= 1:
            for mr in target_modules:
                upd, mth, errs = _process_module(mr)
                if upd:
                    updated_modules += 1
                if mth != "XML_ONLY":
                    method_used = mth
                errors.extend(errs)
        else:
            # Probe first module synchronously when many modules exist to avoid spawning dozens of offline-failing JVMs
            probe_mr = target_modules[0]
            upd0, mth0, errs0 = _process_module(probe_mr)
            if upd0:
                updated_modules += 1
            if mth0 != "XML_ONLY":
                method_used = mth0
            errors.extend(errs0)
            fatal_probe = (
                mth0 == "XML_ONLY"
                and errs0
                and any(
                    tok in errs0[0].lower()
                    for tok in ("offline mode", "has not been downloaded", "non-resolvable parent pom",
                                "non-resolvable import pom", "pluginresolutionexception", "timed out")
                )
            )
            if not fatal_probe:
                with ThreadPoolExecutor(max_workers=min(4, len(target_modules) - 1)) as ex:
                    futs = [ex.submit(_process_module, mr) for mr in target_modules[1:]]
                    for fut in as_completed(futs):
                        upd, mth, errs = fut.result()
                        if upd:
                            updated_modules += 1
                        if mth == "MAVEN_GENERATE_AND_EVALUATE" or (mth != "XML_ONLY" and method_used == "XML_ONLY"):
                            method_used = mth
                        errors.extend(errs)

        return {"method": method_used, "updated_modules": updated_modules, "errors": errors}

    @classmethod
    def classify_repository_files(
        cls,
        all_files: List[str],
        pom_manifests: Dict[str, str],
        binary_files: Optional[Set[str]] = None,
        *,
        precomputed_module_roots: Optional[List[MavenModuleSourceRoots]] = None,
    ) -> Dict[str, Any]:
        """Classify every inventoried file against parsed Maven module source/test/generated roots."""
        module_roots = precomputed_module_roots if precomputed_module_roots is not None else cls.resolve_module_roots(pom_manifests)
        bin_set = {_norm_rel(b) for b in (binary_files or set())}

        # Pre-index roots longest-first so nested custom roots win over parent directories
        root_rules: List[Tuple[str, str, str]] = []  # (root_prefix_lower, category, owner_pom)
        unresolved_exprs: List[str] = []
        templates = {}
        inventory = {_norm_rel(p) for p in all_files}
        for mr in module_roots:
            for src, out in mr.generated_inputs.items():
                for name in inventory:
                    if name.startswith(src + "/") and name.endswith(".java"):
                        templates[name] = (src, mr.pom_path)
                        if out + name[len(src):] not in inventory:
                            unresolved_exprs.append("missing filtered output for " + name)
            unresolved_exprs.extend(mr.unresolved_root_expressions)
            for r in mr.test_generated_roots:
                root_rules.append((r.lower().rstrip("/"), "TEST_GENERATED", mr.pom_path))
            for r in mr.test_source_roots:
                root_rules.append((r.lower().rstrip("/"), "TEST_SOURCE", mr.pom_path))
            for r in mr.test_resource_roots:
                root_rules.append((r.lower().rstrip("/"), "TEST_RESOURCE", mr.pom_path))
            for r in mr.production_generated_roots:
                root_rules.append((r.lower().rstrip("/"), "PRODUCTION_GENERATED", mr.pom_path))
            for r in mr.production_source_roots:
                root_rules.append((r.lower().rstrip("/"), "PRODUCTION_MAIN", mr.pom_path))
            for r in mr.production_resource_roots:
                root_rules.append((r.lower().rstrip("/"), "PRODUCTION_RESOURCE", mr.pom_path))

        root_rules.sort(key=lambda t: len(t[0]), reverse=True)
        has_pom_roots = len(module_roots) > 0

        manifests: List[str] = []
        production_java_files: List[str] = []
        generated_java_files: List[str] = []
        test_java_files: List[str] = []
        resource_files: List[str] = []
        test_resource_files: List[str] = []
        unsupported_files: List[str] = []
        ambiguous_java_files: List[str] = []
        doc_or_build_files: List[str] = []
        per_file_classification: Dict[str, Dict[str, Any]] = {}

        def _match_root(low_path: str) -> Optional[Tuple[str, str, str]]:
            for root_p, cat, pom_p in root_rules:
                if root_p and (low_path == root_p or low_path.startswith(root_p + "/")):
                    return root_p, cat, pom_p
            return None

        for raw_p in sorted(all_files):
            rel = _norm_rel(raw_p)
            low = rel.lower()

            if rel in bin_set:
                per_file_classification[rel] = {"category": "BINARY", "is_production": False}
                continue

            if low == "pom.xml" or low.endswith("/pom.xml") or low.endswith("/dependency-reduced-pom.xml") or low == "dependency-reduced-pom.xml":
                manifests.append(rel)
                per_file_classification[rel] = {"category": "POM_MANIFEST", "is_production": False}
                continue

            # Ignore explicit VCS/IDE/docs/repo scaffolding directories ONLY if not inside a configured POM root
            matched = _match_root(low)
            if matched is None and any(low.startswith(d) or f"/{d}" in low for d in STANDARD_NON_PROD_DIRS):
                doc_or_build_files.append(rel)
                per_file_classification[rel] = {"category": "DOC_OR_BUILD_NON_CODE", "is_production": False}
                continue

            is_java = low.endswith(".java")
            is_unsup = low.endswith(UNSUPPORTED_JVM_EXTS)
            is_res = (
                "/meta-inf/services/" in f"/{low}"
                or low.endswith(MAVEN_RESOURCE_EXTS)
                or (
                    low.endswith(".xml")
                    and not low.endswith("pom.xml")
                    and (any(t in low.rsplit("/", 1)[-1] for t in MAVEN_RESOURCE_XML_TOKENS) or "/resources/" in f"/{low}")
                )
            )

            if rel in templates:
                src, pom = templates[rel]
                per_file_classification[rel] = dict(category="PRODUCTION_GENERATED_INPUT", root=src,
                                                    pom=pom, is_production=False)
                continue
            if matched is not None:
                root_p, cat, owner_pom = matched
                if cat == "TEST_SOURCE" or cat == "TEST_GENERATED":
                    if is_java:
                        test_java_files.append(rel)
                    per_file_classification[rel] = {"category": cat, "root": root_p, "pom": owner_pom, "is_production": False}
                elif cat == "TEST_RESOURCE":
                    test_resource_files.append(rel)
                    per_file_classification[rel] = {"category": cat, "root": root_p, "pom": owner_pom, "is_production": False}
                elif cat == "PRODUCTION_GENERATED":
                    if is_java:
                        generated_java_files.append(rel)
                        production_java_files.append(rel)
                    elif is_unsup:
                        unsupported_files.append(rel)
                    elif is_res:
                        resource_files.append(rel)
                    per_file_classification[rel] = {"category": cat, "root": root_p, "pom": owner_pom, "is_production": True}
                elif cat == "PRODUCTION_MAIN":
                    # Files inside an explicit/standard production source root stay PRODUCTION_MAIN
                    # even when Java package names contain `/test/`, `/mock/`, or `/fixture/`.
                    if is_java:
                        production_java_files.append(rel)
                    elif is_unsup:
                        unsupported_files.append(rel)
                    elif is_res:
                        resource_files.append(rel)
                    per_file_classification[rel] = {"category": cat, "root": root_p, "pom": owner_pom, "is_production": True}
                elif cat == "PRODUCTION_RESOURCE":
                    if is_res:
                        resource_files.append(rel)
                    elif is_java:
                        # Rare java inside resource root -> analyze conservatively
                        production_java_files.append(rel)
                    per_file_classification[rel] = {"category": cat, "root": root_p, "pom": owner_pom, "is_production": True}
                continue

            # Fallback directory patterns when POM root wasn't matched directly
            if any(
                low.startswith(td) or f"/{td}" in low
                for td in ("src/test/", "src/it/", "test/", "tests/", "testing/", "integration-tests/", "e2e/", "testdata/", "fixtures/")
            ):
                if is_java:
                    test_java_files.append(rel)
                elif is_res:
                    test_resource_files.append(rel)
                per_file_classification[rel] = {"category": "TEST_SOURCE", "is_production": False}
            elif any(f"/{gd}" in f"/{low}" for gd in ("generated-sources/",)):
                if is_java:
                    generated_java_files.append(rel)
                    production_java_files.append(rel)
                elif is_unsup:
                    unsupported_files.append(rel)
                per_file_classification[rel] = {"category": "PRODUCTION_GENERATED", "is_production": True}
            elif any(low.startswith(dd) or f"/{dd}" in low for dd in ("examples/", "example/", "demo/", "demos/", "sample/", "samples/", "benchmark/", "benchmarks/", "target/", "build/")):
                doc_or_build_files.append(rel)
                per_file_classification[rel] = {"category": "DOC_OR_BUILD_NON_CODE", "is_production": False}
            elif is_java:
                # Ambiguous root when POM exists yet Java file falls outside known module source/test roots
                if has_pom_roots:
                    ambiguous_java_files.append(rel)
                    production_java_files.append(rel)
                    per_file_classification[rel] = {"category": "AMBIGUOUS_SOURCE_ROOT", "is_production": True, "ambiguous": True}
                else:
                    production_java_files.append(rel)
                    per_file_classification[rel] = {"category": "UNROOTED_JAVA_SOURCE", "is_production": True}
            elif is_unsup:
                unsupported_files.append(rel)
                per_file_classification[rel] = {"category": "UNSUPPORTED_SOURCE", "is_production": True}
            elif is_res:
                resource_files.append(rel)
                per_file_classification[rel] = {"category": "PRODUCTION_RESOURCE", "is_production": True}
            else:
                doc_or_build_files.append(rel)
                per_file_classification[rel] = {"category": "NON_CODE_OTHER", "is_production": False}

        has_scripted_risk = any(bool(mr.uses_scripted_root_plugins) for mr in module_roots)
        has_ambiguous_roots = bool(ambiguous_java_files or unresolved_exprs or (has_scripted_risk and not module_roots))

        return {
            "manifests": manifests,
            "production_java_files": production_java_files,
            "generated_java_files": generated_java_files,
            "generated_input_java_files": sorted(templates),
            "test_java_files": test_java_files,
            "resource_files": resource_files,
            "test_resource_files": test_resource_files,
            "unsupported_files": unsupported_files,
            "ambiguous_java_files": ambiguous_java_files,
            "doc_or_build_files": doc_or_build_files,
            "unresolved_root_expressions": unresolved_exprs,
            "has_ambiguous_roots": has_ambiguous_roots,
            "module_roots": [mr.to_metadata_dict() for mr in module_roots],
            "file_classification": per_file_classification,
        }
