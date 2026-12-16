"""Module for Entry-Point-to-Sink Path Traversal (Reachability Solver).

Executes graph traversal over an IntraProjectCallGraph to determine whether
a directed execution path exists from any application Entry Point to a Target Vulnerable Sink.
Generates an auditable "Call Chain Certificate" or proves disconnection (Dead Code).
"""

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Set, Any, Optional

from .call_graph_builder import IntraProjectCallGraph, CallGraphNode


@dataclass
class CallChainHop:
    """Represents a single step in an execution call chain."""
    step_number: int
    node_id: str
    function_name: str
    file_path: str
    line_number: int
    is_entry_point: bool = False
    is_sink_caller: bool = False
    sink_symbol_invoked: Optional[str] = None
    sink_call_line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step": self.step_number,
            "node_id": self.node_id,
            "function": self.function_name,
            "file": self.file_path,
            "line": self.line_number,
            "is_entry_point": self.is_entry_point,
            "is_sink_caller": self.is_sink_caller,
            "sink_symbol": self.sink_symbol_invoked,
            "sink_call_line": self.sink_call_line,
        }


@dataclass
class ReachabilityPathResult:
    """Outcome of path traversal from Entry Points to Target Sink."""
    is_reachable: bool
    verdict: str  # "REACHABLE", "UNREACHABLE", "DEAD_CODE_PRUNED", "UNVERIFIED"
    target_symbols: List[str]
    call_chain: List[CallChainHop] = field(default_factory=list)
    call_chain_string: str = ""
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_reachable": self.is_reachable,
            "verdict": self.verdict,
            "target_symbols": self.target_symbols,
            "call_chain": [h.to_dict() for h in self.call_chain],
            "call_chain_string": self.call_chain_string,
            "evidence": self.evidence,
        }


class ReachabilityPathSolver:
    """Solves reachability by traversing IntraProjectCallGraph from Entry Points to Sinks."""

    @staticmethod
    def _get_symbol_index(call_graph: IntraProjectCallGraph) -> Dict[str, List[Dict[str, Any]]]:
        """Build and cache a lowercase symbol -> [{caller_id, line, receiver, receiver_class}] index."""
        cached = getattr(call_graph, "_symbol_callers_index", None)
        if cached is not None:
            return cached

        index: Dict[str, List[Dict[str, Any]]] = {}
        for caller_id, ext_calls in call_graph.external_calls.items():
            for call in ext_calls:
                call_symbol = call.get("symbol", "")
                if not call_symbol:
                    continue
                entry = {
                    "symbol": call_symbol,
                    "caller_id": caller_id,
                    "line": call.get("line", 0),
                    "receiver": call.get("receiver", ""),
                    "receiver_class": call.get("receiver_class", ""),
                }
                sym_low = call_symbol.lower()
                simple_low = sym_low.split(".")[-1]
                index.setdefault(sym_low, []).append(entry)
                if simple_low != sym_low:
                    index.setdefault(simple_low, []).append(entry)

        setattr(call_graph, "_symbol_callers_index", index)
        return index

    @staticmethod
    def _resolve_receiver_class(
        call_graph: IntraProjectCallGraph,
        caller_file: str,
        receiver: str,
        receiver_class: str,
        *,
        caller_id: str = "",
    ) -> str:
        """Return the best-known receiver class name (or FQN) scoped to caller method/file."""
        if receiver_class:
            return receiver_class
        if receiver and receiver != "<CHAIN>":
            if caller_id:
                m_vars = getattr(call_graph, "method_var_types", {}).get(caller_id, {})
                if receiver in m_vars:
                    return m_vars[receiver]
            var_types = call_graph.file_var_types.get(caller_file, {})
            if receiver in var_types:
                return var_types[receiver]
        return ""

    @staticmethod
    def _unshade_class_name(cls_name: str, explicit_relocations: Optional[List[Dict[str, str]]] = None) -> str:
        """Transpose a shaded class/FQN back to its original package path using explicit POM relocations."""
        if not cls_name or not explicit_relocations:
            return cls_name
        low = cls_name.lower()
        for rule in explicit_relocations:
            pat = (rule.get("pattern") or "").strip().rstrip(".")
            shaded = (rule.get("shaded_pattern") or "").strip().rstrip(".")
            if not pat or not shaded:
                continue
            sh_low = shaded.lower()
            if low == sh_low:
                return pat
            if low.startswith(sh_low + "."):
                return f"{pat}{cls_name[len(shaded):]}"
        return cls_name

    @classmethod
    def _class_matches_required(
        cls,
        resolved_cls: str,
        req_class: str,
        *,
        req_full_cls: str = "",
        explicit_relocations: Optional[List[Dict[str, str]]] = None,
    ) -> bool:
        """Check whether a call's resolved class matches the qualified sink's required class (including shaded names)."""
        if not req_class and not req_full_cls:
            return True
        if not resolved_cls:
            return False
        candidates = [resolved_cls]
        unshaded = cls._unshade_class_name(resolved_cls, explicit_relocations)
        if unshaded and unshaded != resolved_cls:
            candidates.append(unshaded)

        req_low = req_class.lower() if req_class else ""
        full_low = req_full_cls.lower() if req_full_cls else ""
        for cand in candidates:
            c_low = cand.lower()
            if full_low and "." in c_low and c_low.split(".")[0].islower():
                if c_low == full_low or c_low.endswith("." + full_low):
                    return True
            if req_low and (c_low == req_low or c_low.endswith("." + req_low) or req_low.endswith("." + c_low)):
                if full_low and "." in c_low and c_low.split(".")[0].islower():
                    # Both have packages; verify package matches full_low unless same simple class unshaded
                    if not (c_low == full_low or c_low.endswith("." + req_low) and c_low.rsplit(".", 1)[0] == full_low.rsplit(".", 1)[0]):
                        continue
                return True
        return False

    @classmethod
    def _resolves_to_package(
        cls,
        call_graph: IntraProjectCallGraph,
        caller_file: str,
        receiver: str,
        receiver_class: str,
        package_name: str,
        ecosystem: str = "MAVEN",
        *,
        layer2_evidence: Optional[Dict[str, Any]] = None,
        caller_id: str = "",
    ) -> Optional[bool]:
        """Resolve a call's receiver class using unified Layer 2 evidence (or legacy fallback)."""
        if not package_name:
            return True

        if receiver == "<CHAIN>":
            return None

        cls_name = cls._resolve_receiver_class(
            call_graph, caller_file, receiver, receiver_class, caller_id=caller_id
        )
        file_imps = call_graph.file_imports.get(caller_file, {})
        explicit = file_imps.get("explicit", {})
        wildcards = file_imps.get("wildcards", [])

        from .layer2_import_analyzer import Layer2ImportAnalyzer

        if layer2_evidence is not None and (ecosystem or "").upper() == "MAVEN":
            is_verified = bool(layer2_evidence.get("is_mapping_verified", False))
            exact_pkgs = {p.lower() for p in layer2_evidence.get("exact_packages", []) if p}
            pref_cands = {p.lower() for p in layer2_evidence.get("prefix_candidates", []) if p}
            reloc_prefs = {p.lower().rstrip(".") for p in layer2_evidence.get("relocated_prefixes", []) if p}
            heur_prefs = {p.lower() for p in layer2_evidence.get("heuristic_prefixes", []) if p}
            jar_classes = {
                k.lower(): set(v)
                for k, v in (layer2_evidence.get("jar_classes_by_package") or {}).items()
            }
            project_classes = {
                k.lower(): set(v)
                for k, v in (layer2_evidence.get("project_classes_by_pkg") or {}).items()
            }
            ambiguous_pkgs = {p.lower() for p in layer2_evidence.get("ambiguous_packages", []) if p}
            same_pkg_refs = layer2_evidence.get("same_package_references", []) or []
            ambiguous_same_pkg = layer2_evidence.get("ambiguous_same_package_references", []) or []

            verified_prefs = pref_cands | reloc_prefs
            if not (exact_pkgs or verified_prefs or heur_prefs):
                return None

            def _matches_verified(fqn_val: str, is_wild: bool = False) -> bool:
                return Layer2ImportAnalyzer._matches_java_target(
                    fqn_val, exact_pkgs, verified_prefs, is_wildcard=is_wild
                )

            def _matches_heur(fqn_val: str, is_wild: bool = False) -> bool:
                return bool(heur_prefs) and Layer2ImportAnalyzer._matches_java_target(
                    fqn_val, set(), heur_prefs, is_wildcard=is_wild
                )

            if not cls_name:
                return None

            root_cls = cls_name.split(".")[0]
            simple_cls = cls_name.split(".")[-1]
            java_lang_builtins = {
                "String", "Integer", "Long", "Double", "Float", "Boolean", "Byte", "Short",
                "Character", "Object", "Class", "System", "Math", "Thread", "Runnable",
                "Exception", "RuntimeException", "Throwable", "Error", "StringBuilder", "StringBuffer",
            }

            if root_cls in java_lang_builtins and root_cls not in explicit:
                return False

            # 1. Explicit FQN call / type
            if "." in cls_name and root_cls[:1].islower():
                if _matches_verified(cls_name, is_wild=False):
                    if not is_verified:
                        return None
                    pkg_part = cls_name.rsplit(".", 1)[0].lower()
                    if pkg_part in ambiguous_pkgs:
                        return None
                    if pkg_part in jar_classes and simple_cls not in jar_classes[pkg_part]:
                        return False
                    return True
                if _matches_heur(cls_name, is_wild=False):
                    return None
                return False if is_verified else None

            # 2. Explicit or static import in file
            if root_cls in explicit:
                fqn = explicit[root_cls]
                if _matches_verified(fqn, is_wild=False):
                    if not is_verified:
                        return None
                    pkg_part = fqn.rsplit(".", 1)[0].lower() if "." in fqn else ""
                    if pkg_part in ambiguous_pkgs:
                        return None
                    if pkg_part in jar_classes and simple_cls not in jar_classes[pkg_part]:
                        return False
                    return True
                if _matches_heur(fqn, is_wild=False):
                    return None
                return False

            # 3. Wildcard import
            for w in wildcards:
                if _matches_verified(w, is_wild=True):
                    if not is_verified:
                        return None
                    w_low = w.lower()
                    if w_low in ambiguous_pkgs:
                        return None
                    if w_low in jar_classes:
                        if simple_cls not in jar_classes[w_low]:
                            continue
                    elif simple_cls in project_classes.get(w_low, set()):
                        continue
                    return True
                if _matches_heur(w, is_wild=True):
                    return None

            # 4. Same-package reference (using Layer 2 ownership evidence & CallGraph file_packages)
            caller_pkg = (getattr(call_graph, "file_packages", {}).get(caller_file, "") or "").strip().lower()
            if caller_pkg:
                for amb in ambiguous_same_pkg:
                    if (
                        amb.get("package", "").strip().lower() == caller_pkg
                        and amb.get("class_name") == simple_cls
                    ):
                        return None
                for sp in same_pkg_refs:
                    if (
                        sp.get("file") == caller_file
                        and sp.get("class_name") == simple_cls
                    ):
                        return True if is_verified else None
                if _matches_verified(caller_pkg, is_wild=True):
                    if not is_verified:
                        return None
                    if caller_pkg in ambiguous_pkgs:
                        return None
                    if caller_pkg in jar_classes:
                        return simple_cls in jar_classes[caller_pkg]
                    if simple_cls in project_classes.get(caller_pkg, set()):
                        return False
                    return None
                if _matches_heur(caller_pkg, is_wild=True):
                    return None
                # Positively declared local project class in a non-dependency package
                if simple_cls in project_classes.get(caller_pkg, set()) and not any(
                    _matches_verified(w, is_wild=True) or _matches_heur(w, is_wild=True)
                    for w in wildcards
                ):
                    return False

            return None

        # Legacy fallback path when Layer 2 evidence wasn't supplied directly
        candidates = Layer2ImportAnalyzer.get_import_candidates(package_name, ecosystem=ecosystem)
        if not candidates:
            return None

        # Python module-level call: e.g. `import yaml` -> `yaml.load(data)`
        if not cls_name and receiver and receiver in explicit:
            fqn_low = explicit[receiver].lower()
            return any(fqn_low.startswith(c) for c in candidates)

        if not cls_name:
            return None

        # Already FQN (e.g. com.fasterxml.jackson.core.JsonFactory)
        if "." in cls_name and cls_name.split(".")[0].islower():
            fqn_low = cls_name.lower()
            return any(fqn_low.startswith(c) for c in candidates)

        root_cls = cls_name.split(".")[0]
        if root_cls in explicit:
            fqn_low = explicit[root_cls].lower()
            return any(fqn_low.startswith(c) for c in candidates)

        # Wildcard import check (exclude standard java.lang built-in types)
        java_lang_builtins = {
            "String", "Integer", "Long", "Double", "Float", "Boolean", "Byte", "Short",
            "Character", "Object", "Class", "System", "Math", "Thread", "Runnable",
            "Exception", "RuntimeException", "Throwable", "Error", "StringBuilder", "StringBuffer",
        }
        if root_cls not in java_lang_builtins:
            for w in wildcards:
                w_low = w.lower()
                if any(w_low.startswith(c) for c in candidates):
                    return True

        return None

    _DYNAMIC_REFLECTION_MARKERS = {
        "Class.forName",
        "getDeclaredMethod",
        "ReflectLookup",
        "Method.invoke",
        "MethodHandles",
        "ServiceLoader",
        "ServiceLoader.load",
        "Proxy.newProxyInstance",
        "ClassLoader.loadClass",
        "ContextClassLoader",
        "SpringReflection",
        "getBean",
        "DriverManager.getConnection",
        "Security.addProvider",
        "getattr",
        "eval",
        "exec",
        "__import__",
        "import_module",
    }

    _METHOD_DI_ANNOTATIONS = {
        "Scheduled", "Schedules", "EventListener", "TransactionalEventListener",
        "PostConstruct", "PreDestroy", "Bean", "Autowired", "Inject", "Resource",
        "Async", "KafkaListener", "RabbitListener", "JmsListener", "SqsListener",
        "StreamListener", "MessageMapping", "GetMapping", "PostMapping", "PutMapping",
        "DeleteMapping", "PatchMapping", "RequestMapping", "Path", "GET", "POST",
        "PUT", "DELETE", "PATCH", "ExceptionHandler", "InitBinder", "ModelAttribute",
    }

    _FRAMEWORK_BEAN_CLASS_ANNS = {
        "Service", "Component", "Repository", "Configuration", "Controller",
        "RestController", "Aspect", "WebFilter", "WebServlet", "WebListener",
        "ManagedBean", "Named", "SpringBootApplication",
    }

    @staticmethod
    def _get_bfs_tree(
        call_graph: IntraProjectCallGraph, sources: List[str]
    ) -> tuple[Dict[str, Optional[str]], Dict[str, int]]:
        """Run and cache a single multi-source BFS (parent_map, depth_map) per call graph."""
        cache_dict = getattr(call_graph, "_bfs_tree_cache", None)
        if cache_dict is None:
            cache_dict = {}
            setattr(call_graph, "_bfs_tree_cache", cache_dict)
        cache_key = tuple(sources)
        if cache_key in cache_dict:
            return cache_dict[cache_key]

        parent_map: Dict[str, Optional[str]] = {}
        depth_map: Dict[str, int] = {}
        queue = deque()

        for s in sources:
            if s not in parent_map:
                parent_map[s] = None
                depth_map[s] = 0
                queue.append(s)

        while queue:
            curr = queue.popleft()
            curr_depth = depth_map[curr]
            for neighbor in call_graph.adjacency.get(curr, []):
                if neighbor not in parent_map:
                    parent_map[neighbor] = curr
                    depth_map[neighbor] = curr_depth + 1
                    queue.append(neighbor)

        result = (parent_map, depth_map)
        cache_dict[cache_key] = result
        return result

    @classmethod
    def solve(
        cls,
        call_graph: IntraProjectCallGraph,
        target_symbols: List[str],
        package_name: str = "",
        imported_files: Optional[Set[str]] = None,
        has_package_manifest: bool = False,
        is_scan_complete: bool = True,
        dependency_type: str = "DIRECT",
        scan_gaps: Optional[List[str]] = None,
        layer2_evidence: Optional[Dict[str, Any]] = None,
    ) -> ReachabilityPathResult:
        """Finds the shortest execution path from any Entry Point to a Target Sink."""
        from .vulnerability_sink_extractor import GENERIC_STOPWORDS

        cleaned_targets = [
            s.strip()
            for s in (target_symbols or [])
            if s and len(s.strip()) > 1 and s.strip().lower() not in GENERIC_STOPWORDS
        ]

        if not cleaned_targets:
            return ReachabilityPathResult(
                is_reachable=False,
                verdict="UNVERIFIED",
                target_symbols=[],
                evidence=(
                    "No specific vulnerable method or symbol identified in CVE advisory. "
                    "Insufficient sink evidence to establish reachability or unreachability."
                ),
            )

        parse_failed = list(getattr(call_graph, "parse_failed_files", []) or [])
        dyn_dispatch = dict(getattr(call_graph, "dynamic_dispatch_files", {}) or {})
        incomplete_reasons = list(scan_gaps or [])
        if not is_scan_complete and not incomplete_reasons:
            incomplete_reasons.append("Source repository scan was truncated or skipped files.")
        if not call_graph.nodes:
            incomplete_reasons.append("Call graph contains no parsed functions or methods.")
        if parse_failed:
            incomplete_reasons.append(
                f"Call graph parser failed or was incomplete on {len(parse_failed)} file(s): {', '.join(parse_failed[:3])}."
            )

        explicit_relocs: List[Dict[str, str]] = []
        if layer2_evidence is not None:
            explicit_relocs = list(layer2_evidence.get("explicit_relocations", []) or [])
            if layer2_evidence.get("scan_incomplete"):
                incomplete_reasons.append("Layer 2 reported incomplete source repository scanning.")
            if not layer2_evidence.get("is_parse_complete", True):
                l2_pf = layer2_evidence.get("parse_failed_files", []) or []
                incomplete_reasons.append(
                    f"Layer 2 Java CST parsing was incomplete ({', '.join(l2_pf[:3]) or 'parser fallback'})."
                )
            if not layer2_evidence.get("is_mapping_verified", True) or layer2_evidence.get("is_heuristic_only", False):
                incomplete_reasons.append(
                    f"Layer 2 package ownership for '{package_name}' is unverified or heuristic-only "
                    f"(artifact_status={layer2_evidence.get('artifact_resolution_status', 'UNKNOWN')})."
                )
            if layer2_evidence.get("has_ambiguous_ownership"):
                incomplete_reasons.append("Layer 2 detected ambiguous class or package ownership.")

        # 1. Locate all nodes that directly call the target vulnerable symbol via O(1) index,
        #    requiring the receiver class to resolve via Layer 2 evidence / imports.
        sym_index = cls._get_symbol_index(call_graph)
        sink_callers: Dict[str, Dict[str, Any]] = {}
        unverified_callers: List[Dict[str, Any]] = []
        eco = (
            "MAVEN"
            if (":" in (package_name or "") or any(k.endswith(".java") for k in call_graph.file_imports.keys()))
            else "PYPI"
        )

        for tgt in cleaned_targets:
            # Parse class-qualified sink (e.g. `pkg.Class.member` or `Class.member` or `Class`)
            parts = tgt.split(".")
            member_sym = parts[-1]
            req_full_cls = ""
            if len(parts) >= 2:
                if member_sym[0:1].isupper() and parts[-2][0:1].isupper():
                    req_class = f"{parts[-2]}.{member_sym}"
                    if len(parts) >= 3 and parts[0][0:1].islower():
                        req_full_cls = tgt
                elif member_sym[0:1].isupper():
                    req_class = member_sym
                    if parts[0][0:1].islower():
                        req_full_cls = tgt
                else:
                    req_class = parts[-2]
                    if parts[0][0:1].islower():
                        req_full_cls = ".".join(parts[:-1])
            else:
                req_class = member_sym if member_sym[0:1].isupper() else ""

            for entry in sym_index.get(member_sym.lower(), ()):
                if eco == "MAVEN" and entry["symbol"].split(".")[-1] != member_sym:
                    continue
                caller_id = entry["caller_id"]
                caller_file = caller_id.split("::", 1)[0]
                if imported_files is not None and caller_file not in imported_files:
                    continue

                resolved_cls = cls._resolve_receiver_class(
                    call_graph,
                    caller_file,
                    entry.get("receiver", ""),
                    entry.get("receiver_class", ""),
                    caller_id=caller_id,
                )
                # Qualify simple receiver class using file's explicit import if available (for relocation / FQN verification)
                qual_cls = resolved_cls
                file_explicit = (call_graph.file_imports.get(caller_file) or {}).get("explicit", {})
                if qual_cls and "." not in qual_cls and qual_cls in file_explicit:
                    qual_cls = file_explicit[qual_cls]

                resolved = cls._resolves_to_package(
                    call_graph=call_graph,
                    caller_file=caller_file,
                    receiver=entry.get("receiver", ""),
                    receiver_class=entry.get("receiver_class", ""),
                    package_name=package_name,
                    ecosystem=eco,
                    layer2_evidence=layer2_evidence,
                    caller_id=caller_id,
                )
                class_ok = (
                    cls._class_matches_required(
                        qual_cls or resolved_cls,
                        req_class,
                        req_full_cls=req_full_cls,
                        explicit_relocations=explicit_relocs,
                    )
                    if (req_class and eco == "MAVEN")
                    else True
                )

                if resolved is True and class_ok:
                    if caller_id not in sink_callers:
                        sink_callers[caller_id] = {"symbol": tgt, "line": entry["line"]}
                elif resolved is False:
                    # Receiver explicitly resolved to a DIFFERENT external or project-owned package/class
                    continue
                elif resolved is True and (qual_cls or resolved_cls) and not class_ok:
                    # Resolved to target package, but positively identified as a different non-subclass class
                    hierarchy = getattr(call_graph, "class_hierarchy", {}) or {}
                    simple_res = (qual_cls or resolved_cls).split(".")[-1]
                    req_simple = req_class.split(".")[-1]
                    res_sups = hierarchy.get("extends", {}).get(simple_res, [])
                    if req_simple in res_sups:
                        if caller_id not in sink_callers:
                            sink_callers[caller_id] = {"symbol": tgt, "line": entry["line"]}
                    continue
                else:
                    unverified_callers.append({
                        "caller_id": caller_id,
                        "symbol": tgt,
                        "line": entry["line"],
                        "receiver": entry.get("receiver", ""),
                        "receiver_class": qual_cls or resolved_cls or entry.get("receiver_class", ""),
                        "resolved": resolved,
                    })

        # If bare-name call(s) exist in imported files, but none resolve to package_name -> UNVERIFIED
        if not sink_callers and unverified_callers:
            first_uv = unverified_callers[0]
            return ReachabilityPathResult(
                is_reachable=False,
                verdict="UNVERIFIED",
                target_symbols=cleaned_targets,
                evidence=(
                    f"Call to '{first_uv['symbol']}' in '{first_uv['caller_id']}' (line {first_uv['line']}) "
                    f"could not be resolved to package '{package_name}' "
                    f"(receiver='{first_uv['receiver']}', class='{first_uv['receiver_class']}')."
                ),
            )

        # If no function in the project calls the target symbol, only prove UNREACHABLE when evidence is complete
        if not sink_callers:
            if call_graph.unresolved_dispatch_sites:
                incomplete_reasons.append("Unresolved dispatch prevents proving call absence.")
            dep_kind = (dependency_type or "DIRECT").upper()
            if dep_kind in ("TRANSITIVE", "UNKNOWN"):
                return ReachabilityPathResult(
                    is_reachable=False,
                    verdict="UNVERIFIED",
                    target_symbols=cleaned_targets,
                    evidence=(
                        f"Vulnerable symbol(s) {cleaned_targets[:3]} not called directly in project code, "
                        f"but '{package_name}' is a {dep_kind.lower()} dependency whose intermediate call paths were not inspected."
                    ),
                )

            if incomplete_reasons:
                return ReachabilityPathResult(
                    is_reachable=False,
                    verdict="UNVERIFIED",
                    target_symbols=cleaned_targets,
                    evidence=(
                        f"Vulnerable symbol(s) {cleaned_targets[:3]} not observed in inspected files, "
                        f"but incomplete analysis coverage prevents proving unreachability: {' '.join(incomplete_reasons)}"
                    ),
                )

            relevant_files = (
                imported_files
                if imported_files is not None
                else set(call_graph.file_imports.keys())
            )
            dyn_files = [
                fp for fp in sorted(dyn_dispatch.keys())
                if any(m in cls._DYNAMIC_REFLECTION_MARKERS or m.endswith("import_module") for m in dyn_dispatch.get(fp, []))
                and (fp in relevant_files or any(m in {"Class.forName", "Method.invoke", "ReflectLookup", "MethodHandles", "ClassLoader.loadClass", "ServiceLoader", "ServiceLoader.load", "Proxy.newProxyInstance", "SpringReflection", "getBean"} for m in dyn_dispatch.get(fp, [])))
            ]
            l2_dyn_files = list((layer2_evidence or {}).get("dynamic_loading_files") or [])
            l2_spi_refs = list((layer2_evidence or {}).get("spi_and_config_references") or [])
            for fp in l2_dyn_files:
                if fp not in dyn_files:
                    dyn_files.append(fp)
            if dyn_files:
                return ReachabilityPathResult(
                    is_reachable=False,
                    verdict="UNVERIFIED",
                    target_symbols=cleaned_targets,
                    evidence=(
                        f"Vulnerable symbol(s) {cleaned_targets[:3]} not statically matched, "
                        f"but dynamic reflection/loading in {', '.join(dyn_files[:3])} prevents proving non-invocation."
                    ),
                )
            if l2_spi_refs:
                first_spi = l2_spi_refs[0]
                return ReachabilityPathResult(
                    is_reachable=False,
                    verdict="UNVERIFIED",
                    target_symbols=cleaned_targets,
                    evidence=(
                        f"Vulnerable symbol(s) {cleaned_targets[:3]} not statically matched, "
                        f"but SPI/configuration reference ({first_spi.get('file', '')}: {first_spi.get('statement', '')}) "
                        "prevents proving non-invocation."
                    ),
                )

            return ReachabilityPathResult(
                is_reachable=False,
                verdict="UNREACHABLE",
                target_symbols=cleaned_targets,
                evidence=f"Specific vulnerable symbol(s) {cleaned_targets[:3]} never invoked in verified project code.",
            )

        # 2. Determine Entry Points:
        #    Proven execution roots are MAIN, API_ROUTE, and FRAMEWORK handlers/listeners/filters/schedulers.
        #    Arbitrary public Java methods are NOT promoted into application entry points unless no proven
        #    application/framework entry points exist AND a package manifest marks the repo as a library API.
        proven_eps = [
            ep for ep in call_graph.entry_points
            if call_graph.nodes.get(ep) and call_graph.nodes[ep].entry_point_type in ("MAIN", "API_ROUTE", "FRAMEWORK")
        ]

        if proven_eps:
            sources = proven_eps
        elif has_package_manifest:
            public_java = [
                nid for nid, node in call_graph.nodes.items()
                if node.file_path.endswith(".java")
                and (getattr(node, "is_public_api_candidate", False) or node.entry_point_type == "PUBLIC_API")
            ]
            public_py = [
                nid for nid, node in call_graph.nodes.items()
                if node.file_path.endswith(".py") and not node.name.startswith("_")
            ]
            sources = list(dict.fromkeys(public_java + public_py))
        elif call_graph.entry_points:
            sources = call_graph.entry_points
        else:
            sources = [nid for nid, node in call_graph.nodes.items() if not node.name.startswith("_")]

        # 3. Reconstruct shortest path from cached multi-source BFS tree
        shortest_path = None
        matched_sink_info = None
        depth_map: Dict[str, int] = {}
        if sources:
            parent_map, depth_map = cls._get_bfs_tree(call_graph, sources)
            best_caller = None
            best_depth = None
            for cid in sink_callers:
                if cid in depth_map:
                    d = depth_map[cid]
                    if best_depth is None or d < best_depth:
                        best_depth = d
                        best_caller = cid
            if best_caller is not None:
                path = []
                cur: Optional[str] = best_caller
                while cur is not None:
                    path.append(cur)
                    cur = parent_map.get(cur)
                path.reverse()
                shortest_path = path
                matched_sink_info = sink_callers[best_caller]

        # 4. Synthesize Result
        if shortest_path:
            if (shortest_path[0] not in sources or shortest_path[-1] not in sink_callers
                    or any(n not in call_graph.nodes for n in shortest_path)
                    or any(b not in call_graph.adjacency.get(a, ())
                           for a, b in zip(shortest_path, shortest_path[1:]))):
                return ReachabilityPathResult(is_reachable=False, verdict="UNVERIFIED",
                    target_symbols=cleaned_targets, evidence="Source path failed edge validation.")
            # A valid execution path exists: True Positive!
            hops = []
            chain_parts = []

            for step_idx, node_id in enumerate(shortest_path, start=1):
                node = call_graph.nodes.get(node_id)
                fn_name = node.name if node else node_id.split("::")[-1]
                f_path = node.file_path if node else "unknown"
                l_no = node.line_number if node else 0
                is_ep = (step_idx == 1)
                is_sc = (step_idx == len(shortest_path))

                sink_sym = matched_sink_info["symbol"] if is_sc and matched_sink_info else None
                sink_line = matched_sink_info["line"] if is_sc and matched_sink_info else None

                hop = CallChainHop(
                    step_number=step_idx,
                    node_id=node_id,
                    function_name=fn_name,
                    file_path=f_path,
                    line_number=l_no,
                    is_entry_point=is_ep,
                    is_sink_caller=is_sc,
                    sink_symbol_invoked=sink_sym,
                    sink_call_line=sink_line,
                )
                hops.append(hop)
                chain_parts.append(f"{fn_name}() [{f_path}:{l_no}]")

            # Append sink call to chain string
            sink_str = f"{matched_sink_info['symbol']}() [line {matched_sink_info['line']}]"
            chain_parts.append(sink_str)
            full_chain_string = " -> ".join(chain_parts)

            evidence = (
                f"Static call path from entry point '{hops[0].function_name}' "
                f"to vulnerable sink '{matched_sink_info['symbol']}' via {len(hops)} step(s): {full_chain_string}"
            )

            return ReachabilityPathResult(
                is_reachable=True,
                verdict="REACHABLE",
                target_symbols=cleaned_targets,
                call_chain=hops,
                call_chain_string=full_chain_string,
                evidence=evidence,
            )

        # 5. Dead Code Isolation: verify complete call-graph, visibility, DI/SPI & entry-point guarantees before pruning
        first_dead_caller_id = next(iter(sink_callers.keys()))
        first_dead_info = sink_callers[first_dead_caller_id]
        dead_node = call_graph.nodes.get(first_dead_caller_id)
        dead_fn = dead_node.name if dead_node else first_dead_caller_id
        dead_file = dead_node.file_path if dead_node else "unknown"

        dead_code_blockers = list(incomplete_reasons)
        if not sources:
            dead_code_blockers.append("No application or public API entry points were identified in the call graph.")
        if unverified_callers:
            first_uv = unverified_callers[0]
            dead_code_blockers.append(
                f"Additional unresolved call site '{first_uv['caller_id']}' (line {first_uv['line']}) prevents dead-code proof."
            )
        dep_kind = (dependency_type or "DIRECT").upper()
        if dep_kind in ("TRANSITIVE", "UNKNOWN"):
            dead_code_blockers.append(
                f"Package '{package_name}' has {dep_kind.lower()} dependency provenance; indirect callers outside project source were not inspected."
            )

        reflection_elsewhere = [
            f"{fp} ({', '.join(m for m in ms if m in cls._DYNAMIC_REFLECTION_MARKERS or m.endswith('import_module'))})"
            for fp, ms in sorted(dyn_dispatch.items())
            if any(m in cls._DYNAMIC_REFLECTION_MARKERS or m.endswith("import_module") for m in ms)
        ]
        for l2_df in ((layer2_evidence or {}).get("dynamic_loading_files") or []):
            if not any(item.startswith(f"{l2_df} ") for item in reflection_elsewhere):
                reflection_elsewhere.append(f"{l2_df} (dynamic_loading)")
        if reflection_elsewhere:
            dead_code_blockers.append(
                f"Reflection or dynamic classloading ({', '.join(reflection_elsewhere[:3])}) prevents proving dead-code exclusion."
            )

        l2_spi_refs = list((layer2_evidence or {}).get("spi_and_config_references") or [])
        spi_reg = getattr(call_graph, "spi_registered_classes", {}) or {}
        if l2_spi_refs:
            dead_code_blockers.append(
                f"SPI/configuration usage ({l2_spi_refs[0].get('file', '')}) prevents statically proving non-invocation."
            )

        # Unresolved abstract/interface dispatch from reachable code toward project interfaces/abstract methods
        unresolved_sites = getattr(call_graph, "unresolved_dispatch_sites", []) or []
        reachable_unresolved = [s for s in unresolved_sites if not depth_map or s.get("caller_id") in depth_map]
        if reachable_unresolved:
            s0 = reachable_unresolved[0]
            dead_code_blockers.append(
                f"Unresolved abstract/interface dispatch at '{s0.get('caller_id')}' line {s0.get('line')} "
                f"({s0.get('target_class')}.{s0.get('method')}) prevents proving dead-code exclusion."
            )

        # Evaluate per-dead-caller visibility & framework exposure guarantees
        if eco == "MAVEN":
            for cid in sink_callers.keys():
                d_node = call_graph.nodes.get(cid)
                if d_node is None:
                    dead_code_blockers.append(f"Missing call-graph declaration metadata for '{cid}'.")
                    continue
                d_vis = getattr(d_node, "visibility", "package") or "package"
                d_cls_pub = bool(getattr(d_node, "is_class_public", True))
                d_anns = set(getattr(d_node, "annotations", []) or [])
                d_cls_anns = set(getattr(d_node, "class_annotations", []) or [])
                d_cls_name = d_node.class_name or ""

                di_hits = d_anns & cls._METHOD_DI_ANNOTATIONS
                if di_hits:
                    dead_code_blockers.append(
                        f"Method '{d_cls_name}.{d_node.name}' carries framework/DI annotation(s) ({', '.join(sorted(di_hits))})."
                    )
                if d_cls_name and d_cls_name in spi_reg:
                    dead_code_blockers.append(
                        f"Class '{d_cls_name}' is registered in SPI/configuration ({', '.join(spi_reg[d_cls_name][:2])})."
                    )
                bean_anns = d_cls_anns & cls._FRAMEWORK_BEAN_CLASS_ANNS
                if bean_anns and d_vis != "private":
                    dead_code_blockers.append(
                        f"Non-private method '{d_cls_name}.{d_node.name}' belongs to framework-managed class ({', '.join(sorted(bean_anns))})."
                    )
                elif has_package_manifest and d_cls_pub and d_vis in ("public", "protected"):
                    dead_code_blockers.append(
                        f"Method '{d_cls_name}.{d_node.name}' has {d_vis} visibility on public class '{d_cls_name}'; "
                        f"not a proven application entry point, yet visibility prevents proving external or framework callers do not exist."
                    )

        if dead_code_blockers:
            return ReachabilityPathResult(
                is_reachable=False,
                verdict="UNVERIFIED",
                target_symbols=cleaned_targets,
                call_chain=[],
                call_chain_string="",
                evidence=(
                    f"Vulnerable symbol '{first_dead_info['symbol']}' is invoked inside '{dead_fn}' "
                    f"({dead_file}:{first_dead_info['line']}) with no static path from proven entry points, "
                    f"and cannot be safely pruned as dead code: {' '.join(dead_code_blockers)}"
                ),
            )

        evidence = (
            f"Vulnerable symbol '{first_dead_info['symbol']}' is invoked inside '{dead_fn}' "
            f"({dead_file}:{first_dead_info['line']}), has visibility/scope excluded from external callers, "
            f"and no execution path connects to it from {len(sources)} proven entry point(s) in verified call graph. Pruned as dead code."
        )

        return ReachabilityPathResult(
            is_reachable=False,
            verdict="DEAD_CODE_PRUNED",
            target_symbols=cleaned_targets,
            call_chain=[],
            call_chain_string="",
            evidence=evidence,
        )
