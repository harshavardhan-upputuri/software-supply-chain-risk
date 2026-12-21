"""Module for building intra-project directed call graphs G = (V, E).

Constructs an inter-procedural model of project source code in-memory:
1. Nodes (V): Functions and methods declared within the project.
2. Edges (E): Caller-to-callee invocations (direct calls, constructor calls).
3. Entry Points: Roots of execution (main methods, web API routes, framework handlers, public APIs).
4. External Invocations: Calls from project functions to third-party library classes/methods.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Any, Optional
import ast
import re
import logging

from .java_source_parser import (
    JavaSourceParser,
    get_tree_sitter_java_parser,
    strip_java_comments_and_literals_preserve_lines,
)

logger = logging.getLogger(__name__)


@dataclass
class CallGraphNode:
    """Represents a declared function or method in the project."""
    id: str
    name: str
    file_path: str
    line_number: int
    class_name: Optional[str] = None
    is_entry_point: bool = False
    entry_point_type: str = ""  # "MAIN", "API_ROUTE", "FRAMEWORK", "PUBLIC_API"
    visibility: str = "package"  # "public", "protected", "package", "private"
    is_class_public: bool = True
    is_public_api_candidate: bool = False
    has_body: bool = True
    annotations: List[str] = field(default_factory=list)
    class_annotations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "class_name": self.class_name,
            "is_entry_point": self.is_entry_point,
            "entry_point_type": self.entry_point_type,
            "visibility": self.visibility,
            "is_class_public": self.is_class_public,
            "is_public_api_candidate": self.is_public_api_candidate,
            "has_body": self.has_body,
            "annotations": self.annotations,
            "class_annotations": self.class_annotations,
        }


@dataclass
class CallGraphEdge:
    """Represents a call from a caller function to a callee function or library symbol."""
    caller_id: str
    callee_name: str
    callee_id: Optional[str] = None
    call_line: int = 0
    is_external: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "caller_id": self.caller_id,
            "callee_name": self.callee_name,
            "callee_id": self.callee_id,
            "call_line": self.call_line,
            "is_external": self.is_external,
        }


@dataclass
class IntraProjectCallGraph:
    """Directed graph representing intra-project call relationships."""
    nodes: Dict[str, CallGraphNode] = field(default_factory=dict)
    edges: List[CallGraphEdge] = field(default_factory=list)
    adjacency: Dict[str, List[str]] = field(default_factory=dict)
    external_calls: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    entry_points: List[str] = field(default_factory=list)
    file_imports: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    file_packages: Dict[str, str] = field(default_factory=dict)
    file_var_types: Dict[str, Dict[str, str]] = field(default_factory=dict)
    method_var_types: Dict[str, Dict[str, str]] = field(default_factory=dict)
    class_hierarchy: Dict[str, Any] = field(default_factory=dict)
    spi_registered_classes: Dict[str, List[str]] = field(default_factory=dict)
    unresolved_dispatch_sites: List[Dict[str, Any]] = field(default_factory=list)
    parsed_files_count: int = 0
    parse_failed_files: List[str] = field(default_factory=list)
    dynamic_dispatch_files: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "entry_point_count": len(self.entry_points),
            "entry_points": self.entry_points,
            "parsed_files_count": self.parsed_files_count,
            "parse_failed_files": self.parse_failed_files,
            "dynamic_dispatch_files": self.dynamic_dispatch_files,
            "spi_registered_classes": self.spi_registered_classes,
            "unresolved_dispatch_sites": self.unresolved_dispatch_sites,
            "nodes": {k: v.to_dict() for k, v in self.nodes.items()},
            "edges": [e.to_dict() for e in self.edges],
            "adjacency": self.adjacency,
            "external_calls": self.external_calls,
        }


class CallGraphBuilder:
    """Builds an in-memory IntraProjectCallGraph from source files."""

    @classmethod
    def build(
        cls,
        source_files: Dict[str, str],
        ecosystem: str = "PYPI",
        *,
        parsed_java_cache: Optional[Dict[str, Any]] = None,
        resource_files: Optional[Dict[str, str]] = None,
    ) -> IntraProjectCallGraph:
        """Constructs the intra-project call graph for given source files."""
        eco = (ecosystem or "PYPI").upper()
        if eco == "MAVEN":
            return cls._build_java_call_graph(
                source_files,
                parsed_java_cache=parsed_java_cache,
                resource_files=resource_files,
            )
        return cls._build_python_call_graph(source_files)

    # -------------------------------------------------------------------------
    # Python Call Graph Builder
    # -------------------------------------------------------------------------

    @classmethod
    def _build_python_call_graph(cls, source_files: Dict[str, str]) -> IntraProjectCallGraph:
        graph = IntraProjectCallGraph()
        name_to_node_ids: Dict[str, List[str]] = {}

        # 1. Discover all declared functions/methods
        for file_path, code in source_files.items():
            if not file_path.endswith(".py") or not code:
                continue

            try:
                tree = ast.parse(code)
            except SyntaxError:
                graph.parse_failed_files.append(file_path)
                continue

            graph.parsed_files_count += 1

            # Extract Python imports for class/module qualification
            py_explicit: Dict[str, str] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        local_name = alias.asname or alias.name.split(".")[0]
                        py_explicit[local_name] = alias.name
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        py_explicit[local_name] = f"{mod}.{alias.name}" if mod else alias.name
            graph.file_imports[file_path] = {"explicit": py_explicit, "wildcards": []}
            graph.file_var_types[file_path] = {}

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    class_name = cls._find_enclosing_class_py(tree, node)
                    func_name = node.name
                    node_id = f"{file_path}::{class_name + '.' if class_name else ''}{func_name}"

                    is_entry, entry_type = cls._is_python_entry_point(node, file_path)

                    cg_node = CallGraphNode(
                        id=node_id,
                        name=func_name,
                        file_path=file_path,
                        line_number=getattr(node, "lineno", 1),
                        class_name=class_name,
                        is_entry_point=is_entry,
                        entry_point_type=entry_type,
                    )
                    graph.nodes[node_id] = cg_node
                    if is_entry:
                        graph.entry_points.append(node_id)

                    name_to_node_ids.setdefault(func_name, []).append(node_id)
                    if class_name:
                        name_to_node_ids.setdefault(f"{class_name}.{func_name}", []).append(node_id)

        # 2. Extract calls inside each function
        for file_path, code in source_files.items():
            if not file_path.endswith(".py") or not code:
                continue

            try:
                tree = ast.parse(code)
            except SyntaxError:
                continue

            # Extract Python imports for class/module qualification
            py_explicit: Dict[str, str] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        local_name = alias.asname or alias.name.split(".")[0]
                        py_explicit[local_name] = alias.name
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        py_explicit[local_name] = f"{mod}.{alias.name}" if mod else alias.name
            graph.file_imports[file_path] = {"explicit": py_explicit, "wildcards": []}
            graph.file_var_types[file_path] = {}

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    class_name = cls._find_enclosing_class_py(tree, node)
                    caller_id = f"{file_path}::{class_name + '.' if class_name else ''}{node.name}"

                    if caller_id not in graph.nodes:
                        continue

                    # Scan body for calls
                    for sub_node in ast.walk(node):
                        if isinstance(sub_node, ast.Call):
                            callee_repr = cls._ast_call_repr(sub_node.func)
                            line_no = getattr(sub_node, "lineno", node.lineno)

                            # Resolve if internal callee
                            is_external = True

                            # Check exact name matches in project
                            simple_name = callee_repr.split(".")[-1]
                            candidates = name_to_node_ids.get(callee_repr) or name_to_node_ids.get(simple_name)
                            if candidates:
                                is_external = False
                                for cand_id in candidates[:8]:
                                    edge = CallGraphEdge(
                                        caller_id=caller_id,
                                        callee_name=callee_repr,
                                        callee_id=cand_id,
                                        call_line=line_no,
                                        is_external=False,
                                    )
                                    graph.edges.append(edge)
                                    graph.adjacency.setdefault(caller_id, []).append(cand_id)
                            else:
                                edge = CallGraphEdge(
                                    caller_id=caller_id,
                                    callee_name=callee_repr,
                                    callee_id=None,
                                    call_line=line_no,
                                    is_external=True,
                                )
                                graph.edges.append(edge)
                                recv = ""
                                recv_cls = ""
                                if isinstance(sub_node.func, ast.Attribute) and isinstance(sub_node.func.value, ast.Name):
                                    recv = sub_node.func.value.id
                                    if recv[0:1].isupper():
                                        recv_cls = recv
                                elif isinstance(sub_node.func, ast.Name):
                                    recv_cls = sub_node.func.id
                                graph.external_calls.setdefault(caller_id, []).append({
                                    "symbol": callee_repr,
                                    "line": line_no,
                                    "receiver": recv,
                                    "receiver_class": recv_cls,
                                })
                                if simple_name in ("getattr", "eval", "exec", "__import__", "import_module"):
                                    dyn_list = graph.dynamic_dispatch_files.setdefault(file_path, [])
                                    if callee_repr not in dyn_list:
                                        dyn_list.append(callee_repr)

        return graph

    @staticmethod
    def _find_enclosing_class_py(tree: ast.AST, target_node: ast.AST) -> Optional[str]:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if item is target_node:
                        return node.name
        return None

    @staticmethod
    def _is_python_entry_point(func_node: ast.AST, file_path: str) -> tuple[bool, str]:
        name = getattr(func_node, "name", "")
        if name in ("main", "run", "cli", "handler", "execute", "start", "wsgi_app", "__call__", "dispatch_request", "handle_request"):
            return True, "MAIN"

        # Check decorators: @app.route, @router.get, @api_view, etc.
        for dec in getattr(func_node, "decorator_list", []):
            dec_repr = ""
            if isinstance(dec, ast.Name):
                dec_repr = dec.id
            elif isinstance(dec, ast.Attribute):
                dec_repr = f"{getattr(dec.value, 'id', '')}.{dec.attr}"
            elif isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    dec_repr = dec.func.id
                elif isinstance(dec.func, ast.Attribute):
                    dec_repr = f"{getattr(dec.func.value, 'id', '')}.{dec.func.attr}"

            if any(rt in dec_repr.lower() for rt in ("route", "get", "post", "put", "delete", "api_view", "endpoint")):
                return True, "API_ROUTE"

        # In library entry points (__init__.py): public functions without leading underscore
        if file_path.endswith("__init__.py") and not name.startswith("_"):
            return True, "PUBLIC_API"

        return False, ""

    @staticmethod
    def _ast_call_repr(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        elif isinstance(func_node, ast.Attribute):
            val_repr = func_node.value.id if isinstance(func_node.value, ast.Name) else "..."
            return f"{val_repr}.{func_node.attr}"
        return "call"

    # -------------------------------------------------------------------------
    # Java Call Graph Builder
    # -------------------------------------------------------------------------

    _API_ROUTE_METHOD_ANNS = {
        "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
        "RequestMapping", "Path", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD",
        "OPTIONS", "QueryMapping", "MutationMapping", "SubscriptionMapping",
        "SchemaMapping", "ExceptionHandler",
    }
    _FRAMEWORK_METHOD_ANNS = {
        "Scheduled", "Schedules", "EventListener", "TransactionalEventListener",
        "PostConstruct", "PreDestroy", "Bean", "KafkaListener", "RabbitListener",
        "JmsListener", "SqsListener", "StreamListener", "MessageMapping",
    }
    _FILTER_TYPES = {"Filter", "OncePerRequestFilter", "GenericFilterBean"}
    _FILTER_METHODS = {"doFilter", "doFilterInternal", "init", "destroy"}
    _SERVLET_TYPES = {"HttpServlet", "GenericServlet"}
    _SERVLET_METHODS = {"doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions", "doPatch", "service", "init"}
    _INTERCEPTOR_TYPES = {"HandlerInterceptor", "AsyncHandlerInterceptor", "WebRequestInterceptor"}
    _INTERCEPTOR_METHODS = {"preHandle", "postHandle", "afterCompletion", "afterConcurrentHandlingStarted"}
    _LISTENER_TYPES = {"ServletContextListener", "HttpSessionListener", "ServletRequestListener"}
    _LISTENER_METHODS = {"contextInitialized", "contextDestroyed", "sessionCreated", "sessionDestroyed", "requestInitialized", "requestDestroyed"}
    _LIFECYCLE_IFACE_METHODS = {
        "InitializingBean": {"afterPropertiesSet"},
        "DisposableBean": {"destroy"},
        "BeanPostProcessor": {"postProcessBeforeInitialization", "postProcessAfterInitialization"},
        "BeanFactoryPostProcessor": {"postProcessBeanFactory"},
    }

    @staticmethod
    def _extract_spi_registered_classes(resource_files: Optional[Dict[str, str]]) -> Dict[str, List[str]]:
        """Extract class names registered via META-INF/services, Spring AutoConfig, or XML bean definitions."""
        registered: Dict[str, List[str]] = {}
        if not resource_files:
            return registered

        def _add(cls_fqn: str, source_tag: str) -> None:
            clean = (cls_fqn or "").strip().split("$", 1)[0]
            if not clean or "." not in clean or not clean.rsplit(".", 1)[-1][:1].isupper():
                return
            simple = clean.rsplit(".", 1)[-1]
            for k in (clean, simple):
                lst = registered.setdefault(k, [])
                if source_tag not in lst:
                    lst.append(source_tag)

        xml_cls_re = re.compile(r"""class\s*=\s*["']([a-zA-Z_][a-zA-Z0-9_.$]+)["']""")
        for raw_path, content in resource_files.items():
            if not content:
                continue
            norm = raw_path.replace("\\", "/")
            low = f"/{norm.lower()}"
            if "/meta-inf/services/" in low:
                iface = norm.rsplit("/", 1)[-1]
                for ln in content.splitlines():
                    impl = ln.split("#", 1)[0].strip()
                    if impl:
                        _add(impl, f"SPI:{iface}")
            elif low.endswith("/autoconfiguration.imports") or low.endswith("/org.springframework.boot.autoconfigure.imports"):
                for ln in content.splitlines():
                    impl = ln.split("#", 1)[0].strip()
                    if impl:
                        _add(impl, f"SPRING_AUTOCONFIG:{norm}")
            elif low.endswith("/spring.factories"):
                for ln in content.splitlines():
                    clean = ln.split("#", 1)[0].strip()
                    for tok in re.findall(r"\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+\.[A-Z][A-Za-z0-9_$]*)\b", clean):
                        _add(tok, f"SPRING_FACTORIES:{norm}")
            elif low.endswith(".xml") and ("<bean" in content or "<listener-class" in content or "<filter-class" in content or "<servlet-class" in content):
                for m in xml_cls_re.finditer(content):
                    _add(m.group(1), f"XML_CONFIG:{norm}")
                for tag_m in re.finditer(r"<(?:listener-class|filter-class|servlet-class)\s*>\s*([a-zA-Z0-9_.$]+)\s*<", content):
                    _add(tag_m.group(1), f"WEB_XML:{norm}")
        return registered

    @classmethod
    def _build_java_call_graph(
        cls,
        source_files: Dict[str, str],
        *,
        parsed_java_cache: Optional[Dict[str, Any]] = None,
        resource_files: Optional[Dict[str, str]] = None,
    ) -> IntraProjectCallGraph:
        graph = IntraProjectCallGraph()
        graph.spi_registered_classes = cls._extract_spi_registered_classes(resource_files)

        # 1. First pass: extract declared classes, hierarchy, imports, fields, and methods
        file_declarations: Dict[str, Dict[str, Any]] = {}
        direct_parents: Dict[str, Set[str]] = {}
        class_annotations_map: Dict[str, List[str]] = {}
        class_public_global: Dict[str, bool] = {}
        declared_classes_by_pkg: Dict[str, Set[str]] = {}
        method_records: Dict[str, Dict[str, Any]] = {}
        nodes_by_cls_method: Dict[tuple[str, str], List[str]] = {}
        nodes_by_file: Dict[str, Set[str]] = {}

        for file_path, code in source_files.items():
            if not file_path.endswith(".java") or not code:
                continue

            graph.parsed_files_count += 1
            p_java = parsed_java_cache.get(file_path) if parsed_java_cache is not None else None
            if p_java is None:
                p_java = JavaSourceParser.parse_java(file_path, code)
                if parsed_java_cache is not None:
                    parsed_java_cache[file_path] = p_java

            stripped_code = strip_java_comments_and_literals_preserve_lines(code)
            pkg_name = (p_java.package_name if p_java else "") or cls._extract_java_package(stripped_code)
            type_meta = cls._extract_java_types_meta(code, stripped_code, file_path)
            class_name = type_meta["primary_class"]
            class_public_map = type_meta["class_public"]
            file_cls_anns = type_meta.get("class_annotations") or {}
            for cname, plist in type_meta["class_parents"].items():
                clean_ps = [p.split(".")[-1].split("<", 1)[0].strip() for p in plist if p]
                direct_parents.setdefault(cname, set()).update(c for c in clean_ps if c)
                declared_classes_by_pkg.setdefault(pkg_name.lower(), set()).add(cname)
            for cname, is_pub in class_public_map.items():
                declared_classes_by_pkg.setdefault(pkg_name.lower(), set()).add(cname)
                class_public_global[cname] = bool(is_pub)
            for cname, cann in file_cls_anns.items():
                existing_ca = class_annotations_map.setdefault(cname, [])
                for a in cann:
                    if a not in existing_ca:
                        existing_ca.append(a)
            declared_classes_by_pkg.setdefault(pkg_name.lower(), set()).add(class_name)

            methods = cls._extract_java_methods(stripped_code, raw_code=code)

            if p_java and p_java.imports:
                cst_explicit: Dict[str, str] = {}
                cst_wildcards: List[str] = []
                for imp in p_java.imports:
                    fqn = imp["fqn"]
                    if imp.get("is_wildcard"):
                        cst_wildcards.append(fqn)
                    else:
                        parts = fqn.split(".")
                        cst_explicit[parts[-1]] = fqn
                        if len(parts) >= 2 and parts[-2][:1].isupper():
                            cst_explicit.setdefault(parts[-2], ".".join(parts[:-1]))
                graph.file_imports[file_path] = {"explicit": cst_explicit, "wildcards": cst_wildcards}
            else:
                graph.file_imports[file_path] = cls._extract_java_imports(stripped_code)

            graph.file_packages[file_path] = pkg_name
            graph.file_var_types[file_path] = cls._extract_java_field_or_var_types(code, stripped_code)

            has_unbalanced_braces = stripped_code.count("{") != stripped_code.count("}")
            missed_method_sig = (
                not methods
                and bool(re.search(
                    r"\b(?:public|protected|private)\s+(?:static\s+|final\s+|synchronized\s+)*[\w\<\>\[\]]+\s+[a-zA-Z_]\w*\s*\([^)]*\)\s*(?:throws\s+[\w\s\,]+)?\s*\{",
                    stripped_code,
                ))
            )
            if (p_java and (p_java.has_parse_error or not p_java.is_parse_complete)) or has_unbalanced_braces or missed_method_sig:
                if file_path not in graph.parse_failed_files:
                    graph.parse_failed_files.append(file_path)

            dyn_markers: List[str] = []
            if p_java and p_java.dynamic_loading_sites:
                for ds in p_java.dynamic_loading_sites:
                    k = ds.get("kind", "")
                    if k and k not in dyn_markers:
                        dyn_markers.append(k)
            for label, pat in (
                ("Class.forName", r"\bClass\.forName\s*\("),
                ("getDeclaredMethod", r"\.(?:getMethod|getDeclaredMethod|getConstructor|getDeclaredConstructor)\s*\("),
                ("Method.invoke", r"\bjava\.lang\.reflect\.\w+|\bMethodHandles\b|\.\s*invoke\s*\([^)]*,"),
                ("ServiceLoader", r"\bServiceLoader\.load(?:Installed)?\s*\("),
                ("Proxy.newProxyInstance", r"\bProxy\.newProxyInstance\s*\("),
                ("DI_Annotation", r"@(?:Autowired|Inject|Resource|Bean|Scheduled|Schedules|EventListener|TransactionalEventListener|PostConstruct|PreDestroy|Async)\b"),
                ("getBean", r"\.getBean\s*\("),
            ):
                if re.search(pat, stripped_code) and label not in dyn_markers:
                    dyn_markers.append(label)
            if dyn_markers:
                graph.dynamic_dispatch_files[file_path] = dyn_markers

            file_declarations[file_path] = {
                "package": pkg_name,
                "class_name": class_name,
                "declared_classes": set(type_meta["class_public"].keys()) | {class_name},
                "methods": methods,
            }
            nodes_by_file[file_path] = file_declarations[file_path]["declared_classes"]

            for m in methods:
                m_cls = m.get("enclosing_class") or class_name
                is_cls_pub = class_public_map.get(m_cls, class_public_global.get(m_cls, True))
                node_id = f"{file_path}::{m_cls}.{m['name']}"
                # Avoid colliding node IDs for overloaded methods by keeping base ID first, then suffix if overloaded
                if node_id in graph.nodes:
                    node_id = f"{file_path}::{m_cls}.{m['name']}#L{m['line']}"

                m_vis = m.get("visibility") or ("public" if re.search(r"\bpublic\b", m.get("header") or "") else "package")
                m_anns = list(m.get("annotation_names") or [])
                cls_anns = list(class_annotations_map.get(m_cls, []))
                cg_node = CallGraphNode(
                    id=node_id,
                    name=m["name"],
                    file_path=file_path,
                    line_number=m["line"],
                    class_name=m_cls,
                    is_entry_point=False,
                    entry_point_type="",
                    visibility=m_vis,
                    is_class_public=is_cls_pub,
                    is_public_api_candidate=False,
                    has_body=bool(m.get("has_body", True)),
                    annotations=m_anns,
                    class_annotations=cls_anns,
                )
                graph.nodes[node_id] = cg_node

                method_records[node_id] = {
                    "file": file_path,
                    "pkg": pkg_name.lower(),
                    "cls": m_cls,
                    "name": m["name"],
                    "is_constructor": bool(m.get("is_constructor", m["name"] == m_cls)),
                    "is_static": bool(m.get("is_static", False)),
                    "has_body": bool(m.get("has_body", True)),
                    "visibility": m_vis,
                    "param_count": m.get("param_count"),
                    "has_varargs": bool(m.get("has_varargs", False)),
                    "return_type": m.get("return_type", ""),
                    "header": m.get("header", ""),
                    "annotation_names": m_anns,
                    "annotations": m.get("annotations") or [],
                }
                m["node_id"] = node_id
                nodes_by_cls_method.setdefault((m_cls.lower(), m["name"].lower()), []).append(node_id)

        # Build inheritance transitive closure (`super_map`, `sub_map`) for accurate polymorphism
        super_map: Dict[str, Set[str]] = {}
        sub_map: Dict[str, Set[str]] = {}
        all_known_clss = set(direct_parents.keys()) | {r["cls"] for r in method_records.values()}
        for c_name in all_known_clss:
            seen_sups: Set[str] = set()
            stack = list(direct_parents.get(c_name, set()))
            while stack:
                p = stack.pop()
                p_simple = p.split(".")[-1].split("<", 1)[0].strip()
                if p_simple and p_simple not in seen_sups and p_simple != c_name:
                    seen_sups.add(p_simple)
                    stack.extend(direct_parents.get(p_simple, set()))
            if seen_sups:
                super_map[c_name] = seen_sups
                for sup in seen_sups:
                    sub_map.setdefault(sup, set()).add(c_name)
        graph.class_hierarchy = {
            "extends": {k: sorted(v) for k, v in super_map.items()},
            "subclasses": {k: sorted(v) for k, v in sub_map.items()},
        }

        # Pass 1b: Classify proven entry points & public API candidates using full hierarchy + annotations
        for node_id, cg_node in graph.nodes.items():
            rec = method_records[node_id]
            m_cls = rec["cls"]
            cls_anns = list(class_annotations_map.get(m_cls, []))
            cg_node.class_annotations = cls_anns
            is_entry, entry_type, is_pub_cand = cls._classify_java_entry_point(
                rec,
                m_cls,
                is_class_public=cg_node.is_class_public,
                class_annotations=cls_anns,
                class_ancestors=super_map.get(m_cls, set()),
            )
            cg_node.is_entry_point = is_entry
            cg_node.entry_point_type = entry_type
            cg_node.is_public_api_candidate = is_pub_cand
            if is_entry:
                graph.entry_points.append(node_id)

        # Map (cls_low, method_low) -> return type (omit if overloaded methods in same class disagree)
        ret_type_index: Dict[tuple[str, str], Optional[str]] = {}
        for rec in method_records.values():
            rt = rec.get("return_type", "")
            if rt and rt not in ("void", "Object", "var"):
                k = (rec["cls"].lower(), rec["name"].lower())
                if k not in ret_type_index:
                    ret_type_index[k] = rt
                elif ret_type_index[k] != rt:
                    ret_type_index[k] = None

        all_declared_clss = {c for classes in declared_classes_by_pkg.values() for c in classes}

        # 2. Second pass: extract method calls and link internal vs external precisely
        unresolved_seen: Set[tuple[str, int, str]] = set()
        for file_path, decl in file_declarations.items():
            pkg_low = decl["package"].lower()
            same_file_classes = decl["declared_classes"]
            file_imps = graph.file_imports.get(file_path, {})
            explicit_imps = file_imps.get("explicit", {})
            wildcards = file_imps.get("wildcards", [])

            for m in decl["methods"]:
                caller_id = m["node_id"]
                m_cls = m.get("enclosing_class") or decl["class_name"]
                caller_vars = dict(graph.file_var_types.get(file_path, {}))
                caller_vars.update(m.get("local_var_types") or {})
                caller_vars.update(m.get("param_var_types") or {})
                # Resolve `var x = factory.getHelper()` / `var x = createHelper()` via ret_type_index
                for vname, vinit in (m.get("var_init_calls") or {}).items():
                    if vname in caller_vars:
                        continue
                    v_steps = list(vinit.get("chain_steps") or [])
                    if vinit.get("method"):
                        v_steps.append(vinit["method"])
                    v_cur = vinit.get("root_class") or caller_vars.get(vinit.get("root", ""), "")
                    if not v_cur and not vinit.get("root") and v_steps:
                        for hc in [m_cls] + sorted(super_map.get(m_cls, set())):
                            rt = ret_type_index.get((hc.lower(), v_steps[0].lower()))
                            if rt:
                                v_cur = rt
                                v_steps = v_steps[1:]
                                break
                    for stp in v_steps:
                        if not v_cur:
                            break
                        v_cur = ret_type_index.get((v_cur.split(".")[-1].split("<", 1)[0].lower(), stp.lower())) or ""
                    if v_cur:
                        caller_vars[vname] = v_cur.split("<", 1)[0].split("[", 1)[0].strip()

                graph.method_var_types[caller_id] = caller_vars

                calls = m.get("calls_ts")
                if calls is None:
                    calls = cls._extract_java_calls(m.get("body", ""), m["line"])

                for call in calls:
                    callee_name = call["symbol"]
                    line_no = call["line"]
                    arg_count = call.get("arg_count")
                    recv = call.get("receiver", "")
                    recv_cls = call.get("receiver_class", "")
                    is_unqual = bool(call.get("is_unqualified", not recv and not call.get("is_constructor")))
                    is_super = bool(call.get("is_super", False))
                    is_this = bool(call.get("is_this", False))
                    is_super_ctor = bool(call.get("is_super_ctor", False))
                    is_this_ctor = bool(call.get("is_this_ctor", False))

                    # Resolve single or multi-hop chained return type (`ctx.getService().getParser().parse()`)
                    target_cls = recv_cls or (caller_vars.get(recv, "") if recv else "")
                    chain_steps = list(call.get("chain_steps") or ([] if not call.get("chain_method") else [call["chain_method"]]))
                    if not target_cls and chain_steps:
                        ch_root_cls = call.get("chain_root_class") or caller_vars.get(call.get("chain_root", ""), "")
                        rem_steps = list(chain_steps)
                        if not ch_root_cls and not call.get("chain_root") and rem_steps:
                            for hc in [m_cls] + sorted(super_map.get(m_cls, set())):
                                rt = ret_type_index.get((hc.lower(), rem_steps[0].lower()))
                                if rt:
                                    ch_root_cls = rt
                                    rem_steps = rem_steps[1:]
                                    break
                        cur_ch_cls = ch_root_cls
                        for stp in rem_steps:
                            if not cur_ch_cls:
                                break
                            cur_ch_cls = ret_type_index.get(
                                (cur_ch_cls.split(".")[-1].split("<", 1)[0].lower(), stp.lower())
                            ) or ""
                        target_cls = cur_ch_cls or ""

                    if target_cls:
                        target_cls = target_cls.split("<", 1)[0].split("[", 1)[0].strip()

                    # Explicit `super(...)` / `this(...)` constructor invocation
                    if is_super_ctor or is_this_ctor:
                        ctor_targets = (
                            [p.split(".")[-1].split("<", 1)[0].strip() for p in sorted(direct_parents.get(m_cls, set()))]
                            if is_super_ctor
                            else [m_cls]
                        )
                        candidates = []
                        for ct in ctor_targets:
                            for nid in nodes_by_cls_method.get((ct.lower(), ct.lower()), ()):
                                if cls._matches_arity(method_records[nid], arg_count) and nid not in candidates:
                                    candidates.append(nid)
                    else:
                        candidates = cls._resolve_java_internal_targets(
                            callee_name=callee_name,
                            arg_count=arg_count,
                            is_constructor=bool(call.get("is_constructor", False)),
                            is_unqualified=is_unqual,
                            is_super=is_super,
                            is_this=is_this,
                            target_cls=target_cls,
                            caller_cls=m_cls,
                            caller_pkg_low=pkg_low,
                            same_file_classes=same_file_classes,
                            explicit_imps=explicit_imps,
                            wildcards=wildcards,
                            declared_classes_by_pkg=declared_classes_by_pkg,
                            all_declared_clss=all_declared_clss,
                            direct_parents=direct_parents,
                            super_map=super_map,
                            sub_map=sub_map,
                            method_records=method_records,
                            nodes_by_cls_method=nodes_by_cls_method,
                        )

                    if candidates:
                        # Record unresolved dispatch if every matched project target is an interface/abstract signature with zero implementations
                        all_abstract_no_impl = all(not method_records[cid].get("has_body", True) for cid in candidates)
                        if all_abstract_no_impl:
                            uv_k = (caller_id, line_no, callee_name)
                            if uv_k not in unresolved_seen:
                                unresolved_seen.add(uv_k)
                                graph.unresolved_dispatch_sites.append({
                                    "caller_id": caller_id,
                                    "file": file_path,
                                    "line": line_no,
                                    "target_class": target_cls,
                                    "method": callee_name,
                                    "reason": "Abstract/interface method invocation has no concrete project implementation.",
                                })

                        for cand_id in candidates:
                            edge = CallGraphEdge(
                                caller_id=caller_id,
                                callee_name=callee_name,
                                callee_id=cand_id,
                                call_line=line_no,
                                is_external=False,
                            )
                            graph.edges.append(edge)
                            if cand_id not in graph.adjacency.setdefault(caller_id, []):
                                graph.adjacency[caller_id].append(cand_id)
                    elif not (is_super_ctor or is_this_ctor):
                        edge = CallGraphEdge(
                            caller_id=caller_id,
                            callee_name=callee_name,
                            callee_id=None,
                            call_line=line_no,
                            is_external=True,
                        )
                        graph.edges.append(edge)
                        graph.external_calls.setdefault(caller_id, []).append({
                            "symbol": callee_name,
                            "line": line_no,
                            "receiver": recv,
                            "receiver_class": target_cls or recv_cls,
                            "arg_count": arg_count,
                            "is_constructor": call.get("is_constructor", False),
                        })

        return graph

    @staticmethod
    def _matches_arity(rec: Dict[str, Any], arg_count: Optional[int]) -> bool:
        p_cnt = rec.get("param_count")
        if p_cnt is None or arg_count is None:
            return True
        if rec.get("has_varargs"):
            return arg_count >= max(0, p_cnt - 1)
        return p_cnt == arg_count

    @classmethod
    def _resolve_java_internal_targets(
        cls,
        *,
        callee_name: str,
        arg_count: Optional[int],
        is_constructor: bool,
        is_unqualified: bool,
        is_super: bool,
        is_this: bool,
        target_cls: str,
        caller_cls: str,
        caller_pkg_low: str,
        same_file_classes: Set[str],
        explicit_imps: Dict[str, str],
        wildcards: List[str],
        declared_classes_by_pkg: Dict[str, Set[str]],
        direct_parents: Dict[str, Set[str]],
        super_map: Dict[str, Set[str]],
        sub_map: Dict[str, Set[str]],
        method_records: Dict[str, Dict[str, Any]],
        nodes_by_cls_method: Dict[tuple[str, str], List[str]],
        all_declared_clss: Optional[Set[str]] = None,
    ) -> List[str]:
        """Resolve an invocation strictly by receiver class, hierarchy, package, and arity."""
        sym_low = callee_name.split(".")[-1].lower()
        if all_declared_clss is None:
            all_declared_clss = {c for s in declared_classes_by_pkg.values() for c in s}

        def _collect_for_classes(cls_names: List[str], allowed_pkgs: Optional[Set[str]] = None) -> List[str]:
            matched: List[str] = []
            seen: Set[str] = set()
            for cname in cls_names:
                for nid in nodes_by_cls_method.get((cname.lower(), sym_low), ()):
                    if nid in seen:
                        continue
                    rec = method_records[nid]
                    if allowed_pkgs is not None and rec["pkg"] not in allowed_pkgs:
                        continue
                    if not cls._matches_arity(rec, arg_count):
                        continue
                    seen.add(nid)
                    matched.append(nid)
            return matched

        # 1. `super.method(...)` -> superclasses/interfaces only
        if is_super:
            return _collect_for_classes(sorted(super_map.get(caller_cls, set())))

        # 2. `this.method(...)` -> self class, inherited ancestors (if not concrete on self), and subclasses
        if is_this:
            self_and_subs = [caller_cls] + sorted(sub_map.get(caller_cls, set()))
            hits = _collect_for_classes(self_and_subs)
            has_concrete_self = any(method_records[nid].get("has_body", True) for nid in _collect_for_classes([caller_cls]))
            if not has_concrete_self:
                sup_hits = _collect_for_classes(sorted(super_map.get(caller_cls, set())))
                for sid in sup_hits:
                    if sid not in hits:
                        hits.append(sid)
            return hits

        # 3. Typed receiver / static ClassName / constructor / FQN
        if target_cls:
            is_fqn = "." in target_cls and target_cls.split(".")[0][:1].islower()
            target_pkg_low: Optional[str] = None
            simple_target = target_cls.split(".")[-1]
            if is_fqn:
                target_pkg_low = target_cls.rsplit(".", 1)[0].lower()
            elif simple_target in explicit_imps:
                imp_fqn = explicit_imps[simple_target]
                if "." in imp_fqn:
                    target_pkg_low = imp_fqn.rsplit(".", 1)[0].lower()

            # Check if target class + package is clearly external (not a project class in target_pkg_low)
            if target_pkg_low is not None:
                proj_clss_in_pkg = declared_classes_by_pkg.get(target_pkg_low, set())
                if simple_target not in proj_clss_in_pkg and not any(
                    sub in all_declared_clss for sub in sub_map.get(simple_target, set())
                ):
                    return []

            allowed_pkgs: Optional[Set[str]] = None
            if target_pkg_low is not None:
                allowed_pkgs = {target_pkg_low}
            else:
                cand_pkgs = {caller_pkg_low} | {w.lower() for w in wildcards if w}
                matching_proj = [p for p in cand_pkgs if simple_target in declared_classes_by_pkg.get(p, set())]
                if matching_proj:
                    allowed_pkgs = set(matching_proj)

            # Default constructor fallback when child declares no explicit constructor
            if is_constructor and not nodes_by_cls_method.get((simple_target.lower(), simple_target.lower())):
                if simple_target in all_declared_clss and (arg_count is None or arg_count == 0):
                    ctor_hits: List[str] = []
                    for sup in sorted(super_map.get(simple_target, set())):
                        for nid in nodes_by_cls_method.get((sup.lower(), sup.lower()), ()):
                            if cls._matches_arity(method_records[nid], 0) and nid not in ctor_hits:
                                ctor_hits.append(nid)
                    if ctor_hits:
                        return ctor_hits
                return []

            self_and_subs = [simple_target] + sorted(sub_map.get(simple_target, set()))
            hits = _collect_for_classes(
                self_and_subs,
                allowed_pkgs=None if sub_map.get(simple_target) else allowed_pkgs,
            )
            # Only search superclasses when target class does NOT itself concretely define the method
            has_concrete_self = any(
                method_records[nid].get("has_body", True)
                for nid in _collect_for_classes([simple_target], allowed_pkgs=allowed_pkgs)
            )
            if not has_concrete_self:
                # Walk BFS parent order so nearest ancestor implementation wins first; allow project ancestors across packages
                seen_sup: Set[str] = set()
                sup_order: List[str] = []
                q = list(sorted(direct_parents.get(simple_target, set())))
                while q:
                    p = q.pop(0)
                    p_s = p.split(".")[-1].split("<", 1)[0].strip()
                    if p_s and p_s not in seen_sup:
                        seen_sup.add(p_s)
                        sup_order.append(p_s)
                        for gp in sorted(direct_parents.get(p_s, set())):
                            q.append(gp)
                sup_hits = _collect_for_classes(sup_order, allowed_pkgs=None)
                for sid in sup_hits:
                    if sid not in hits:
                        hits.append(sid)
            return hits

        if is_constructor:
            return []

        # 4. Unqualified bare call `helper(...)`: same class, same file, hierarchy, or static import ONLY
        if is_unqualified:
            if callee_name in explicit_imps:
                imp_fqn = explicit_imps[callee_name]
                if "." in imp_fqn:
                    imp_cls_part, _ = imp_fqn.rsplit(".", 1)
                    if "." in imp_cls_part and imp_cls_part.split(".")[0][:1].islower():
                        imp_pkg, imp_cls = imp_cls_part.rsplit(".", 1)
                        if imp_cls in declared_classes_by_pkg.get(imp_pkg.lower(), set()):
                            return _collect_for_classes([imp_cls], allowed_pkgs={imp_pkg.lower()})
                    return []

            allowed = (
                [caller_cls]
                + sorted(same_file_classes - {caller_cls})
                + sorted(sub_map.get(caller_cls, set()))
                + sorted(super_map.get(caller_cls, set()))
            )
            hits = _collect_for_classes(allowed, allowed_pkgs={caller_pkg_low})
            if not hits and super_map.get(caller_cls):
                hits = _collect_for_classes(sorted(super_map.get(caller_cls, set())), allowed_pkgs=None)
            return hits

        return []

    @staticmethod
    def _extract_java_package(code: str) -> str:
        m = re.search(r"^\s*package\s+([\w\.]+)\s*;", code, re.MULTILINE)
        return m.group(1) if m else ""

    @staticmethod
    def _extract_java_class(code: str, file_path: str) -> str:
        m = re.search(r"\b(?:public\s+)?(?:final\s+|abstract\s+)*(?:class|interface|enum)\s+([A-Za-z0-9_]+)", code)
        if m:
            return m.group(1)
        # Fallback to file basename
        base = file_path.replace("\\", "/").split("/")[-1]
        return base.replace(".java", "")

    @staticmethod
    def _extract_ts_type_name(node: Any, raw_bytes: bytes) -> str:
        """Extract clean class/type name (without generics/arrays) from a Tree-sitter type node."""
        if node is None:
            return ""
        nt = node.type
        if nt in ("type_identifier", "identifier"):
            return raw_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace").strip()
        if nt == "scoped_type_identifier":
            txt = raw_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace").strip()
            return txt.split("<", 1)[0].strip()
        if nt == "generic_type":
            for ch in node.children:
                if ch.type in ("type_identifier", "scoped_type_identifier"):
                    return CallGraphBuilder._extract_ts_type_name(ch, raw_bytes)
        if nt == "array_type":
            el = node.child_by_field_name("element") or (node.children[0] if node.children else None)
            return CallGraphBuilder._extract_ts_type_name(el, raw_bytes)
        txt = raw_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace").strip()
        return txt.split("<", 1)[0].split("[", 1)[0].strip()

    @staticmethod
    def _extract_ts_annotations(modifiers_node: Any, raw_bytes: bytes) -> tuple[List[str], List[str], str]:
        """Return `(raw_annotations, simple_annotation_names, modifiers_text)` from a modifiers AST node."""
        if modifiers_node is None:
            return [], [], ""
        mod_txt = raw_bytes[modifiers_node.start_byte:modifiers_node.end_byte].decode("utf-8", errors="replace")
        raw_anns: List[str] = []
        simple_names: List[str] = []
        for ch in modifiers_node.children:
            if ch.type in ("marker_annotation", "annotation"):
                ann_txt = raw_bytes[ch.start_byte:ch.end_byte].decode("utf-8", errors="replace").strip()
                raw_anns.append(ann_txt)
                name_n = ch.child_by_field_name("name")
                if name_n is not None:
                    n_txt = raw_bytes[name_n.start_byte:name_n.end_byte].decode("utf-8", errors="replace").strip()
                    simple = n_txt.split(".")[-1].strip()
                    if simple and simple not in simple_names:
                        simple_names.append(simple)
        if not simple_names:
            for nm in re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", mod_txt):
                if nm not in simple_names:
                    simple_names.append(nm)
        return raw_anns, simple_names, mod_txt

    @classmethod
    def _extract_java_types_meta(cls, raw_code: str, stripped_code: str, file_path: str) -> Dict[str, Any]:
        """Extract declared classes/interfaces/enums, visibility, annotations, and hierarchy."""
        fallback_cls = cls._extract_java_class(stripped_code, file_path)
        class_public: Dict[str, bool] = {}
        class_parents: Dict[str, List[str]] = {}
        class_annotations: Dict[str, List[str]] = {}
        primary_class = ""

        parser, _ = get_tree_sitter_java_parser()
        if parser is not None and raw_code:
            try:
                raw_bytes = raw_code.encode("utf-8")
                tree = parser.parse(raw_bytes)
                stack = [tree.root_node]
                type_nodes = []
                while stack:
                    nd = stack.pop()
                    if nd.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
                        type_nodes.append(nd)
                    for ch in reversed(nd.children):
                        stack.append(ch)
                type_nodes.sort(key=lambda n: n.start_byte)
                for tnode in type_nodes:
                    nnode = tnode.child_by_field_name("name")
                    if nnode is None:
                        continue
                    cname = raw_bytes[nnode.start_byte:nnode.end_byte].decode("utf-8", errors="replace").strip()
                    if not cname:
                        continue
                    is_pub = False
                    parents: List[str] = []
                    cls_anns: List[str] = []
                    for ch in tnode.children:
                        if ch.type == "modifiers":
                            _, ann_names, m_txt = cls._extract_ts_annotations(ch, raw_bytes)
                            if re.search(r"\bpublic\b", m_txt):
                                is_pub = True
                            for an in ann_names:
                                if an not in cls_anns:
                                    cls_anns.append(an)
                        elif ch.type in ("superclass", "super_interfaces", "extends_interfaces", "permits"):
                            sub_s = [ch]
                            while sub_s:
                                sn = sub_s.pop()
                                if sn.type in ("type_identifier", "scoped_type_identifier", "generic_type"):
                                    tname = cls._extract_ts_type_name(sn, raw_bytes)
                                    if tname and tname not in parents:
                                        parents.append(tname)
                                    if sn.type == "generic_type":
                                        continue
                                for sch in reversed(sn.children):
                                    sub_s.append(sch)
                    class_public[cname] = is_pub
                    class_parents[cname] = parents
                    class_annotations[cname] = cls_anns
                    if not primary_class or (is_pub and not class_public.get(primary_class, False)):
                        primary_class = cname
                if primary_class:
                    return {
                        "primary_class": primary_class,
                        "class_public": class_public,
                        "class_parents": class_parents,
                        "class_annotations": class_annotations,
                    }
            except Exception as exc:
                logger.debug("Tree-sitter type hierarchy extraction failed, using fallback: %s", exc)

        # Fallback regex hierarchy + class annotation extraction
        for m in re.finditer(
            r"((?:@\w+(?:\([^)]*\))?\s+)*)\b(public\s+)?(?:final\s+|abstract\s+)*(?:class|interface|enum)\s+([A-Za-z0-9_]+)"
            r"(?:\s+extends\s+([A-Za-z0-9_.,\s<>]+?))?(?:\s+implements\s+([A-Za-z0-9_.,\s<>]+?))?\s*\{",
            stripped_code,
        ):
            ann_blk = m.group(1) or ""
            is_pub = bool(m.group(2))
            cname = m.group(3)
            plist: List[str] = []
            for grp in (m.group(4), m.group(5)):
                if grp:
                    for tok in re.split(r",", grp):
                        clean_t = tok.split("<", 1)[0].strip()
                        if clean_t:
                            plist.append(clean_t)
            class_public[cname] = is_pub
            class_parents[cname] = plist
            class_annotations[cname] = re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", ann_blk)
            if not primary_class or (is_pub and not class_public.get(primary_class, False)):
                primary_class = cname

        return {
            "primary_class": primary_class or fallback_cls,
            "class_public": class_public or {fallback_cls: bool(re.search(r"\bpublic\s+(?:final\s+|abstract\s+)*(?:class|interface|enum)\b", stripped_code))},
            "class_parents": class_parents,
            "class_annotations": class_annotations,
        }

    @classmethod
    def _extract_java_field_or_var_types(cls, raw_code: str, stripped_code: str) -> Dict[str, str]:
        """Extract field & variable types cleanly via Tree-sitter AST (fallback to regex)."""
        parser, _ = get_tree_sitter_java_parser()
        if parser is not None and raw_code:
            try:
                raw_bytes = raw_code.encode("utf-8")
                tree = parser.parse(raw_bytes)
                var_types: Dict[str, str] = {}
                stack = [tree.root_node]
                while stack:
                    nd = stack.pop()
                    if nd.type == "field_declaration":
                        tnode = nd.child_by_field_name("type")
                        tname = cls._extract_ts_type_name(tnode, raw_bytes)
                        if tname:
                            for ch in nd.children:
                                if ch.type == "variable_declarator":
                                    vname_n = ch.child_by_field_name("name")
                                    if vname_n is not None:
                                        vname = raw_bytes[vname_n.start_byte:vname_n.end_byte].decode("utf-8", errors="replace")
                                        var_types.setdefault(vname, tname)
                    for ch in reversed(nd.children):
                        stack.append(ch)
                if var_types:
                    return var_types
            except Exception:
                pass
        return cls._extract_java_var_types(stripped_code)

    @classmethod
    def _unwrap_ts_chain(cls, obj_n: Any, raw_bytes: bytes) -> Dict[str, Any]:
        """Extract ordered receiver chain `chain_steps`, `chain_root`, and `chain_root_class`."""
        steps_rev: List[str] = []
        cur = obj_n
        while cur is not None:
            if cur.type == "parenthesized_expression":
                inner = cur.named_children[0] if cur.named_children else None
                cur = inner
                continue
            if cur.type == "method_invocation":
                n_node = cur.child_by_field_name("name")
                if n_node is not None:
                    steps_rev.append(
                        raw_bytes[n_node.start_byte:n_node.end_byte].decode("utf-8", errors="replace").strip()
                    )
                cur = cur.child_by_field_name("object")
                continue
            break

        chain_root = ""
        chain_root_cls = ""
        if cur is not None:
            if cur.type in ("object_creation_expression", "cast_expression"):
                c_t = cls._extract_ts_type_name(cur.child_by_field_name("type"), raw_bytes)
                chain_root = c_t
                chain_root_cls = c_t
            elif cur.type == "identifier":
                t_id = raw_bytes[cur.start_byte:cur.end_byte].decode("utf-8", errors="replace").strip()
                chain_root = t_id
                if t_id and t_id[0].isupper():
                    chain_root_cls = t_id
            elif cur.type == "field_access":
                f_txt = raw_bytes[cur.start_byte:cur.end_byte].decode("utf-8", errors="replace").strip()
                parts = f_txt.split(".")
                if parts[-1] and parts[-1][0].isupper():
                    chain_root = f_txt
                    chain_root_cls = f_txt
                elif parts[0] in ("this", "super") and len(parts) == 2:
                    chain_root = parts[1]
                else:
                    chain_root = parts[-1]
        steps = list(reversed(steps_rev))
        return {
            "chain_method": steps[-1] if steps else "",
            "chain_steps": steps,
            "chain_root": chain_root,
            "chain_root_class": chain_root_cls,
        }

    @classmethod
    def _extract_java_calls_ts(cls, method_node: Any, raw_bytes: bytes) -> List[Dict[str, Any]]:
        """Extract calls, receiver types, constructor chains, method references, and arg counts from Tree-sitter AST."""
        body_node = method_node.child_by_field_name("body") or method_node
        calls: List[Dict[str, Any]] = []
        raw_nodes = []
        stack = [body_node]
        while stack:
            nd = stack.pop()
            if nd.type in (
                "method_invocation",
                "object_creation_expression",
                "explicit_constructor_invocation",
                "method_reference",
            ):
                raw_nodes.append(nd)
            for ch in reversed(nd.children):
                stack.append(ch)
        raw_nodes.sort(key=lambda n: n.start_byte)

        def _count_args(arg_list_node: Any) -> Optional[int]:
            if arg_list_node is None:
                return None
            return len(arg_list_node.named_children)

        for nd in raw_nodes:
            line_no = nd.start_point[0] + 1
            if nd.type == "explicit_constructor_invocation":
                is_sup = any(ch.type == "super" for ch in nd.children)
                is_th = any(ch.type == "this" for ch in nd.children)
                if is_sup or is_th:
                    calls.append({
                        "symbol": "super" if is_sup else "this",
                        "line": line_no,
                        "receiver": "",
                        "receiver_class": "",
                        "arg_count": _count_args(nd.child_by_field_name("arguments")),
                        "is_constructor": True,
                        "is_unqualified": False,
                        "is_this": False,
                        "is_super": False,
                        "is_super_ctor": is_sup,
                        "is_this_ctor": is_th,
                    })
            elif nd.type == "object_creation_expression":
                type_n = nd.child_by_field_name("type")
                full_cls = cls._extract_ts_type_name(type_n, raw_bytes)
                if not full_cls:
                    continue
                simple_cls = full_cls.split(".")[-1]
                calls.append({
                    "symbol": simple_cls,
                    "line": line_no,
                    "receiver": full_cls,
                    "receiver_class": full_cls,
                    "arg_count": _count_args(nd.child_by_field_name("arguments")),
                    "is_constructor": True,
                    "is_unqualified": False,
                    "is_this": False,
                    "is_super": False,
                })
            elif nd.type == "method_reference":
                named = list(nd.named_children)
                is_new_ref = any(ch.type == "new" for ch in nd.children)
                if not named:
                    continue
                obj_part = raw_bytes[named[0].start_byte:named[0].end_byte].decode("utf-8", errors="replace").split("<", 1)[0].strip()
                if not obj_part:
                    continue
                if is_new_ref:
                    simple_cls = obj_part.split(".")[-1]
                    calls.append({
                        "symbol": simple_cls,
                        "line": line_no,
                        "receiver": obj_part,
                        "receiver_class": obj_part,
                        "arg_count": None,
                        "is_constructor": True,
                        "is_unqualified": False,
                        "is_this": False,
                        "is_super": False,
                        "is_method_ref": True,
                    })
                elif len(named) >= 2:
                    m_sym = raw_bytes[named[-1].start_byte:named[-1].end_byte].decode("utf-8", errors="replace").strip()
                    is_th = (obj_part == "this")
                    is_sup = (obj_part == "super")
                    r_cls = obj_part if obj_part.split(".")[-1][:1].isupper() else ""
                    calls.append({
                        "symbol": m_sym,
                        "line": line_no,
                        "receiver": obj_part,
                        "receiver_class": r_cls,
                        "arg_count": None,
                        "is_constructor": False,
                        "is_unqualified": False,
                        "is_this": is_th,
                        "is_super": is_sup,
                        "is_method_ref": True,
                    })
            elif nd.type == "method_invocation":
                name_n = nd.child_by_field_name("name")
                if name_n is None:
                    continue
                sym = raw_bytes[name_n.start_byte:name_n.end_byte].decode("utf-8", errors="replace").strip()
                obj_n = nd.child_by_field_name("object")
                while obj_n is not None and obj_n.type == "parenthesized_expression":
                    obj_n = obj_n.named_children[0] if obj_n.named_children else None
                arg_count = _count_args(nd.child_by_field_name("arguments"))

                recv = ""
                recv_cls = ""
                is_unqual = False
                is_this = False
                is_super = False
                chain_method = ""
                chain_steps: List[str] = []
                chain_root = ""
                chain_root_cls = ""

                if obj_n is None:
                    is_unqual = True
                elif obj_n.type == "this":
                    is_this = True
                    recv = "this"
                elif obj_n.type == "super":
                    is_super = True
                    recv = "super"
                elif obj_n.type == "identifier":
                    recv = raw_bytes[obj_n.start_byte:obj_n.end_byte].decode("utf-8", errors="replace").strip()
                    if recv and recv[0].isupper():
                        recv_cls = recv
                elif obj_n.type == "field_access":
                    full_obj = raw_bytes[obj_n.start_byte:obj_n.end_byte].decode("utf-8", errors="replace").strip()
                    parts = full_obj.split(".")
                    if parts[0] == "this" and len(parts) == 2:
                        recv = parts[1]
                    elif parts[0] == "super" and len(parts) == 2:
                        recv = parts[1]
                    elif parts[-1] and parts[-1][0].isupper():
                        recv = full_obj
                        recv_cls = full_obj
                    else:
                        recv = parts[-1]
                elif obj_n.type == "object_creation_expression":
                    created = cls._extract_ts_type_name(obj_n.child_by_field_name("type"), raw_bytes)
                    recv = created
                    recv_cls = created
                elif obj_n.type == "cast_expression":
                    casted = cls._extract_ts_type_name(obj_n.child_by_field_name("type"), raw_bytes)
                    recv = casted
                    recv_cls = casted
                elif obj_n.type == "method_invocation":
                    ch_info = cls._unwrap_ts_chain(obj_n, raw_bytes)
                    chain_method = ch_info["chain_method"]
                    chain_steps = ch_info["chain_steps"]
                    chain_root = ch_info["chain_root"]
                    chain_root_cls = ch_info["chain_root_class"]

                calls.append({
                    "symbol": sym,
                    "line": line_no,
                    "receiver": recv,
                    "receiver_class": recv_cls,
                    "arg_count": arg_count,
                    "is_constructor": False,
                    "is_unqualified": is_unqual,
                    "is_this": is_this,
                    "is_super": is_super,
                    "chain_method": chain_method,
                    "chain_steps": chain_steps,
                    "chain_root": chain_root,
                    "chain_root_class": chain_root_cls,
                })
        return calls

    @classmethod
    def _extract_java_methods(cls, code: str, raw_code: Optional[str] = None) -> List[Dict[str, Any]]:
        """Extracts declared Java methods, signatures, local var types, and AST calls via Tree-sitter (or regex fallback)."""
        source_for_ast = raw_code if raw_code is not None else code
        parser, _ = get_tree_sitter_java_parser()
        if parser is not None and source_for_ast:
            try:
                raw_bytes = source_for_ast.encode("utf-8")
                tree = parser.parse(raw_bytes)
                methods: List[Dict[str, Any]] = []
                stack = [tree.root_node]
                method_nodes = []
                while stack:
                    node = stack.pop()
                    if node.type in ("method_declaration", "constructor_declaration"):
                        method_nodes.append(node)
                    for ch in reversed(node.children):
                        stack.append(ch)
                method_nodes.sort(key=lambda n: n.start_byte)
                for node in method_nodes:
                    # Skip anonymous inner-class methods (`new Runnable() { ... }`); their enclosing caller owns those calls
                    enclosing_cls = ""
                    is_anon = False
                    p_cur = node.parent
                    while p_cur is not None:
                        if p_cur.type == "object_creation_expression":
                            is_anon = True
                            break
                        if p_cur.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
                            cn = p_cur.child_by_field_name("name")
                            if cn is not None:
                                enclosing_cls = raw_bytes[cn.start_byte:cn.end_byte].decode("utf-8", errors="replace").strip()
                                break
                        p_cur = p_cur.parent
                    if is_anon:
                        continue

                    name_node = node.child_by_field_name("name")
                    if name_node is None:
                        for ch in node.children:
                            if ch.type == "identifier":
                                name_node = ch
                                break
                    if name_node is None:
                        continue
                    m_name = raw_bytes[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="replace")
                    body_node = node.child_by_field_name("body")
                    has_body = body_node is not None
                    header_end = body_node.start_byte if body_node is not None else node.end_byte
                    header_txt = raw_bytes[node.start_byte:header_end].decode("utf-8", errors="replace")
                    full_raw = raw_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
                    body_stripped = strip_java_comments_and_literals_preserve_lines(full_raw)
                    anns: List[str] = []
                    ann_names: List[str] = []
                    visibility = "package"
                    is_static = False
                    for ch in node.children:
                        if ch.type == "modifiers":
                            raw_a, simp_a, mod_txt = cls._extract_ts_annotations(ch, raw_bytes)
                            anns.extend(raw_a)
                            for sa in simp_a:
                                if sa not in ann_names:
                                    ann_names.append(sa)
                            if re.search(r"\bpublic\b", mod_txt):
                                visibility = "public"
                            elif re.search(r"\bprivate\b", mod_txt):
                                visibility = "private"
                            elif re.search(r"\bprotected\b", mod_txt):
                                visibility = "protected"
                            if re.search(r"\bstatic\b", mod_txt):
                                is_static = True

                    # Extract parameter count, varargs, and param_name -> type_name
                    param_var_types: Dict[str, str] = {}
                    param_count = 0
                    has_varargs = False
                    params_node = node.child_by_field_name("parameters")
                    if params_node is not None:
                        for pnode in params_node.named_children:
                            if pnode.type in ("formal_parameter", "spread_parameter", "receiver_parameter"):
                                param_count += 1
                                if pnode.type == "spread_parameter":
                                    has_varargs = True
                                pt = pnode.child_by_field_name("type")
                                pn = pnode.child_by_field_name("name")
                                if pt is None:
                                    for cch in pnode.children:
                                        if cch.type.endswith("type") or cch.type in ("type_identifier", "scoped_type_identifier", "generic_type"):
                                            pt = cch
                                            break
                                if pn is None:
                                    for cch in pnode.children:
                                        if cch.type == "variable_declarator":
                                            pn = cch.child_by_field_name("name")
                                            break
                                        if cch.type == "identifier":
                                            pn = cch
                                            break
                                t_str = cls._extract_ts_type_name(pt, raw_bytes)
                                n_str = raw_bytes[pn.start_byte:pn.end_byte].decode("utf-8", errors="replace").strip() if pn is not None else ""
                                if t_str and n_str:
                                    param_var_types[n_str] = t_str

                    ret_type = ""
                    ret_node = node.child_by_field_name("type")
                    if ret_node is not None:
                        ret_type = cls._extract_ts_type_name(ret_node, raw_bytes)
                    elif node.type == "method_declaration" and re.search(r"\bvoid\b", header_txt):
                        ret_type = "void"

                    # Extract method-local variable types (including Java `var x = new Type()` or `var x = factory.get()`)
                    local_var_types: Dict[str, str] = {}
                    var_init_calls: Dict[str, Dict[str, Any]] = {}
                    if body_node is not None:
                        b_stack = [body_node]
                        while b_stack:
                            bnd = b_stack.pop()
                            if bnd.type == "local_variable_declaration":
                                lt_n = bnd.child_by_field_name("type")
                                lt_str = cls._extract_ts_type_name(lt_n, raw_bytes)
                                for ch in bnd.children:
                                    if ch.type == "variable_declarator":
                                        vn = ch.child_by_field_name("name")
                                        if vn is None:
                                            continue
                                        v_str = raw_bytes[vn.start_byte:vn.end_byte].decode("utf-8", errors="replace").strip()
                                        eff_t = lt_str
                                        if not eff_t or eff_t == "var":
                                            val_n = ch.child_by_field_name("value")
                                            if val_n is not None and val_n.type == "object_creation_expression":
                                                eff_t = cls._extract_ts_type_name(val_n.child_by_field_name("type"), raw_bytes)
                                            elif val_n is not None and val_n.type == "cast_expression":
                                                eff_t = cls._extract_ts_type_name(val_n.child_by_field_name("type"), raw_bytes)
                                            elif val_n is not None and val_n.type == "method_invocation" and v_str:
                                                mn = val_n.child_by_field_name("name")
                                                m_call_sym = raw_bytes[mn.start_byte:mn.end_byte].decode("utf-8", errors="replace").strip() if mn else ""
                                                if m_call_sym:
                                                    ch_meta = cls._unwrap_ts_chain(val_n.child_by_field_name("object"), raw_bytes)
                                                    var_init_calls[v_str] = {
                                                        "method": m_call_sym,
                                                        "chain_steps": ch_meta["chain_steps"],
                                                        "root": ch_meta["chain_root"],
                                                        "root_class": ch_meta["chain_root_class"],
                                                    }
                                        if eff_t and eff_t != "var" and v_str:
                                            local_var_types.setdefault(v_str, eff_t)
                            elif bnd.type == "enhanced_for_statement":
                                et_n = bnd.child_by_field_name("type")
                                en_n = bnd.child_by_field_name("name")
                                et_str = cls._extract_ts_type_name(et_n, raw_bytes)
                                if en_n is not None and et_str and et_str != "var":
                                    en_str = raw_bytes[en_n.start_byte:en_n.end_byte].decode("utf-8", errors="replace").strip()
                                    local_var_types.setdefault(en_str, et_str)
                            for ch in reversed(bnd.children):
                                b_stack.append(ch)

                    calls_ts = cls._extract_java_calls_ts(node, raw_bytes)

                    methods.append({
                        "name": m_name,
                        "line": node.start_point[0] + 1,
                        "annotations": anns,
                        "annotation_names": ann_names,
                        "header": header_txt,
                        "body": body_stripped,
                        "enclosing_class": enclosing_cls,
                        "visibility": visibility,
                        "is_static": is_static,
                        "is_constructor": (node.type == "constructor_declaration"),
                        "has_body": has_body,
                        "param_count": param_count,
                        "has_varargs": has_varargs,
                        "param_var_types": param_var_types,
                        "local_var_types": local_var_types,
                        "var_init_calls": var_init_calls,
                        "return_type": ret_type,
                        "calls_ts": calls_ts,
                    })
                return methods
            except Exception as exc:
                logger.debug("Tree-sitter method extraction failed, falling back to regex: %s", exc)

        methods = []
        lines = code.splitlines()
        raw_lines = raw_code.splitlines() if raw_code else lines

        method_sig_pattern = re.compile(
            r"^\s*(?:@\w+(?:\(.*?\))?\s+)*(public|protected|private)?\s*(static\s+|final\s+|synchronized\s+)*"
            r"(?!class\b|interface\b|enum\b)([\w\<\>\[\]\,\s]+)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\)\s*(?:throws\s+[\w\s\,]+)?\s*\{?"
        )

        current_method = None
        bracket_depth = 0
        current_body = []
        current_raw_body = []

        for idx, line in enumerate(lines):
            line_num = idx + 1
            raw_ln = raw_lines[idx] if idx < len(raw_lines) else line
            clean = line.strip()

            if current_method is None:
                if "(" in clean and not clean.startswith("//") and not clean.startswith("/*") and not clean.startswith("*"):
                    match = method_sig_pattern.match(clean)
                    if match:
                        vis = (match.group(1) or "package").strip()
                        mods = match.group(2) or ""
                        ret = (match.group(3) or "").strip()
                        name = match.group(4)
                        if name not in ("if", "for", "while", "switch", "catch"):
                            params_raw = (match.group(5) or "").strip()
                            p_cnt = 0 if not params_raw else len([p for p in params_raw.split(",") if p.strip()])
                            ann_nms = re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", clean)
                            current_method = {
                                "name": name,
                                "line": line_num,
                                "annotations": [f"@{a}" for a in ann_nms],
                                "annotation_names": ann_nms,
                                "visibility": vis,
                                "is_static": ("static" in mods),
                                "return_type": ret,
                                "has_body": "{" in line,
                                "param_count": p_cnt,
                                "has_varargs": "..." in params_raw,
                            }
                            bracket_depth = line.count("{") - line.count("}")
                            current_body = [line]
                            current_raw_body = [raw_ln]
                            if bracket_depth == 0 and "{" in line:
                                current_method["body"] = "\n".join(current_body)
                                current_method["header"] = raw_ln
                                methods.append(current_method)
                                current_method = None
            else:
                current_body.append(line)
                current_raw_body.append(raw_ln)
                bracket_depth += line.count("{") - line.count("}")
                if bracket_depth <= 0:
                    current_method["body"] = "\n".join(current_body)
                    current_method["header"] = current_raw_body[0] if current_raw_body else ""
                    methods.append(current_method)
                    current_method = None
                    current_body = []
                    current_raw_body = []

        return methods

    @classmethod
    def _classify_java_entry_point(
        cls,
        method_decl: Dict[str, Any],
        class_name: str,
        *,
        is_class_public: bool = True,
        class_annotations: Optional[List[str]] = None,
        class_ancestors: Optional[Set[str]] = None,
    ) -> tuple[bool, str, bool]:
        """Return `(is_proven_entry_point, entry_point_type, is_public_api_candidate)`."""
        name = method_decl["name"]
        header = method_decl.get("header") or method_decl.get("body", "").split("{")[0]
        vis = method_decl.get("visibility") or (
            "private" if re.search(r"\bprivate\b", header)
            else ("protected" if re.search(r"\bprotected\b", header)
                  else ("public" if re.search(r"\bpublic\b", header) else "package"))
        )
        has_body = bool(method_decl.get("has_body", True))
        is_static = bool(method_decl.get("is_static") or re.search(r"\bstatic\b", header))
        ret_type = (method_decl.get("return_type") or "").strip()

        if name == "main" and has_body and vis == "public" and is_static and (not ret_type or ret_type == "void"):
            return True, "MAIN", True

        if not has_body:
            return False, "", False

        m_anns = set(method_decl.get("annotation_names") or [])
        if not m_anns:
            anns_txt = " ".join(method_decl.get("annotations") or [])
            m_anns = set(re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", f"{anns_txt} {header}"))
        c_anns = set(class_annotations or [])
        ancestors = set(class_ancestors or set())

        # Private methods are NEVER valid Spring/Servlet/JAX-RS entry points (e.g. CGLIB proxy uncertainty -> UNVERIFIED)
        if vis != "private":
            if m_anns & cls._API_ROUTE_METHOD_ANNS:
                return True, "API_ROUTE", (is_class_public and vis == "public")
            if ("WebFilter" in c_anns or (ancestors & cls._FILTER_TYPES)) and name in cls._FILTER_METHODS:
                return True, "API_ROUTE", (is_class_public and vis == "public")
            if ("WebServlet" in c_anns or (ancestors & cls._SERVLET_TYPES)) and name in cls._SERVLET_METHODS:
                return True, "API_ROUTE", (is_class_public and vis == "public")
            if (ancestors & cls._INTERCEPTOR_TYPES) and name in cls._INTERCEPTOR_METHODS:
                return True, "API_ROUTE", (is_class_public and vis == "public")

            if m_anns & cls._FRAMEWORK_METHOD_ANNS:
                return True, "FRAMEWORK", (is_class_public and vis == "public")
            if ("CommandLineRunner" in ancestors or "ApplicationRunner" in ancestors) and name == "run":
                return True, "FRAMEWORK", (is_class_public and vis == "public")
            if "ApplicationListener" in ancestors and name == "onApplicationEvent":
                return True, "FRAMEWORK", (is_class_public and vis == "public")
            if ("WebListener" in c_anns or (ancestors & cls._LISTENER_TYPES)) and name in cls._LISTENER_METHODS:
                return True, "FRAMEWORK", (is_class_public and vis == "public")
            for lf_iface, lf_methods in cls._LIFECYCLE_IFACE_METHODS.items():
                if lf_iface in ancestors and name in lf_methods:
                    return True, "FRAMEWORK", (is_class_public and vis == "public")

        is_pub_cand = bool(is_class_public and vis == "public")
        return False, "", is_pub_cand

    @classmethod
    def _is_java_entry_point(
        cls,
        method_decl: Dict[str, Any],
        class_name: str,
        *,
        is_class_public: bool = True,
    ) -> tuple[bool, str]:
        is_ep, ep_type, _ = cls._classify_java_entry_point(
            method_decl, class_name, is_class_public=is_class_public
        )
        return is_ep, ep_type

    @staticmethod
    def _extract_java_imports(code: str) -> Dict[str, Any]:
        """Extracts explicit class imports and wildcard package imports from Java source."""
        explicit: Dict[str, str] = {}
        wildcards: List[str] = []
        for line in code.splitlines():
            clean = line.strip()
            if not clean.startswith("import "):
                continue
            m = re.match(r"^import\s+(?:static\s+)?([a-zA-Z0-9_\.\*]+)\s*;", clean)
            if not m:
                continue
            imp = m.group(1)
            if imp.endswith(".*"):
                wildcards.append(imp[:-2])
            else:
                parts = imp.split(".")
                cls_name = parts[-1]
                explicit[cls_name] = imp
                # Also map static-imported member's enclosing class if capitalized
                if len(parts) >= 2 and parts[-2][0:1].isupper():
                    explicit.setdefault(parts[-2], ".".join(parts[:-1]))
        return {"explicit": explicit, "wildcards": wildcards}

    @staticmethod
    def _extract_java_var_types(code: str) -> Dict[str, str]:
        """Extracts variable/field/parameter type declarations from Java source."""
        var_types: Dict[str, str] = {}
        # Match patterns like: Type varName = ..., pkg.Type varName;, (pkg.Type varName)
        decl_pat = re.compile(
            r"\b(?:final\s+)?((?:[a-z_][a-zA-Z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*)(?:\s*<[^>;{}]+>)?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:[=;,)\]:])"
        )
        for line in code.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("//") or clean.startswith("/*") or clean.startswith("*") or clean.startswith("import ") or clean.startswith("package "):
                continue
            for m in decl_pat.finditer(clean):
                t_name, v_name = m.group(1), m.group(2)
                if v_name not in ("if", "for", "while", "switch", "catch", "return", "new", "throws", "extends", "implements"):
                    var_types.setdefault(v_name, t_name)
        return var_types

    @staticmethod
    def _extract_java_calls(body: str, start_line: int) -> List[Dict[str, Any]]:
        """Extracts constructor calls and method invocations (with FQN, chained, and cast receiver info)."""
        calls = []
        chain_recv = ""
        chain_cls = ""

        # Support full FQN casts/receivers like com.myapp.shaded.io.FileUtils.forceDelete(...)
        call_pat = re.compile(
            r"(?:\(\s*\(\s*((?:[a-z_][a-zA-Z0-9_]*\.)*[A-Z][A-Za-z0-9_\.]*)\s*\)\s*[^)]+\)\s*\.|([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)\s*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
        )

        for offset, line in enumerate(body.splitlines()):
            clean = line.strip()
            if not clean or clean.startswith("//") or clean.startswith("/*") or clean.startswith("*"):
                continue

            # Reset multi-line chain state if this line doesn't start with '.'
            if not clean.startswith("."):
                chain_recv = ""
                chain_cls = ""

            # 1. Constructor calls: new ClassName(...) or new pkg.ClassName(...)
            for m in re.finditer(r"\bnew\s+([A-Za-z0-9_\.]+)\s*\(", clean):
                full_cls = m.group(1)
                simple_cls = full_cls.split(".")[-1]
                calls.append({
                    "symbol": simple_cls,
                    "line": start_line + offset,
                    "receiver": full_cls,
                    "receiver_class": full_cls,
                    "is_constructor": True,
                })

            line_root_recv = chain_recv
            line_root_cls = chain_cls

            for m in call_pat.finditer(clean):
                cast_type, recv, sym = m.group(1), m.group(2), m.group(3)
                if sym in ("if", "for", "while", "switch", "catch", "new", "super", "this", "return"):
                    continue

                prefix = clean[:m.start()].rstrip()
                # Constructor expressions like `new Yaml().load(...)` or `new pkg.Yaml().load(...)`:
                # already emitted in constructor pass above; preserve chained receiver type for `.load(...)`
                if re.search(r"(?:^|[^A-Za-z0-9_])new$", prefix):
                    ctor_cls = f"{recv}.{sym}" if recv else sym
                    line_root_recv = ctor_cls
                    line_root_cls = ctor_cls
                    continue

                is_chained = (not cast_type and not recv and prefix.endswith("."))

                resolved_recv = recv or ""
                inferred_cls = ""
                if cast_type:
                    inferred_cls = cast_type
                    resolved_recv = cast_type
                elif recv:
                    parts = recv.split(".")
                    last_part = parts[-1]
                    if last_part and last_part[0].isupper():
                        # ClassName or FQN like org.apache.commons.io.FileUtils or Outer.Inner
                        inferred_cls = recv
                    elif parts[0] in ("this", "super") and len(parts) >= 2:
                        resolved_recv = last_part

                eff_recv = resolved_recv or (line_root_recv if is_chained else "")
                eff_cls = inferred_cls or (line_root_cls if is_chained else "")

                if not line_root_recv and (eff_recv or eff_cls):
                    line_root_recv = eff_recv
                    line_root_cls = eff_cls

                calls.append({
                    "symbol": sym,
                    "line": start_line + offset,
                    "receiver": eff_recv,
                    "receiver_class": eff_cls,
                    "is_constructor": False,
                })

            if not clean.endswith(";") and not clean.endswith("{") and not clean.endswith("}"):
                chain_recv = line_root_recv
                chain_cls = line_root_cls
            else:
                chain_recv = ""
                chain_cls = ""

        return calls
