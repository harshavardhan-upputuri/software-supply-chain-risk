"""Java source parser for Layer 2 backed by Tree-sitter (`tree-sitter-java`).

Uses `tree-sitter` + `tree-sitter-java` CST parsing as the primary parser to cleanly
extract `package`, normal/static/wildcard/multi-line imports, FQN type & call references,
same-package candidate type references, and reflection/classloading sites while ignoring
comments, string literals, character literals, and Java 15+ text blocks.

Tracks CST syntax errors (`has_error` / `ERROR` / `MISSING`) and runtime parser fallback
explicitly so incomplete parses can never silently claim complete `NOT_IMPORTED` status.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

JAVA_LANG_BUILTINS: Set[str] = {
    "Boolean", "Byte", "Character", "CharSequence", "Class", "ClassLoader", "Cloneable",
    "Comparable", "Double", "Enum", "Error", "Exception", "Float", "Integer", "Iterable",
    "Long", "Math", "Number", "Object", "Override", "Package", "Process", "ProcessBuilder",
    "Readable", "Record", "Runnable", "Runtime", "RuntimeException", "SecurityManager",
    "Short", "StackTraceElement", "StrictMath", "String", "StringBuffer", "StringBuilder",
    "SuppressWarnings", "System", "Thread", "ThreadGroup", "ThreadLocal", "Throwable",
    "Void", "Deprecated", "SafeVarargs", "FunctionalInterface",
}

_TREE_SITTER_LANG: Optional[Any] = None
_TREE_SITTER_LOAD_ERR: Optional[str] = None
_TREE_SITTER_TLS = threading.local()
_TREE_SITTER_LOCK = threading.Lock()


def get_tree_sitter_java_parser():
    """Return thread-local `(parser, load_error)` tuple for `tree-sitter-java`."""
    global _TREE_SITTER_LANG, _TREE_SITTER_LOAD_ERR
    cached_parser = getattr(_TREE_SITTER_TLS, "parser", None)
    if cached_parser is not None:
        return cached_parser, None
    if _TREE_SITTER_LOAD_ERR is not None:
        return None, _TREE_SITTER_LOAD_ERR
    try:
        import tree_sitter_java as tsj
        from tree_sitter import Language, Parser

        with _TREE_SITTER_LOCK:
            if _TREE_SITTER_LANG is None and _TREE_SITTER_LOAD_ERR is None:
                _TREE_SITTER_LANG = Language(tsj.language())
            lang = _TREE_SITTER_LANG
        parser = Parser(lang)
        _TREE_SITTER_TLS.parser = parser
        return parser, None
    except Exception as exc:
        _TREE_SITTER_LOAD_ERR = str(exc)
        logger.warning("tree-sitter-java unavailable (%s); falling back to lexical scanner.", exc)
        return None, _TREE_SITTER_LOAD_ERR


@dataclass
class ParsedJavaFile:
    """Structured parse output for one Java compilation unit."""

    file_path: str
    parser_backend: str  # "tree_sitter_java" or "lexical_fallback"
    is_parse_complete: bool
    has_parse_error: bool = False
    parse_error_details: str = ""
    package_name: str = ""
    declared_types: Set[str] = field(default_factory=set)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    explicit_import_simple_names: Dict[str, str] = field(default_factory=dict)
    fqn_references: List[Dict[str, Any]] = field(default_factory=list)
    unqualified_type_refs: List[Dict[str, Any]] = field(default_factory=list)
    call_string_literals: List[Dict[str, Any]] = field(default_factory=list)
    dynamic_loading_sites: List[Dict[str, Any]] = field(default_factory=list)


def strip_java_comments_and_literals_preserve_lines(code: str) -> str:
    """Deterministic fallback lexer preserving newlines while removing comments/strings/text-blocks."""
    out: List[str] = []
    n = len(code)
    i = 0
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        # Line comment //
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if code[i] == "\n":
                    out.append("\n")
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    i += 2
                    break
                i += 1
            out.append(" ")
            continue

        # Java 15+ Text Block """ ... """
        if code.startswith('"""', i):
            i += 3
            while i < n:
                if code[i] == "\n":
                    out.append("\n")
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code.startswith('"""', i):
                    i += 3
                    break
                i += 1
            out.append('""')
            continue

        # String literal "..."
        if ch == '"':
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                if code[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
            continue

        # Char literal '.'
        if ch == "'":
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                if code[i] == "'":
                    i += 1
                    break
                i += 1
            out.append("''")
            continue

        out.append(ch)
        i += 1
    return "".join(out)


class JavaSourceParser:
    """Parses Java files via Tree-sitter CST with explicit fallback & error tracking."""

    _DYNAMIC_CALL_SPEC = (
        ("Class.forName", r"\bClass\.forName\s*\("),
        ("ServiceLoader.load", r"\bServiceLoader\.load(?:Installed)?\s*\("),
        ("ClassLoader.loadClass", r"\bloadClass\s*\("),
        ("ContextClassLoader", r"\bgetContextClassLoader\s*\("),
        ("MethodHandles", r"\bMethodHandles\b"),
        ("ReflectLookup", r"\.(?:getMethod|getDeclaredMethod|getConstructor|getDeclaredConstructor|newInstance)\s*\("),
        ("Method.invoke", r"\bMethod\.invoke\b|\bjava\.lang\.reflect\b"),
        ("Proxy.newProxyInstance", r"\bProxy\.newProxyInstance\s*\("),
        ("DriverManager.getConnection", r"\bDriverManager\.getConnection\s*\("),
        ("Security.addProvider", r"\bSecurity\.(?:addProvider|insertProviderAt)\s*\("),
        ("SpringReflection", r"\b(?:ClassUtils\.forName|BeanUtils\.instantiateClass)\s*\("),
    )

    @classmethod
    def parse_java(cls, file_path: str, code: str) -> ParsedJavaFile:
        """Parse one Java source file cleanly via `tree-sitter-java` (or tracked lexical fallback)."""
        parser, load_err = get_tree_sitter_java_parser()
        if parser is None:
            return cls._parse_lexical_fallback(file_path, code, reason=f"Parser unavailable: {load_err}")

        raw = (code or "").encode("utf-8", errors="replace")
        tree = parser.parse(raw)
        root = tree.root_node
        has_err = bool(getattr(root, "has_error", False))
        err_msg = ""
        if has_err:
            err_lines = cls._collect_error_lines(root)
            err_msg = (
                f"CST syntax/parse errors at line(s) {', '.join(str(ln) for ln in err_lines[:5])}"
                if err_lines
                else "CST syntax/parse error encountered"
            )

        parsed = ParsedJavaFile(
            file_path=file_path,
            parser_backend="tree_sitter_java",
            is_parse_complete=not has_err,
            has_parse_error=has_err,
            parse_error_details=err_msg,
        )

        cls._walk_cst(root, raw, parsed)
        cls._detect_dynamic_sites_clean(
            cls._mask_comments_and_strings_for_dyn(root, raw),
            parsed,
        )
        return parsed

    @staticmethod
    def _node_text(node: Any, raw: bytes) -> str:
        return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    @staticmethod
    def _collect_error_lines(root: Any) -> List[int]:
        lines: List[int] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "ERROR" or getattr(n, "is_missing", False):
                ln = n.start_point[0] + 1
                if ln not in lines:
                    lines.append(ln)
            for ch in reversed(n.children):
                if getattr(ch, "has_error", False) or ch.type == "ERROR" or getattr(ch, "is_missing", False):
                    stack.append(ch)
        return sorted(lines)

    @staticmethod
    def _mask_comments_and_strings_for_dyn(root: Any, raw: bytes) -> str:
        """Mask comments and string/text-block contents while keeping call anchors intact."""
        # Collect byte spans of comments/text_blocks/string_literals inside non-reflection lines?
        # Wait: dynamic calls like Class.forName("...") need call identifiers outside comments/strings.
        buf = bytearray(raw)
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in ("line_comment", "block_comment", "string_literal", "text_block", "character_literal"):
                for idx in range(n.start_byte, min(n.end_byte, len(buf))):
                    if buf[idx] != ord("\n"):
                        buf[idx] = ord(" ")
            else:
                stack.extend(n.children)
        return buf.decode("utf-8", errors="replace")

    @classmethod
    def _walk_cst(cls, root: Any, raw: bytes, parsed: ParsedJavaFile) -> None:
        """Iterative pre-order CST traversal collecting imports, types, FQNs, and same-package refs."""
        # Avoid visiting nested prefixes of the same FQN or re-visiting import/package identifiers
        skip_fqn_subtrees: Set[int] = set()
        stack = [root]
        while stack:
            node = stack.pop()
            ntype = node.type
            line_no = node.start_point[0] + 1

            # Ignore comments, string/char literals, and text blocks structurally
            if ntype in ("line_comment", "block_comment", "string_literal", "text_block", "character_literal"):
                continue

            if ntype == "package_declaration":
                for ch in node.children:
                    if ch.type in ("scoped_identifier", "identifier"):
                        parsed.package_name = cls._node_text(ch, raw).strip()
                        break
                continue

            if ntype == "import_declaration":
                is_static = any(ch.type == "static" for ch in node.children)
                is_wildcard = any(ch.type == "asterisk" for ch in node.children)
                ident_node = next(
                    (ch for ch in node.children if ch.type in ("scoped_identifier", "identifier")),
                    None,
                )
                if ident_node is not None:
                    base = cls._node_text(ident_node, raw).strip()
                    fqn = f"{base}.*" if is_wildcard else base
                    pkg_part = base if is_wildcard else (base.rsplit(".", 1)[0] if "." in base else "")
                    if is_static and not is_wildcard and "." in base:
                        # `import static com.foo.Bar.method;` -> enclosing class `Bar`
                        parts = base.split(".")
                        cls_part = parts[-2]
                        pkg_part = ".".join(parts[:-2]) if len(parts) >= 3 else ""
                    elif is_static and is_wildcard and "." in base:
                        # `import static com.foo.Bar.*;` -> base is `com.foo.Bar`
                        parts = base.split(".")
                        cls_part = parts[-1] if parts[-1][0:1].isupper() else "*"
                        pkg_part = ".".join(parts[:-1]) if (parts[-1][0:1].isupper() and len(parts) >= 2) else base
                    elif is_wildcard:
                        cls_part = "*"
                    else:
                        cls_part = base.rsplit(".", 1)[-1]

                    stmt = re.sub(r"\s+", " ", cls._node_text(node, raw)).strip()
                    parsed.imports.append({
                        "fqn": fqn,
                        "package": pkg_part,
                        "class_name": cls_part,
                        "is_static": is_static,
                        "is_wildcard": is_wildcard,
                        "line": line_no,
                        "statement": stmt[:160],
                    })
                    if not is_wildcard and cls_part:
                        if is_static and "." in base:
                            parsed.explicit_import_simple_names.setdefault(
                                cls_part, ".".join(base.split(".")[:-1])
                            )
                        else:
                            parsed.explicit_import_simple_names.setdefault(cls_part, fqn)
                continue

            # Track declared types in this file to prevent same-package self-type FPs
            if ntype in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration"):
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    tname = cls._node_text(name_node, raw).strip()
                    if tname:
                        parsed.declared_types.add(tname)

            # Collect outermost FQN references cleanly
            if id(node) not in skip_fqn_subtrees:
                if ntype == "scoped_type_identifier":
                    fqn_txt = cls._node_text(node, raw).strip()
                    # Strip generic type arguments if any accidentally embedded
                    fqn_clean = fqn_txt.split("<", 1)[0].strip()
                    if "." in fqn_clean and fqn_clean.split(".", 1)[0][:1].islower():
                        parsed.fqn_references.append({
                            "fqn": fqn_clean,
                            "line": line_no,
                            "statement": cls._node_text(node.parent or node, raw).strip()[:120],
                            "kind": "FQN_TYPE",
                        })
                    for d in node.children:
                        if d.type in ("scoped_type_identifier", "type_identifier"):
                            skip_fqn_subtrees.add(id(d))
                elif ntype in ("marker_annotation", "annotation"):
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        ann_txt = cls._node_text(name_node, raw).strip()
                        if "." in ann_txt and ann_txt.split(".", 1)[0][:1].islower():
                            parsed.fqn_references.append({
                                "fqn": ann_txt,
                                "line": line_no,
                                "statement": cls._node_text(node, raw).strip()[:120],
                                "kind": "FQN_ANNOTATION",
                            })
                            skip_fqn_subtrees.add(id(name_node))
                        elif ann_txt[:1].isupper() and ann_txt not in JAVA_LANG_BUILTINS:
                            parsed.unqualified_type_refs.append({
                                "name": ann_txt,
                                "line": line_no,
                                "statement": cls._node_text(node, raw).strip()[:120],
                                "kind": "ANNOTATION",
                            })
                elif ntype == "field_access":
                    fa_txt = cls._node_text(node, raw).strip()
                    if "." in fa_txt and fa_txt.split(".", 1)[0][:1].islower():
                        # e.g. `org.pkg.Foo` (in `org.pkg.Foo::new` or `org.pkg.Foo.bar()`)
                        parsed.fqn_references.append({
                            "fqn": fa_txt,
                            "line": line_no,
                            "statement": cls._node_text(node.parent or node, raw).strip()[:120],
                            "kind": "FQN_ACCESS",
                        })
                        for d in node.children:
                            if d.type == "field_access":
                                skip_fqn_subtrees.add(id(d))
                elif ntype == "type_identifier":
                    tname = cls._node_text(node, raw).strip()
                    if (
                        tname
                        and tname[0:1].isupper()
                        and tname not in JAVA_LANG_BUILTINS
                        and tname not in parsed.declared_types
                    ):
                        parsed.unqualified_type_refs.append({
                            "name": tname,
                            "line": line_no,
                            "statement": cls._node_text(node.parent or node, raw).strip()[:120],
                            "kind": "TYPE_REF",
                        })
                elif ntype == "method_invocation":
                    # Capture `Helper.method(...)` where `Helper` starts uppercase (unqualified static call)
                    # AND capture string literal arguments for `Class.forName("...")` / `loadClass("...")`
                    obj_node = node.child_by_field_name("object")
                    name_node = node.child_by_field_name("name")
                    args_node = node.child_by_field_name("arguments")
                    callee_name = cls._node_text(name_node, raw).strip() if name_node else ""
                    obj_txt = cls._node_text(obj_node, raw).strip() if obj_node else ""

                    if obj_node is not None and obj_node.type == "identifier" and obj_txt[:1].isupper():
                        if obj_txt not in JAVA_LANG_BUILTINS:
                            parsed.unqualified_type_refs.append({
                                "name": obj_txt,
                                "line": line_no,
                                "statement": cls._node_text(node, raw).strip()[:120],
                                "kind": "STATIC_CALL",
                            })

                    if args_node is not None and (
                        callee_name in ("forName", "loadClass", "load", "loadInstalled", "getConnection")
                    ):
                        call_repr = f"{obj_txt}.{callee_name}" if obj_txt else callee_name
                        for arg_ch in args_node.children:
                            if arg_ch.type == "string_literal":
                                lit = cls._unquote_java_string(cls._node_text(arg_ch, raw))
                                if lit:
                                    parsed.call_string_literals.append({
                                        "callee": call_repr,
                                        "literal": lit,
                                        "line": line_no,
                                        "statement": cls._node_text(node, raw).strip()[:140],
                                    })
                            elif arg_ch.type == "class_literal":
                                cls_txt = cls._node_text(arg_ch, raw).strip()
                                if cls_txt.endswith(".class"):
                                    cls_ref = cls_txt[:-len(".class")].strip()
                                    if "." in cls_ref:
                                        parsed.fqn_references.append({
                                            "fqn": cls_ref,
                                            "line": line_no,
                                            "statement": cls._node_text(node, raw).strip()[:120],
                                            "kind": "CLASS_LITERAL",
                                        })
                                    elif cls_ref[:1].isupper() and cls_ref not in JAVA_LANG_BUILTINS:
                                        parsed.unqualified_type_refs.append({
                                            "name": cls_ref,
                                            "line": line_no,
                                            "statement": cls._node_text(node, raw).strip()[:120],
                                            "kind": "CLASS_LITERAL",
                                        })
                elif ntype == "method_reference":
                    first = node.children[0] if node.children else None
                    if first is not None and first.type == "identifier":
                        ref_txt = cls._node_text(first, raw).strip()
                        if ref_txt[:1].isupper() and ref_txt not in JAVA_LANG_BUILTINS:
                            parsed.unqualified_type_refs.append({
                                "name": ref_txt,
                                "line": line_no,
                                "statement": cls._node_text(node, raw).strip()[:120],
                                "kind": "METHOD_REF",
                            })

            for ch in reversed(node.children):
                stack.append(ch)

    @staticmethod
    def _unquote_java_string(raw_str: str) -> str:
        s = (raw_str or "").strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            return s[1:-1].strip()
        return ""

    @classmethod
    def _detect_dynamic_sites_clean(cls, masked_code: str, parsed: ParsedJavaFile) -> None:
        lines = masked_code.splitlines()
        seen: Set[Tuple[str, int]] = set()
        for label, pat in cls._DYNAMIC_CALL_SPEC:
            regex = re.compile(pat)
            for idx, ln in enumerate(lines, start=1):
                if regex.search(ln):
                    key = (label, idx)
                    if key not in seen:
                        seen.add(key)
                        parsed.dynamic_loading_sites.append({
                            "kind": label,
                            "line": idx,
                            "statement": ln.strip()[:120],
                        })

    @classmethod
    def _parse_lexical_fallback(cls, file_path: str, code: str, reason: str = "") -> ParsedJavaFile:
        """Lexical scanner fallback; always flagged `is_parse_complete=False`."""
        cleaned = strip_java_comments_and_literals_preserve_lines(code or "")
        unbalanced = cleaned.count("{") != cleaned.count("}")
        parsed = ParsedJavaFile(
            file_path=file_path,
            parser_backend="lexical_fallback",
            is_parse_complete=False,
            has_parse_error=unbalanced,
            parse_error_details=reason or ("Unbalanced braces detected in lexical fallback" if unbalanced else "Tree-sitter unavailable; lexical fallback cannot guarantee complete parse"),
        )
        m_pkg = re.search(r"\bpackage\s+([a-zA-Z_][a-zA-Z0-9_\.]*)\s*;", cleaned)
        if m_pkg:
            parsed.package_name = m_pkg.group(1).strip()

        for m in re.finditer(r"\bimport\s+(static\s+)?([a-zA-Z0-9_\.\s]+(?:\.\s*\*)?)\s*;", cleaned):
            is_static = bool(m.group(1))
            raw_imp = re.sub(r"\s+", "", m.group(2))
            is_wildcard = raw_imp.endswith(".*")
            line_no = cleaned[: m.start()].count("\n") + 1
            base = raw_imp[:-2] if is_wildcard else raw_imp
            pkg_part = base if is_wildcard else (base.rsplit(".", 1)[0] if "." in base else "")
            cls_part = "*" if is_wildcard else base.rsplit(".", 1)[-1]
            parsed.imports.append({
                "fqn": raw_imp,
                "package": pkg_part,
                "class_name": cls_part,
                "is_static": is_static,
                "is_wildcard": is_wildcard,
                "line": line_no,
                "statement": f"import {'static ' if is_static else ''}{raw_imp};",
            })

        # Fallback literal inspection on raw source lines (outside comments) for reflection
        cls._detect_dynamic_sites_clean(cleaned, parsed)
        return parsed
