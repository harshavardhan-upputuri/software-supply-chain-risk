"""Layer 3: Function & Method Call Graph Matcher.

Inspects in-memory source files (Python AST and Java token streams) to verify
if any function or constructor call invokes the proven vulnerable symbol/method associated with a CVE.
"""

import ast
import logging
import re
from typing import Dict, List, Any, Set, Optional

logger = logging.getLogger(__name__)


class Layer3CallGraphMatcher:
    """Matches project function invocations against proven vulnerable CVE symbols."""

    @classmethod
    def match_call(
        cls,
        package_name: str,
        vulnerable_symbols: Optional[Any] = None,
        source_files: Optional[Dict[str, str]] = None,
        ecosystem: str = "PYPI",
        vulnerable_symbol: Optional[Any] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Checks if any source file invokes the specific vulnerable method or function.

        STRICT CRITERION:
        If no specific vulnerable symbol is identified in the CVE advisory/commit,
        we do not guess or falsely mark harmless utility classes as vulnerable.
        """
        eco = (ecosystem or "PYPI").upper()
        source_files = source_files or {}

        # Merge vulnerable_symbol or vulnerable_symbols
        raw_symbols = vulnerable_symbols if vulnerable_symbols is not None else vulnerable_symbol
        if isinstance(raw_symbols, str):
            symbols_list = [raw_symbols]
        elif isinstance(raw_symbols, (list, tuple, set)):
            symbols_list = list(raw_symbols)
        else:
            symbols_list = []

        target_symbols = [s.strip() for s in symbols_list if s and len(s.strip()) > 1]

        if not target_symbols:
            return {
                "status": "UNVERIFIED",
                "is_called": False,
                "call_locations": [],
                "evidence": "No specific vulnerable method or symbol identified in CVE advisory. Insufficient sink evidence.",
            }

        call_locations = []
        ext = ".java" if eco == "MAVEN" else ".py"
        matching_files = [
            (file_path, code)
            for file_path, code in source_files.items()
            if code and file_path.endswith(ext)
        ]

        if not matching_files:
            return {
                "status": "UNVERIFIED",
                "is_called": False,
                "call_locations": [],
                "evidence": f"No {ext} source files available to check symbol invocation.",
            }

        for file_path, code in matching_files:
            if eco == "MAVEN":
                calls = cls._find_calls_in_java(code, target_symbols)
            else:
                calls = cls._find_calls_in_python(code, target_symbols)

            for c in calls:
                call_locations.append({
                    "file": file_path,
                    "line": c["line"],
                    "call": c["call"],
                    "matched_symbol": c["symbol"],
                })

        is_called = len(call_locations) > 0
        if is_called:
            first = call_locations[0]
            evidence = (
                f"Vulnerable symbol '{first['matched_symbol']}' invoked in "
                f"'{first['file']}' (line {first['line']}): '{first['call']}'"
            )
            status = "CALLED"
        else:
            evidence = (
                f"Specific vulnerable symbol(s) {target_symbols[:3]} never invoked in project code."
            )
            status = "NOT_CALLED"

        return {
            "status": status,
            "is_called": is_called,
            "call_locations": call_locations,
            "evidence": evidence,
        }

    @classmethod
    def _find_calls_in_java(cls, code: str, target_symbols: List[str]) -> List[Dict[str, Any]]:
        """Finds method and constructor invocations in Java code."""
        results = []
        for line_num, line in enumerate(code.splitlines(), start=1):
            clean = line.strip()
            if clean.startswith("//") or clean.startswith("/*") or clean.startswith("*"):
                continue

            # Skip method/class declaration headers (e.g. "public void methodName(...) {")
            if re.match(r"^(?:public|protected|private)\s+(?:static\s+|final\s+)*[\w\<\>\[\]]+\s+\w+\s*\(", clean):
                continue

            for sym in target_symbols:
                pattern = rf"(?:\b{re.escape(sym)}\s*\(|new\s+{re.escape(sym)}\s*\()"
                if re.search(pattern, clean):
                    results.append({
                        "line": line_num,
                        "call": clean[:70],
                        "symbol": sym,
                    })
                    break
        return results

    @classmethod
    def _find_calls_in_python(cls, code: str, target_symbols: List[str]) -> List[Dict[str, Any]]:
        """Parses Python file AST looking for Call nodes matching target symbols."""
        results = []
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    matched = cls._match_python_call_node(node.func, target_symbols)
                    if matched:
                        call_repr = cls._ast_func_repr(node.func)
                        results.append({
                            "line": getattr(node, "lineno", 0),
                            "call": f"{call_repr}(...)",
                            "symbol": matched,
                        })
        except SyntaxError:
            for sym in target_symbols:
                pattern = rf"\b{re.escape(sym)}\s*\("
                for line_num, line in enumerate(code.splitlines(), start=1):
                    if re.search(pattern, line):
                        results.append({
                            "line": line_num,
                            "call": line.strip()[:60],
                            "symbol": sym,
                        })
        return results

    @classmethod
    def _match_python_call_node(cls, func_node: ast.AST, target_symbols: List[str]) -> Optional[str]:
        if isinstance(func_node, ast.Name):
            if func_node.id in target_symbols:
                return func_node.id
        elif isinstance(func_node, ast.Attribute):
            if func_node.attr in target_symbols:
                return func_node.attr
            if isinstance(func_node.value, ast.Name) and func_node.value.id in target_symbols:
                return f"{func_node.value.id}.{func_node.attr}"
        return None

    @staticmethod
    def _ast_func_repr(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        elif isinstance(func_node, ast.Attribute):
            val_repr = func_node.value.id if isinstance(func_node.value, ast.Name) else "..."
            return f"{val_repr}.{func_node.attr}"
        return "call"
