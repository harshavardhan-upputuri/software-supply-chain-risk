"""Unit tests for Phase 2: ReachabilityPathSolver and Call Chain Certificates."""

import pytest
from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder
from apps.reachability_analysis.services.reachability_path_solver import (
    ReachabilityPathSolver,
    ReachabilityPathResult,
)


def test_reachability_path_found_multi_hop():
    """Tests multi-hop path from entry point to vulnerable library call."""
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;

public class App {
    public static void main(String[] args) {
        OrderService service = new OrderService();
        service.processOrder("input");
    }
}
""",
        "src/main/java/com/app/OrderService.java": """
package com.app;
import org.yaml.snakeyaml.Yaml;

public class OrderService {
    public void processOrder(String data) {
        Yaml yaml = new Yaml();
        yaml.load(data);
    }
}
""",
    }

    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res: ReachabilityPathResult = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["load"],
        package_name="org.yaml:snakeyaml",
    )

    assert res.is_reachable is True
    assert res.verdict == "REACHABLE"
    assert len(res.call_chain) == 2

    # Step 1: Entry Point (main)
    assert res.call_chain[0].is_entry_point is True
    assert res.call_chain[0].function_name == "main"

    # Step 2: Sink Caller (processOrder)
    assert res.call_chain[1].is_sink_caller is True
    assert res.call_chain[1].function_name == "processOrder"
    assert res.call_chain[1].sink_symbol_invoked == "load"

    # Call chain string check
    assert "main()" in res.call_chain_string
    assert "processOrder()" in res.call_chain_string
    assert "load()" in res.call_chain_string


def test_reachability_dead_code_pruning():
    """Tests that a vulnerable call in disconnected dead code is pruned as UNREACHABLE."""
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;

public class App {
    public static void main(String[] args) {
        System.out.println("Hello World");
    }

    public void deadMethod() {
        // Never called from main!
        LegacyFileHandler.createTemp();
    }
}
""",
        "src/main/java/com/app/LegacyFileHandler.java": """
package com.app;
import com.google.common.io.Files;

public class LegacyFileHandler {
    public static void createTemp() {
        Files.createTempDir();
    }
}
""",
    }

    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res: ReachabilityPathResult = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["createTempDir"],
        package_name="com.google.guava:guava",
    )

    # Must be identified as dead code and pruned!
    assert res.is_reachable is False
    assert res.verdict == "DEAD_CODE_PRUNED"
    assert "dead code" in res.evidence.lower()
    assert "createTempDir" in res.evidence


def test_reachability_symbol_never_invoked():
    """Tests when target symbol does not appear anywhere in code."""
    source_files = {
        "app/main.py": """
def main():
    print("Normal App")
""",
    }

    cg = CallGraphBuilder.build(source_files, ecosystem="PYPI")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["FileBackedOutputStream"],
    )

    assert res.is_reachable is False
    assert res.verdict == "UNREACHABLE"
    assert "never invoked" in res.evidence.lower()


def test_reachability_import_scoping_blocks_unrelated_file():
    """Same-named method in a file that does NOT import the vulnerable package must not match."""
    source_files = {
        "src/main/java/com/app/SimpleFormatter.java": """
package com.app;
public class SimpleFormatter {
    public static void main(String[] args) {
        helper();
    }
    public static void helper() {
        ExternalUtil.customSink();
    }
}
""",
        "src/main/java/com/app/Log4jUser.java": """
package com.app;
import org.apache.logging.log4j.Logger;
public class Log4jUser {
    public void unused() {}
}
""",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["customSink"],
        package_name="org.apache.logging.log4j:log4j-core",
        imported_files={"src/main/java/com/app/Log4jUser.java"},
    )
    assert res.is_reachable is False
    assert res.verdict == "UNREACHABLE"


def test_reachability_filters_generic_jdk_stopwords():
    """Generic JDK/Object symbols like getSimpleName or StringBuilder must not be matched."""
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;
public class App {
    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        sb.toString();
        App.class.getSimpleName();
    }
}
""",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["getSimpleName", "StringBuilder"],
        imported_files={"src/main/java/com/app/App.java"},
    )
    assert res.is_reachable is False
    assert res.verdict == "UNVERIFIED"
    assert "no specific vulnerable method" in res.evidence.lower()


def test_unresolved_receiver_returns_unverified():
    """Bare or unresolved variable receiver must return UNVERIFIED, never UNREACHABLE."""
    source_files = {
        "src/main/java/com/app/Service.java": """
package com.app;
import org.yaml.snakeyaml.Yaml;

public class Service {
    public void run(Object cfg) {
        helper().load(cfg);
    }
    private DynamicObj helper() { return null; }
}
""",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["Yaml.load"],
        package_name="org.yaml:snakeyaml",
        imported_files={"src/main/java/com/app/Service.java"},
    )
    assert res.is_reachable is False
    assert res.verdict == "UNVERIFIED"


def test_incomplete_call_graph_returns_unverified():
    """Syntax/parse failure or incomplete source scan must return UNVERIFIED instead of UNREACHABLE."""
    source_files = {
        "app/main.py": "def main():\n    return 1\n",
        "app/broken.py": "def bad(:\n    pass\n",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="PYPI")
    assert "app/broken.py" in cg.parse_failed_files

    res_parse = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["FileBackedOutputStream"],
        package_name="com.google.guava:guava",
    )
    assert res_parse.verdict == "UNVERIFIED"

    # Even with valid call graph, incomplete scan coverage blocks UNREACHABLE
    valid_cg = CallGraphBuilder.build({"app/main.py": "def main():\n    return 1\n"}, ecosystem="PYPI")
    res_trunc = ReachabilityPathSolver.solve(
        call_graph=valid_cg,
        target_symbols=["FileBackedOutputStream"],
        package_name="com.google.guava:guava",
        is_scan_complete=False,
        scan_gaps=["10 source files were skipped."],
    )
    assert res_trunc.verdict == "UNVERIFIED"


def test_dead_code_with_di_annotation_returns_unverified():
    """Dead-code sink inside a DI-annotated Java class must downgrade to UNVERIFIED."""
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;
public class App {
    public static void main(String[] args) {
        System.out.println("ok");
    }
}
""",
        "src/main/java/com/app/LegacyJob.java": """
package com.app;
import com.google.common.io.Files;
import org.springframework.scheduling.annotation.Scheduled;

public class LegacyJob {
    @Scheduled(cron = "0 0 * * * *")
    private void cleanup() {
        Files.createTempDir();
    }
}
""",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="MAVEN")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["Files.createTempDir"],
        package_name="com.google.guava:guava",
    )
    assert res.is_reachable is False
    assert res.verdict == "UNVERIFIED"


def test_transitive_not_called_directly_returns_unverified():
    """Uninspected transitive dependency cannot be declared UNREACHABLE from app non-calls alone."""
    source_files = {
        "app/main.py": "import urllib3\ndef main():\n    return 1\n",
    }
    cg = CallGraphBuilder.build(source_files, ecosystem="PYPI")
    res = ReachabilityPathSolver.solve(
        call_graph=cg,
        target_symbols=["PoolManager.urlopen"],
        package_name="urllib3",
        dependency_type="TRANSITIVE",
    )
    assert res.is_reachable is False
    assert res.verdict == "UNVERIFIED"
