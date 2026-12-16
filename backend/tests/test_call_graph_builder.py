"""Unit tests for Phase 1: IntraProjectCallGraph builder."""

import pytest
from apps.reachability_analysis.services.call_graph_builder import (
    CallGraphBuilder,
    IntraProjectCallGraph,
)


def test_python_call_graph_construction():
    source_files = {
        "app/main.py": """
import yaml
from app.service import process_input

def dead_function():
    # Never called from main
    return yaml.dump({'status': 'dead'})

def main():
    data = "key: val"
    process_input(data)

if __name__ == '__main__':
    main()
""",
        "app/service.py": """
import yaml

def process_input(raw):
    return yaml.load(raw)
""",
    }

    cg: IntraProjectCallGraph = CallGraphBuilder.build(source_files, ecosystem="PYPI")

    # 1. Nodes check
    node_names = [n.name for n in cg.nodes.values()]
    assert "main" in node_names
    assert "process_input" in node_names
    assert "dead_function" in node_names

    # 2. Entry point identification
    entry_point_names = [cg.nodes[ep].name for ep in cg.entry_points]
    assert "main" in entry_point_names
    assert "dead_function" not in entry_point_names

    # 3. Directed caller -> callee edges
    main_node_id = next(nid for nid, n in cg.nodes.items() if n.name == "main")
    service_node_id = next(nid for nid, n in cg.nodes.items() if n.name == "process_input")

    # main should have an edge calling process_input
    assert service_node_id in cg.adjacency.get(main_node_id, [])

    # 4. External calls
    service_external = cg.external_calls.get(service_node_id, [])
    ext_symbols = [c["symbol"] for c in service_external]
    assert any("load" in s for s in ext_symbols)


def test_java_call_graph_construction():
    source_files = {
        "src/main/java/com/app/App.java": """
package com.app;

public class App {
    public static void main(String[] args) {
        OrderService service = new OrderService();
        service.processOrder("input");
    }

    public void unusedHelper() {
        // Disconnected dead code
        LegacyParser.parseOld();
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

    cg: IntraProjectCallGraph = CallGraphBuilder.build(source_files, ecosystem="MAVEN")

    # 1. Verify Nodes
    node_names = [n.name for n in cg.nodes.values()]
    assert "main" in node_names
    assert "processOrder" in node_names
    assert "unusedHelper" in node_names

    # 2. Verify Entry Points
    entry_node_names = [cg.nodes[ep].name for ep in cg.entry_points]
    assert "main" in entry_node_names

    # 3. Directed Edge from App.main -> OrderService.processOrder
    main_id = next(nid for nid, n in cg.nodes.items() if n.name == "main")
    order_id = next(nid for nid, n in cg.nodes.items() if n.name == "processOrder")

    assert order_id in cg.adjacency.get(main_id, [])

    # 4. External calls in processOrder
    order_ext = cg.external_calls.get(order_id, [])
    symbols = [c["symbol"] for c in order_ext]
    assert "Yaml" in symbols
    assert "load" in symbols
