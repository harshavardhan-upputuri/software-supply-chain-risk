"""Tests for Layer 1 Scope Filter."""

from apps.reachability_analysis.services.layer1_scope_filter import Layer1ScopeFilter


def test_known_dev_packages():
    res = Layer1ScopeFilter.evaluate_scope("pytest", manifests={})
    assert res["status"] in ("TEST_ONLY", "DEV_ONLY")
    assert res["is_production"] is False

    res2 = Layer1ScopeFilter.evaluate_scope("flake8", manifests={})
    assert res2["is_production"] is False


def test_dev_manifest_detection():
    manifests = {
        "requirements.txt": "requests==2.31.0\nurllib3>=1.26.0\n",
        "requirements-dev.txt": "faker==18.0.0\nfactory-boy==3.2.0\n",
    }

    # faker is in dev manifest only (and not in known test framework set)
    res_dev = Layer1ScopeFilter.evaluate_scope("faker", manifests=manifests)
    assert res_dev["status"] == "DEV_ONLY"
    assert res_dev["is_production"] is False
    assert "requirements-dev.txt" in res_dev["evidence"]

    # requests is in runtime manifest
    res_runtime = Layer1ScopeFilter.evaluate_scope("requests", manifests=manifests)
    assert res_runtime["status"] == "RUNTIME"
    assert res_runtime["is_production"] is True


def test_transitive_fallback():
    # Without manifest declaration, scope cannot be verified; mark L1 UNVERIFIED while proceeding to L2/L3
    res = Layer1ScopeFilter.evaluate_scope("some-transitive-lib", manifests={})
    assert res["status"] == "UNVERIFIED"
    assert res["is_production"] is True
    assert res.get("is_scope_verified") is False


def test_maven_provided_scope_preserved():
    pom_xml = """<project>
        <dependencies>
            <dependency>
                <groupId>javax.servlet</groupId>
                <artifactId>javax.servlet-api</artifactId>
                <version>4.0.1</version>
                <scope>provided</scope>
            </dependency>
        </dependencies>
    </project>"""
    res = Layer1ScopeFilter.evaluate_scope(
        "javax.servlet:javax.servlet-api",
        manifests={"pom.xml": pom_xml},
        ecosystem="MAVEN",
    )
    assert res["status"] == "PROVIDED"
    assert res["is_production"] is True
