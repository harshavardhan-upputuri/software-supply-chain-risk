"""Comprehensive Layer 4 tests: entry points, execution paths, dead-code pruning, and verdict integrity."""

import io
import os
import sys
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(1, str(PROJECT_ROOT))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ.setdefault("USE_SQLITE", "1")

import django

django.setup()

from django.core.management import call_command

call_command("migrate", interactive=False)

from django.utils import timezone
from apps.dependency_graph.models import (
    PackageVulnerabilityCache,
    Project,
    ProjectGraph,
    ProjectGraphNode,
    VulnerabilityFinding,
)
from apps.reachability_analysis.services.call_graph_builder import CallGraphBuilder
from apps.reachability_analysis.services.layer2_import_analyzer import Layer2ImportAnalyzer
from apps.reachability_analysis.services.reachability_coordinator import ReachabilityCoordinator
from apps.reachability_analysis.services.reachability_path_solver import ReachabilityPathSolver
from apps.reachability_analysis.services.vulnerability_sink_extractor import VulnerabilitySinkExtractor


def _create_m2_jar(
    repo_dir: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    class_entries: list[str],
) -> Path:
    jar_dir = repo_dir / Path(*group_id.split(".")) / artifact_id / version
    jar_dir.mkdir(parents=True, exist_ok=True)
    jar_path = jar_dir / f"{artifact_id}-{version}.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        for e in class_entries:
            zf.writestr(e, b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34")
    return jar_path


def _build_tar_gz(root_prefix: str, files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in files.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            ti = tarfile.TarInfo(name=f"{root_prefix}/{rel.lstrip('/')}")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _mock_tar_resp(tar_bytes: bytes):
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {"Content-Type": "application/gzip"}
    resp.content = tar_bytes
    resp.text = ""
    return resp


def _setup_maven_cve_project(name: str, pkg: str, ver: str, cve_id: str, sym: str):
    now = timezone.now()
    cache, _ = PackageVulnerabilityCache.objects.update_or_create(
        ecosystem="MAVEN",
        package_name=pkg,
        package_version=ver,
        defaults={
            "check_status": PackageVulnerabilityCache.STATUS_VULNERABLE,
            "last_checked_at": now,
            "next_check_at": now,
        },
    )
    cache.findings.all().delete()
    VulnerabilityFinding.objects.create(
        cache=cache,
        vulnerability_id=cve_id,
        summary=f"Vulnerability in {sym}",
        raw_data={"symbol": sym},
    )

    Project.objects.filter(ecosystem="MAVEN", project_name=name).delete()
    proj = Project.objects.create(
        ecosystem="MAVEN",
        project_type="GITHUB",
        project_name=name,
        homepage=f"https://github.com/{name}",
    )
    graph = ProjectGraph.objects.create(
        project=proj, status=ProjectGraph.STATUS_COMPLETE, input_fingerprint=f"fp-{name}"
    )
    ProjectGraphNode.objects.create(
        project_graph=graph,
        system="MAVEN",
        name=pkg,
        version=ver,
        is_original_project_package=True,
        relation="DIRECT",
        depth=1,
    )
    return proj


def _run_e2e_maven(tmp_path: Path, name: str, files: dict[str, str | bytes], *, sym: str = "Yaml.load", cve_id: str = "CVE-2022-1471"):
    fake_m2 = tmp_path / "m2"
    _create_m2_jar(fake_m2, "org.yaml", "snakeyaml", "1.33", ["org/yaml/snakeyaml/Yaml.class"])
    _create_m2_jar(fake_m2, "commons-io", "commons-io", "2.11.0", ["org/apache/commons/io/FileUtils.class"])
    proj = _setup_maven_cve_project(name, "org.yaml:snakeyaml", "1.33", cve_id, sym)
    tar_bytes = _build_tar_gz("repo-l4-test", files)
    ws_root = tmp_path / f"ws_{name.replace('/', '_')}"
    with patch("pathlib.Path.home", return_value=tmp_path / "empty_home"), \
         patch.object(ReachabilityCoordinator, "_discover_maven_repo_dirs", return_value=[fake_m2]), \
         patch("requests.Session.get", return_value=_mock_tar_resp(tar_bytes)):
        return ReachabilityCoordinator(workspaces_root=ws_root).analyze_project(proj, force_refresh=True)


def _pom_yaml() -> str:
    return (
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>com.l4</groupId><artifactId>app</artifactId><version>1.0.0</version>"
        "<dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies>"
        "</project>"
    )


def test_l4_01_spring_boot_controller_di_service_to_sink_and_safe_sibling(tmp_path):
    """Spring Boot @RestController + constructor/field DI interface -> @Service impl -> private sink vs safe controller."""
    # Positive: @RestController -> @Autowired Service interface -> ServiceImpl -> private decode() -> Yaml.load
    files_pos = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/app/ParserService.java": "package com.app;\npublic interface ParserService { String parseConfig(String raw); }\n",
        "src/main/java/com/app/DefaultParserService.java": (
            "package com.app;\n"
            "import org.springframework.stereotype.Service;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "@Service\n"
            "public class DefaultParserService implements ParserService {\n"
            "    @Override\n"
            "    public String parseConfig(String raw) { return decodeYaml(raw); }\n"
            "    private String decodeYaml(String s) { return String.valueOf(new Yaml().load(s)); }\n"
            "}\n"
        ),
        "src/main/java/com/app/ConfigController.java": (
            "package com.app;\n"
            "import org.springframework.beans.factory.annotation.Autowired;\n"
            "import org.springframework.web.bind.annotation.*;\n"
            "@RestController\n"
            "@RequestMapping(\"/cfg\")\n"
            "public class ConfigController {\n"
            "    @Autowired\n"
            "    private ParserService parserService;\n"
            "    @PostMapping(\"/upload\")\n"
            "    public String upload(@RequestBody String body) { return parserService.parseConfig(body); }\n"
            "    @GetMapping(\"/health\")\n"
            "    public String health() { return \"ok\"; }\n"
            "}\n"
        ),
    }
    cg = CallGraphBuilder.build(files_pos, ecosystem="MAVEN")
    upload_id = "src/main/java/com/app/ConfigController.java::ConfigController.upload"
    health_id = "src/main/java/com/app/ConfigController.java::ConfigController.health"
    svc_parse_id = "src/main/java/com/app/DefaultParserService.java::DefaultParserService.parseConfig"
    assert upload_id in cg.entry_points and cg.nodes[upload_id].entry_point_type == "API_ROUTE"
    assert health_id in cg.entry_points and cg.nodes[health_id].entry_point_type == "API_ROUTE"
    # Internal service method is NOT itself a route/main entry point; it is reached only from controller!
    assert svc_parse_id not in cg.entry_points

    res_pos = _run_e2e_maven(tmp_path, "l4/spring-controller-pos", files_pos)
    assert res_pos["status"] == "COMPLETED"
    f_pos = res_pos["findings"][0]
    assert f_pos["verdict"] == "REACHABLE"
    assert "upload()" in f_pos["call_chain_string"]
    assert "parseConfig()" in f_pos["call_chain_string"]
    assert "decodeYaml()" in f_pos["call_chain_string"]
    assert "Yaml.load()" in f_pos["call_chain_string"]

    # Negative: Controller only calls health(), sink sits in an unreferenced private helper (no reflection) -> DEAD_CODE_PRUNED
    files_neg = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/app/HealthController.java": (
            "package com.app;\n"
            "import org.springframework.web.bind.annotation.*;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "@RestController\n"
            "public class HealthController {\n"
            "    @GetMapping(\"/ping\")\n"
            "    public String ping() { return \"pong\"; }\n"
            "    private void legacyDeadParse(String raw) { new Yaml().load(raw); }\n"
            "}\n"
        ),
    }
    res_neg = _run_e2e_maven(tmp_path, "l4/spring-controller-neg", files_neg)
    assert res_neg["findings"][0]["verdict"] == "DEAD_CODE_PRUNED"


def test_l4_02_scheduled_task_and_event_listener_async_and_private_scheduled_guard(tmp_path):
    """@Scheduled -> service -> sink and @EventListener -> @Async service -> sink are REACHABLE; @Scheduled on private stays UNVERIFIED."""
    # 1. Scheduled task -> service -> sink (no main()!)
    files_sched = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/job/SyncJob.java": (
            "package com.job;\n"
            "import org.springframework.scheduling.annotation.Scheduled;\n"
            "public class SyncJob {\n"
            "    private final JobService svc = new JobService();\n"
            "    @Scheduled(cron = \"0 0 * * * *\")\n"
            "    public void runNightlySync() { svc.executeSync(\"cfg\"); }\n"
            "}\n"
        ),
        "src/main/java/com/job/JobService.java": (
            "package com.job;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class JobService { public void executeSync(String raw) { new Yaml().load(raw); } }\n"
        ),
    }
    res_sched = _run_e2e_maven(tmp_path, "l4/scheduled-reach", files_sched)
    assert res_sched["findings"][0]["verdict"] == "REACHABLE"
    assert "runNightlySync()" in res_sched["findings"][0]["call_chain_string"]
    assert "executeSync()" in res_sched["findings"][0]["call_chain_string"]

    # 2. Event listener -> @Async service -> sink (also package-private @EventListener supported!)
    files_ev = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/ev/OrderEventListener.java": (
            "package com.ev;\n"
            "import org.springframework.context.event.EventListener;\n"
            "public class OrderEventListener {\n"
            "    private final AuditService auditService = new AuditService();\n"
            "    @EventListener\n"
            "    void handleOrder(String evPayload) { auditService.logAsync(evPayload); }\n"
            "}\n"
        ),
        "src/main/java/com/ev/AuditService.java": (
            "package com.ev;\n"
            "import org.springframework.scheduling.annotation.Async;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "public class AuditService {\n"
            "    @Async\n"
            "    public void logAsync(String data) { new Yaml().load(data); }\n"
            "}\n"
        ),
    }
    res_ev = _run_e2e_maven(tmp_path, "l4/event-listener-reach", files_ev)
    assert res_ev["findings"][0]["verdict"] == "REACHABLE"
    assert "handleOrder()" in res_ev["findings"][0]["call_chain_string"]
    assert "logAsync()" in res_ev["findings"][0]["call_chain_string"]

    # 3. @Scheduled on private method -> invalid/uncertain proxy target -> UNVERIFIED (never REACHABLE, never DEAD_CODE_PRUNED)
    files_priv_sched = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/job/App.java": "package com.job;\npublic class App { public static void main(String[] a) {} }\n",
        "src/main/java/com/job/BrokenScheduled.java": (
            "package com.job;\nimport org.springframework.scheduling.annotation.Scheduled;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class BrokenScheduled { @Scheduled(fixedRate = 1000) private void hidden() { new Yaml().load(\"x\"); } }\n"
        ),
    }
    res_priv = _run_e2e_maven(tmp_path, "l4/private-sched-uv", files_priv_sched)
    assert res_priv["findings"][0]["verdict"] == "UNVERIFIED"


def test_l4_03_private_reachable_vs_unreferenced_private_and_cycles(tmp_path):
    """Test private method reachable through public handler, unreferenced private method pruning, and recursive/cyclic graphs."""
    # 1. Reachable through recursive/cyclic internal private methods -> REACHABLE with terminating BFS
    files_cycle_reach = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/cyc/TreeApp.java": (
            "package com.cyc;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class TreeApp {\n"
            "    public static void main(String[] args) { stepA(args[0], 3); }\n"
            "    private static void stepA(String s, int n) {\n"
            "        if (n <= 0) { privateSink(s); return; }\n"
            "        stepB(s, n - 1);\n"
            "    }\n"
            "    private static void stepB(String s, int n) { stepA(s, n); }\n"
            "    private static void privateSink(String s) { new Yaml().load(s); }\n"
            "}\n"
        ),
    }
    res_reach = _run_e2e_maven(tmp_path, "l4/cyclic-reach", files_cycle_reach)
    assert res_reach["findings"][0]["verdict"] == "REACHABLE"
    chain = res_reach["findings"][0]["call_chain_string"]
    assert "main()" in chain and "stepA()" in chain and "privateSink()" in chain and "Yaml.load()" in chain

    # 2. Disconnected mutual recursion calling sink cleanly terminates and prunes -> DEAD_CODE_PRUNED
    files_cycle_dead = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/cyc/DeadCycleApp.java": (
            "package com.cyc;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class DeadCycleApp {\n"
            "    public static void main(String[] args) { System.out.println(\"safe\"); }\n"
            "    private static void deadCycleA(int n) { if (n > 0) deadCycleB(n - 1); }\n"
            "    private static void deadCycleB(int n) { deadCycleA(n); new Yaml().load(\"x\"); }\n"
            "}\n"
        ),
    }
    res_dead = _run_e2e_maven(tmp_path, "l4/cyclic-dead", files_cycle_dead)
    assert res_dead["findings"][0]["verdict"] == "DEAD_CODE_PRUNED"


def test_l4_04_polymorphism_inheritance_chained_ctor_and_safe_override(tmp_path):
    """Test multi-hop chains, parenthesized casts, method references, interface dispatch, inherited ctors, and safe override non-FP."""
    # Positive 1: Multi-hop chain `ctx.getFactory().getParser().parse(...)` + parenthesized cast + interface dispatch to YamlParser
    files_chain = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/ch/Parser.java": "package com.ch;\npublic interface Parser { void parse(String s); }\n",
        "src/main/java/com/ch/YamlParser.java": (
            "package com.ch;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class YamlParser implements Parser { @Override public void parse(String s) { new Yaml().load(s); } }\n"
        ),
        "src/main/java/com/ch/ParserFactory.java": (
            "package com.ch;\npublic class ParserFactory { public Parser getParser() { return new YamlParser(); } }\n"
        ),
        "src/main/java/com/ch/AppContext.java": (
            "package com.ch;\npublic class AppContext { public ParserFactory getFactory() { return new ParserFactory(); } }\n"
        ),
        "src/main/java/com/ch/ChainApp.java": (
            "package com.ch;\n"
            "public class ChainApp {\n"
            "    public static void main(String[] args) {\n"
            "        var ctx = new AppContext();\n"
            "        ctx.getFactory().getParser().parse(args[0]);\n"
            "    }\n"
            "}\n"
        ),
    }
    res_chain = _run_e2e_maven(tmp_path, "l4/multihop-poly-chain", files_chain)
    assert res_chain["findings"][0]["verdict"] == "REACHABLE"
    assert "YamlParser.java" in res_chain["findings"][0]["call_chain_string"]

    # Positive 2: Cast unwrap + method reference + inherited no-arg constructor calling sink
    files_poly = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/poly/Parser.java": "package com.poly;\npublic interface Parser { void parse(String s); }\n",
        "src/main/java/com/poly/BaseHandler.java": (
            "package com.poly;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class BaseHandler {\n"
            "    public BaseHandler() { initDanger(); }\n"
            "    private void initDanger() { new Yaml().load(\"init\"); }\n"
            "}\n"
        ),
        "src/main/java/com/poly/ChildHandler.java": "package com.poly;\npublic class ChildHandler extends BaseHandler {}\n",
        "src/main/java/com/poly/App.java": (
            "package com.poly;\nimport java.util.List;\n"
            "public class App {\n"
            "    public static void main(String[] args) {\n"
            "        ((Parser) new Holder().getObj()).parse(args[0]);\n"
            "        List.of(\"a\").forEach(App::bootChild);\n"
            "    }\n"
            "    private static void bootChild(String x) { new ChildHandler(); }\n"
            "}\n"
            "class Holder { Object getObj() { return null; } }\n"
        ),
    }
    res_ctor = _run_e2e_maven(tmp_path, "l4/ctor-methodref", files_poly)
    assert res_ctor["findings"][0]["verdict"] == "REACHABLE"
    assert "bootChild()" in res_ctor["findings"][0]["call_chain_string"]
    assert "BaseHandler()" in res_ctor["findings"][0]["call_chain_string"]

    # Negative (FP regression guard): Child overrides dangerous Parent method safely -> Parent method NOT reachable!
    files_safe_override = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/ov/ParentDanger.java": (
            "package com.ov;\nimport org.yaml.snakeyaml.Yaml;\n"
            "class ParentDanger {\n"
            "    void handle(String s) { new Yaml().load(s); }\n"
            "}\n"
        ),
        "src/main/java/com/ov/SafeChild.java": (
            "package com.ov;\n"
            "public class SafeChild extends ParentDanger {\n"
            "    @Override\n"
            "    public void handle(String s) { System.out.println(s); }\n"
            "}\n"
        ),
        "src/main/java/com/ov/App.java": (
            "package com.ov;\n"
            "public class App {\n"
            "    public static void main(String[] a) { new SafeChild().handle(a[0]); }\n"
            "}\n"
        ),
    }
    res_ov = _run_e2e_maven(tmp_path, "l4/safe-override", files_safe_override)
    assert res_ov["findings"][0]["verdict"] == "DEAD_CODE_PRUNED"


def test_l4_05_framework_callbacks_filters_interceptors_servlets_and_runners(tmp_path):
    """Framework callbacks (@WebFilter, HandlerInterceptor, HttpServlet, CommandLineRunner) are proven entry points."""
    files_cb = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/cb/AuthFilter.java": (
            "package com.cb;\n"
            "import jakarta.servlet.*;\n"
            "import jakarta.servlet.annotation.WebFilter;\n"
            "@WebFilter(\"/*\")\n"
            "public class AuthFilter implements Filter {\n"
            "    public void doFilter(ServletRequest req, ServletResponse res, FilterChain ch) {\n"
            "        Helper.check(req.toString());\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/cb/Helper.java": (
            "package com.cb;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class Helper { public static void check(String s) { new Yaml().load(s); } }\n"
        ),
    }
    cg = CallGraphBuilder.build(files_cb, ecosystem="MAVEN")
    ep_id = "src/main/java/com/cb/AuthFilter.java::AuthFilter.doFilter"
    assert ep_id in cg.entry_points
    assert cg.nodes[ep_id].entry_point_type == "API_ROUTE"

    res_cb = _run_e2e_maven(tmp_path, "l4/webfilter-reach", files_cb)
    assert res_cb["findings"][0]["verdict"] == "REACHABLE"

    # Also test CommandLineRunner.run -> FRAMEWORK entry point
    files_runner = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/run/BootTask.java": (
            "package com.run;\n"
            "import org.springframework.boot.CommandLineRunner;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "public class BootTask implements CommandLineRunner {\n"
            "    @Override\n"
            "    public void run(String... args) { new Yaml().load(args[0]); }\n"
            "}\n"
        ),
    }
    res_run = _run_e2e_maven(tmp_path, "l4/cli-runner", files_runner)
    assert res_run["findings"][0]["verdict"] == "REACHABLE"

    # Also test Spring MVC HandlerInterceptor.preHandle (API_ROUTE) & HttpServlet.doPost (API_ROUTE)
    files_icp = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/icp/CustomAuthInterceptor.java": (
            "package com.icp;\n"
            "import org.springframework.web.servlet.HandlerInterceptor;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "public class CustomAuthInterceptor implements HandlerInterceptor {\n"
            "    @Override\n"
            "    public boolean preHandle(Object req, Object res, Object handler) {\n"
            "        new Yaml().load(String.valueOf(req));\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        ),
    }
    cg_icp = CallGraphBuilder.build(files_icp, ecosystem="MAVEN")
    icp_id = "src/main/java/com/icp/CustomAuthInterceptor.java::CustomAuthInterceptor.preHandle"
    assert icp_id in cg_icp.entry_points and cg_icp.nodes[icp_id].entry_point_type == "API_ROUTE"
    res_icp = _run_e2e_maven(tmp_path, "l4/interceptor-reach", files_icp)
    assert res_icp["findings"][0]["verdict"] == "REACHABLE"


def test_l4_06_reflection_spi_config_and_unresolved_dynamic_dispatch_stay_unverified(tmp_path):
    """Reflection, META-INF/services SPI, getBean/Proxy, and unresolved interface dispatch MUST return UNVERIFIED."""
    # 1. Reflection calling sink via Class.forName + Method.invoke
    files_refl = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/ref/DynMain.java": (
            "package com.ref;\n"
            "public class DynMain {\n"
            "    public static void main(String[] args) throws Exception {\n"
            "        Class<?> cls = Class.forName(\"com.ref.HiddenTarget\");\n"
            "        Object inst = cls.getDeclaredConstructor().newInstance();\n"
            "        cls.getMethod(\"exec\", String.class).invoke(inst, args[0]);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/ref/HiddenTarget.java": (
            "package com.ref;\nimport org.yaml.snakeyaml.Yaml;\n"
            "class HiddenTarget {\n"
            "    void exec(String raw) { new Yaml().load(raw); }\n"
            "}\n"
        ),
    }
    res_refl = _run_e2e_maven(tmp_path, "l4/reflection-unverified", files_refl)
    assert res_refl["findings"][0]["verdict"] == "UNVERIFIED"

    # 2. SPI-registered class via META-INF/services (even if package-private / uncalled directly) -> NEVER pruned as DEAD_CODE_PRUNED!
    files_spi = {
        "pom.xml": _pom_yaml(),
        "src/main/resources/META-INF/services/com.spi.Codec": "com.spi.YamlSpiCodec\n",
        "src/main/java/com/spi/App.java": "package com.spi;\npublic class App { public static void main(String[] a) {} }\n",
        "src/main/java/com/spi/YamlSpiCodec.java": (
            "package com.spi;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class YamlSpiCodec {\n"
            "    void decodeSpi(String s) { new Yaml().load(s); }\n"
            "}\n"
        ),
    }
    res_spi = _run_e2e_maven(tmp_path, "l4/spi-unverified", files_spi)
    assert res_spi["findings"][0]["verdict"] == "UNVERIFIED"

    # 3. Unresolved dynamic dispatch (`getBean` + unlinked interface + private sink caller in unrelated impl) -> UNVERIFIED
    files_dyn = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/dyn/Action.java": "package com.dyn;\npublic interface Action { void run(String s); }\n",
        "src/main/java/com/dyn/YamlWorker.java": (
            "package com.dyn;\nimport org.yaml.snakeyaml.Yaml;\n"
            "class YamlWorker {\n"
            "    void executeInternal(String s) { new Yaml().load(s); }\n"
            "}\n"
        ),
        "src/main/java/com/dyn/App.java": (
            "package com.dyn;\n"
            "public class App {\n"
            "    public static void main(String[] args) {\n"
            "        Action act = ctx.getBean(args[0], Action.class);\n"
            "        act.run(args[1]);\n"
            "    }\n"
            "}\n"
        ),
    }
    res_dyn = _run_e2e_maven(tmp_path, "l4/dynamic-dispatch-unverified", files_dyn)
    assert res_dyn["findings"][0]["verdict"] == "UNVERIFIED"


def test_l4_07_arbitrary_public_method_is_not_promoted_to_application_entry_point(tmp_path):
    """Public method inside a manifested application is NOT automatically an entry point (must NOT be REACHABLE or blindly pruned)."""
    files_pub = {
        "pom.xml": _pom_yaml(),
        "src/main/java/com/app/Application.java": (
            "package com.app;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "@RestController\n"
            "public class Application {\n"
            "    public static void main(String[] args) { }\n"
            "    @GetMapping(\"/status\")\n"
            "    public String status() { return \"ok\"; }\n"
            "}\n"
        ),
        "src/main/java/com/app/InternalPublicUtil.java": (
            "package com.app;\nimport org.yaml.snakeyaml.Yaml;\n"
            "public class InternalPublicUtil {\n"
            "    public void exportConfig(String raw) { new Yaml().load(raw); }\n"
            "}\n"
        ),
    }
    cg = CallGraphBuilder.build(files_pub, ecosystem="MAVEN")
    export_id = "src/main/java/com/app/InternalPublicUtil.java::InternalPublicUtil.exportConfig"
    assert export_id in cg.nodes
    assert cg.nodes[export_id].is_entry_point is False
    assert cg.nodes[export_id].is_public_api_candidate is True
    assert export_id not in cg.entry_points

    res_pub = _run_e2e_maven(tmp_path, "l4/public-non-entry", files_pub)
    assert res_pub["findings"][0]["verdict"] == "UNVERIFIED"
    assert res_pub["reachable_cves"] == 0


def test_l4_08_osv_qualified_imports_sink_extraction():
    """Verify OSV ecosystem_specific.imports preserves qualified Class.method sink pairs."""
    raw = {
        "affected": [
            {
                "ecosystem_specific": {
                    "imports": [
                        {"path": "org.yaml.snakeyaml.Yaml", "symbols": ["load", "loadAll"]}
                    ]
                }
            }
        ]
    }
    sink = VulnerabilitySinkExtractor.extract_sinks("CVE-2022-OSV-QUAL", raw_data=raw)
    assert sink.extraction_source == "OSV_SYMBOLS"
    assert "org.yaml.snakeyaml.Yaml.load" in sink.qualified_symbols
    assert "org.yaml.snakeyaml.Yaml.loadAll" in sink.qualified_symbols
