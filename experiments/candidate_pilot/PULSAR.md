# Positive callback validation

[Machine-readable report](pulsar.report.json) · [Single task configuration](pulsar.json)

At revision 137df29f85798b00de75460a1acb91c7bc25453f the [Pulsar launcher](https://github.com/apache/pulsar/blob/137df29f85798b00de75460a1acb91c7bc25453f/bin/pulsar#L355) starts ZooKeeper and the [default configuration](https://github.com/apache/pulsar/blob/137df29f85798b00de75460a1acb91c7bc25453f/conf/zookeeper.conf#L34) enables its AdminServer. The distribution/server Maven runtime tree selected org.apache.zookeeper:zookeeper:3.9.2. Only that JAR was analyzed. No application code ran.

Before analysis, the [published 3.9.2 source archive](https://repo.maven.apache.org/maven2/org/apache/zookeeper/zookeeper/3.9.2/zookeeper-3.9.2-sources.jar) independently established the expected direct call. In org/apache/zookeeper/server/admin/JettyAdminServer.java, line 181 registers CommandServlet. Its doGet and doPost implementations call IPAuthenticationProvider.getClientIPAddress at lines 276 and 303. ASM's INVOKESTATIC instructions matched these source lines. SootUp CHA found the same direct edges.

Both candidates were eligible. All four comparisons had a path using only edges common to CHA and ASM. The second candidate, getScheme, had different shortest paths in the individual graphs. The shared route goes through Commands.runGetCommand or runPostCommand, runCommand, handleAuthentication, ProviderRegistry.getServerProvider, getProvider and initialize. ProviderRegistry.java lines 47–48 show the last edge. Initialization is conditional. This additional result was not the preselected positive.

The measured run took 21.66 seconds including analyzer compilation and 15.83 seconds inside the JVM. Maven tree resolution took 49.33 seconds separately. ASM indexed 720 classes and 5,088 bodies. GET and POST left 538 and 531 unresolved CHA declarations respectively. The callback boundary bypasses container dispatch. This validates static paths inside a selected dependency, without establishing a continuous path from Pulsar main, runtime feasibility, vulnerability responsibility or exploitability.

## Reproduce

Run in this directory with Python 3, Maven and JDK 21. The preparation step downloads the pinned sources and binary and runs Maven dependency:tree on the distribution reactor. Use a trusted Maven environment.

    $env:JAVA_HOME = 'C:\Program Files\Java\jdk-21'
    $env:JAVA_TOOL_OPTIONS = '-XX:TieredStopAtLevel=1'
    python -B callbacks.py pulsar.json --prepare

Omit --prepare to reuse the cached inputs. The runner reads the existing export, checks the module and artifact, then resolves signatures in both engines. Only explicit configured callback roots allow protected methods. The callback report requires a shared path and treats missing agreement as UNVERIFIED. It also checks that at least one direct positive has a matching published call site. No candidate names, expected line numbers or paths are supplied to the graph search.
