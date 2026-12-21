# Cross-dependency validation — PASS

## Scope and evidence

The consumer is [Plexus Archiver 4.7.1](https://repo.maven.apache.org/maven2/org/codehaus/plexus/plexus-archiver/4.7.1/).
This is a Maven component with a public API entry point, not a CLI. Its published POM selects
org.apache.commons:commons-compress:1.23.0. The experiment uses the upstream source JAR and
POM without edits. No generated driver, dependency override or synthetic caller is used.

[CVE-2023-42503](https://nvd.nist.gov/vuln/detail/CVE-2023-42503) concerns CPU consumption
while parsing high-precision PAX timestamps. I compared the following method in the 1.23.0 and
1.24.0 Maven binaries using javap -p -c on TarArchiveEntry. In 1.23.0 the first instructions
construct BigDecimal directly from the String. In 1.24.0 a format and length check precedes
conversion and rejects invalid input with IOException. This identifies the affected method
even though the same signature exists in both versions. The runner pins SHA-256 for the
consumer sources, POM and affected dependency.

## Reproduce

Windows PowerShell Core 7, JDK 25.0.1 (JAVA_HOME), Maven 3.9.9 and curl.exe.
Run from repository root with Maven Central access and a writable Maven cache.

```powershell
.\experiments\sootup_poc\cross.ps1
```

Maven compiles 144 upstream Java files targeting Java 8 and writes its compile classpath
to target/consumer/target/cp.txt. The runner invokes compiler and dependency goals directly,
skipping packaging, metadata generation and upstream tests. It builds the analyzer separately.
Only the consumer classes and eight Maven-resolved JARs enter SootUp. All are marked Application
to allow dependency body traversal. The analyzer's own classpath is separate.

Each case uses a new JVM (-Xmx1g), JavaView and SootUp 2.0.0 CHA graph with a single root.
Breadth-first search returns one shortest path. ASM rereads consumer class files and the pinned
dependency JAR independently. Every path step must have a matching invocation owner, name,
parameter types and return type in the exact caller body. Both roots and the sink must have
bodies. See cross.log for full signatures, compiler output and diagnostics.

## Bytecode evidence

All steps below are in order. TarFile belongs to org.codehaus.plexus.archiver.tar.
TarArchiveEntry and TarArchiveInputStream belong to org.apache.commons.compress.archivers.tar.
ArchiveEntry belongs to org.apache.commons.compress.archivers. Each line number refers to the
caller. Opcode 182 is invokevirtual, 183 invokespecial and 184 invokestatic.

```text
TarFile.getInputStream(ArchiveEntry)
  123 182 -> TarFile.getInputStream(TarArchiveEntry)
  148 183 -> TarFile.getInputStream(TarArchiveEntry, TarArchiveEntry)
  168 183 -> TarFile.findEntry(TarArchiveEntry, TarArchiveEntry)
  201 182 -> TarArchiveInputStream.getNextTarEntry()
  509 183 -> TarArchiveInputStream.applyPaxHeadersToCurrentEntry(Map, List)
  244 182 -> TarArchiveEntry.updateEntryFromPaxHeaders(Map)
 2034 183 -> TarArchiveEntry.processPaxHeader(String, String, Map)
 1691 184 -> TarArchiveEntry.parseInstantFromDecimalSeconds(String)

TarFile.close()
  114 182 -> TarArchiveInputStream.close()
```

The public close method is an independent upstream entry point on the identical classpath.
The control requires its cross-JAR call and absence of a path to the resolved parser.
A passing control means the expected observation occurred. It gives no safety assurance.

## Measured results

Both analyzer processes exited 0. The clean consumer build reported 3 min 02 s and the
analyzer Maven invocation 6.470 s. Full runner elapsed time was 218.864 s with sources
and dependencies cached. See [captured output](cross.log).

| Root | Classification | Nodes / calls | CHA ms | Analysis ms | JVM wall ms | Observed peak bytes |
|---|---|---:|---:|---:|---:|---:|
| getInputStream | REACHABLE | 366 / 986 | 2055.69 | 2598.88 | 2864 | 260759552 |
| close | UNVERIFIED | 6 / 6 | 1189.67 | 2107.56 | 2503 | 168570880 |

Analysis includes body resolution, graph initialization, search, graph diagnostics and ASM checks.
Wall time includes JVM launch. Windows PeakWorkingSet64 sampled every 50 ms includes native
memory and may miss the last interval. These are individual observations, not capacity estimates.

## Failures and bounds

The initial sandbox download failed DNS resolution. Retrying with network access succeeded.
Version 4.2.7 was excluded because its dependency predates the affected code.
The final run had no missing classpath files, build failures or failed assertions.
Java 8 compiler warnings, JDK access/deprecation warnings and missing SLF4J provider were nonfatal.

Diagnostics cover graph method owners, not every reference in every class. The positive graph
had 57 unresolved owners including 54 platform types (no JDK bodies), ZstdInputStream,
SingleXZInputStream and XZInputStream. One additional exact declaration/body lookup failed
for TarArchiveInputStream.read(byte[]). The lookup does not search inherited implementations.
None of these gaps is on the verified path. The control lacked java.io.InputStream,
java.util.Iterator and java.util.List with no additional missing declarations on resolved owners.

PASS applies to this public API crossing into the pinned dependency and the functioning control.
The whole graph is incomplete. CHA can include infeasible branches and miss dynamic behavior.
No archive was processed. This does not establish attacker control, exploitability or safety.
No Django integration was performed.
