# SootUp standalone experiment — PASS

Both fixture assertions passed on Windows, 2026-12-18. This tests static call discovery only.

The small Maven application in src/test/java/demo uses commons-io:commons-io:2.6.
[Apache IO-556](https://issues.apache.org/jira/browse/IO-556) documents the limited path traversal issue
(CVE-2021-29425) in FilenameUtils.normalize(String). The fixture discards the result and performs no file access.

## Reproduce from repository root in PowerShell

Set JAVA_HOME to a JDK and put Maven on PATH. Tested with JDK 25, Maven 3.9.9 and Java 17 bytecode.
The first run needs Maven Central access and a writable Maven cache.

```powershell
.\experiments\sootup_poc\run.ps1
```

The script cleans the experiment target directory, compiles, resolves the classpath and runs Analyze.
Use the script for assertions, as Maven compilation alone does not run them.
A missing target, unresolved required body, graph exception or mismatched expectation fails the run.

## Observed results

Maven reported 22.546 s. The process exited 0. Each time below includes a new SootUp 2.0.0
JavaView, method resolution, class hierarchy call graph construction and breadth-first searches.
JVM startup is excluded. The second case shares a warmed JVM. These are single observations.

| Entry | Graph edges | Time | Result | Assertion |
|---|---:|---:|---|---|
| demo.Reachable | 3 | 4974.00 ms | REACHABLE | PASS |
| demo.Unreachable | 1 | 681.73 ms | UNVERIFIED | PASS |

Observed positive path

```text
<demo.Reachable: void main(java.lang.String[])>
 -> <demo.Reachable: java.lang.String normalize(java.lang.String)>
 -> <org.apache.commons.io.FilenameUtils: java.lang.String normalize(java.lang.String)>
```

Observed negative control path

```text
<demo.Unreachable: void main(java.lang.String[])>
 -> <demo.Unreachable: java.lang.String identity(java.lang.String)>
```

The sink was resolved in both cases. No path to it was found from the second root.
PASS means the known fixture behaved as expected. A missing path remains UNVERIFIED.

## Limits and failures

Only fixture bytecode and the Commons IO jar are supplied to SootUp. The JDK is omitted.
The test checks direct static calls across the library boundary. It does not establish coverage of
library internals, reflection, framework entry points or dynamic dispatch. Only one shortest path
is reported. No input-flow, runtime feasibility or exploitability checks are performed.

The initial sandboxed Maven download failed with AccessDeniedException on the local cache.
Retrying with cache access succeeded. JDK native-access and Unsafe warnings were nonfatal.
SLF4J had no provider, so internal log diagnostics were unavailable.
