# Apache Commons Compress 1.20 — PASS for static reachability

Windows, 2026-12-18. Run from repository root with PowerShell, Maven 3.9.9,
JAVA_HOME pointing at JDK 25.0.1 and the default Maven cache.

```powershell
.\experiments\sootup_poc\real.ps1
```

The runner checks the SHA-256 of the published org.apache.commons:commons-compress:1.20
JAR (already cached here), builds the analyzer and launches a separate JVM with -Xmx1g.
SootUp 2.0.0 reads only this JAR as application bytecode. The CLI and target are
both upstream code. No fixture, archive or project code was executed.

[CVE-2021-35515](https://advisories.gitlab.com/pkg/maven/org.apache.commons/commons-compress/CVE-2021-35515/)
affects codec list construction in versions 1.6 through 1.20. I compared the 1.20 and 1.21
Folder bytecode with javap -p -c. The fixed getOrderedCoders() checks for a repeated
coder and throws IOException. The original adds coders without that check.

## Measurements

| Run | Maven | CHA | Analysis | JVM wall | Observed peak working set (bytes) | Exit |
|---|---:|---:|---:|---:|---:|---:|
| Missing analyzer dependency | — | — | — | 1.912 s | 83,124,224 | 1 |
| First shortest path | 6.416 s | 1.88915 s | 3.91101 s | 4.276 s | 243,982,336 | 0 |
| Final, one path per direct caller | 8.242 s | 2.30250 s | 4.58431 s | 5.052 s | 245,567,488 | 0 |

Both successful graphs had 314 method signatures and 1,013 calls. Analysis includes
view setup, body resolution, class hierarchy analysis (CHA) and breadth-first search.
JVM wall includes startup and output. Maven is timed separately. The Windows process
peak working set was polled every 50 ms, including native memory. The last interval
can be missed. These are individual runs with different search scopes.

## REACHABLE — observed paths

Names shortened within org.apache.commons.compress.archivers.sevenz.
The runner prints fully qualified signatures.

```text
CLI.main(String[])
 -> SevenZFile.<init>(File)
 -> SevenZFile.<init>(File, SevenZFileOptions)
 -> SevenZFile.<init>(File, char[], SevenZFileOptions)
 -> SevenZFile.<init>(SeekableByteChannel, String, byte[], boolean, SevenZFileOptions)
 -> SevenZFile.readHeaders(byte[])
 -> SevenZFile.initializeArchive(StartHeader, byte[], boolean)
 -> SevenZFile.readEncodedHeader(ByteBuffer, Archive, byte[])
 -> Folder.getOrderedCoders()

CLI.main(String[])
 -> SevenZFile.getNextEntry()
 -> SevenZFile.buildDecodingStream(int)
 -> SevenZFile.buildDecoderStack(Folder, long, int, SevenZArchiveEntry)
 -> Folder.getOrderedCoders()
```

## Failures and limits

The runtime-only Maven classpath omitted test-scoped Commons IO. SootUp failed
to load FilenameUtils during body resolution (UNVERIFIED). Including the full
analyzer classpath fixed it. SLF4J had no provider and JDK access/deprecation
warnings persisted. Neither stopped analysis.

The graph omits JDK and optional dependency bodies. It tests an upstream CLI
within one artifact. Cross-artifact consumer coverage remains untested here.
CHA can include infeasible calls. These paths establish static reachability only.
No exploitability or input-flow test was performed. Missing paths and failed runs
remain UNVERIFIED.
