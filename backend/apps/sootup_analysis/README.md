# SootUp revision-bound integration

## Audit and design

GitHub imports use Project.homepage for the canonical URL and ProjectPackage for Maven
name/version pairs. A ProjectGraphNode is a resolved package. VulnerabilityFinding stores
an advisory ID and optional raw OSV data under a package cache. None guarantees a verified
method signature or a source revision. The vulnerability analysis POST saves run metrics,
so this app does not call it. No new tables, migrations or writes.

The two central edits are an INSTALLED_APPS entry in config/settings.py for discovery
and an include in config/urls.py for the new namespace. urls.py and views.py handle DRF
input, profile.py owns the reviewed release, entries and evidence, prepare.py builds
trusted inputs, service.py reads the project and enforces the worker contract.
java/pom.xml and java/src/main/java/Worker.java implement the separate JVM worker.
tests.py exercises the endpoint. See build.log and tests.log for execution evidence.

## Reproduce from repository root in PowerShell

Requires the backend virtual environment, JDK 25 with JAVA_HOME and Maven 3.9.9.
Run preparation with the server stopped. Maven needs a writable cache.
The optional argument reads two SHA-256 checked downloads from the PoC cache.
Omit it to download published sources and POM from Maven Central.

```powershell
Set-Location backend
$py = '.\.venv\Scripts\python.exe'
& $py -m apps.sootup_analysis.prepare ../archive/experiments/sootup_poc/target
$env:USE_SQLITE = '1'
$env:SOOTUP_INTEGRATION = '1'
& $py manage.py check
& $py manage.py test apps.sootup_analysis -v 2
```

The SQLite setting is for tests only. The test creates a Plexus project and package
in a disposable database before making requests. ID 1 below is illustrative.
The local PostgreSQL lookup did not yield a matching project/package. No live records
were imported or changed. Regression requests exercise project detail, graph GET and
the existing vulnerability POST against a seeded cache, without a live OSV lookup.

## Preparing a Git revision

From backend, use a trusted local Git repository with a GitHub HTTPS or SSH origin.
The operator should verify the checkout and its Maven plugins before building.
Maven executes project code under the operator's account. The temporary build
directory isolates artifacts, not process privileges. Use Python 3.11 or newer.

```powershell
& $py -m apps.sootup_analysis.prepare --checkout .\apps\sootup_analysis\java\target\plexus-checkout --revision e7cbadba1b5c78192677da95b355dd790f3a4535
```

Replace the checkout path with your local clone. Git exports the exact commit,
excluding working changes. Submodules are not populated. Symlinks outside test
sources are rejected. The build runs Maven compile with the project's compiler
settings. For a reactor, preparation selects the only compiled module or the one
declaring --entry-class fully.qualified.Name. Ambiguous selections fail closed.
Alternatively select a reactor application with --module relative/path. Maven builds
its prerequisites with -am. The effective POM supplies the output directory and
coordinates. Use --scope compile (default, includes provided dependencies) or
--scope runtime (excludes provided dependencies). Maven dependency:list supplies
artifact coordinates, classifiers and absolute paths. Resolved reactor directories
are merged with the entry module, rejecting duplicate classes. Other JARs are
copied into the build with their SHA-256 digests.

The cached Plexus command above remains available with its original compiler
settings. The two source archive hashes differ because the Git archive includes
the entire repository. Both routes build the same pinned Plexus revision.

## API

Staff authentication required (include CSRF for session POST). Substitute the actual ID.
The project must be Maven and non-benchmark. Selection uses the prepared build's
repository and revision. Both the GitHub project name and homepage must match.
All package rows must agree on one GITHUB_MANIFEST provenance value. Use a full
commit SHA for new imports. The existing Plexus release tag is supported as a
reviewed alias for e7cbadba1b5c78192677da95b355dd790f3a4535. Its GitHub archive's
144 production Java sources and POM matched the pinned Maven inputs byte for byte.
The alias records that reviewed association. A tag-only historical row does not
independently prove the commit at import time. Branch names are not resolved at
request time. Missing or conflicting provenance yields UNVERIFIED.

Preparation writes the trusted release identity and a digest over compiled class
paths and contents. Re-run preparation once for builds created before this change.
The worker is skipped on identity or digest mismatch. Results include the prepared
revision and source archive SHA-256. Keep the build directory operator-controlled.
Each repository and full commit has its own directory under java/target/builds.
The active status selects a fingerprint of module, scope, source identity,
compiled bytecode and resolved artifacts. A new preparation for the same revision
selects one module and scope at a time. Failed preparation blocks that revision
without changing other revisions. Legacy global status files are ignored.
Existing entry aliases and the verified Commons Compress mapping remain available.
No request parameters can change the revision or build profile.

### Direct method checks

POST to the same endpoint with the imported full commit SHA, a canonical SootUp
entry signature and a target signature. The revision must agree with imported
package provenance and the prepared build. Branch-only records require a pinned
import. Requests select existing operator-prepared builds and never run Maven.

```json
{
  "revision": "2c2d0818b0540c59f055f5174db51d0574af46da",
  "entry": "<org.apache.commons.text.WordUtils: java.lang.String capitalize(java.lang.String)>",
  "target": "<org.apache.commons.lang3.StringUtils: boolean isEmpty(java.lang.CharSequence)>"
}
```

This example uses apache/commons-text at release 1.12.0. The response reports
analysis_type METHOD, the selected module and resolved target artifact, with no
CVE or vulnerability attribution. An internal target has a null dependency.
The application owns the root. Every intermediate JAR must pass integrity checks
and every reported edge must match the invocation in the caller bytecode.
Use exactly one of target or cve. CVE mode still uses only the reviewed mapping.
The legacy request below can omit revision because it uses a configured alias.

```http
POST /api/sootup/projects/1/analyze/
Content-Type: application/json

{"cve":"CVE-2023-42503","entry":"read"}
```

Use "close" for the negative control. The JSON below is an excerpt. Both complete
responses including fully qualified paths, evidence and unresolved names are in tests.log.

```json
{
  "project_id": 1,
  "cve": "CVE-2023-42503",
  "release": "org.codehaus.plexus:plexus-archiver:4.7.1",
  "dependency": "org.apache.commons:commons-compress:1.23.0",
  "classification": "REACHABLE",
  "reason": "VERIFIED_PATH",
  "caller_lines": [123,148,168,201,509,244,2034,1691],
  "graph_ms": 6087,
  "analysis_ms": 8538,
  "elapsed_ms": 9988.28
}
```

Bad inputs return 400, unknown project IDs 404. Analysis failures return a 200 result
with UNVERIFIED and a reason such as NO_VERIFIED_MAPPING, METADATA_MISMATCH,
COMPILATION_FAILED, TIMEOUT, SINK_UNRESOLVED, EDGE_UNVERIFIED or NO_PATH.
Requests cannot select an executable, repository, file, build flags or arbitrary method.
The worker accepts JSON via stdin and returns JSON on stdout. It has a 60 s timeout,
1 GiB heap limit and one slot per Django process. The operator build is separate.
Protect its generated target directory and Maven cache from untrusted writes.

## Original integration results — PASS for the single release

Both builds passed (consumer 144 sources in 31.042 s, worker 17.593 s).
Five Django tests passed in 19.564 s, including the real timeout and missing entry.
The worker uses SootUp 2.0.0 CHA over compiled classes and eight compile dependencies.
ASM verifies each exact invocation in the shortest path and its artifact origin.

| Entry | Result | Nodes / calls | CHA ms | Java ms | Service ms | Missing owners / methods |
|---|---|---:|---:|---:|---:|---:|
| read | REACHABLE | 366 / 986 | 6087 | 8538 | 9988.28 | 57 / 1 |
| close | UNVERIFIED (NO_PATH) | 6 / 6 | 2586 | 4804 | 6486.72 | 3 / 0 |

Service time excludes HTTP transport and initial project lookup. The positive path crosses
at TarFile.findEntry to TarArchiveInputStream.getNextTarEntry and ends at
TarArchiveEntry.parseInstantFromDecimalSeconds(String). The control resolves the same sink.
The [CVE advisory](https://nvd.nist.gov/vuln/detail/CVE-2023-42503) describes PAX timestamp
processing. The prior bytecode comparison found validation in 1.24.0 before BigDecimal conversion.

Graph coverage is partial in both runs. Platform classes and optional XZ/Zstd providers
are absent. TarArchiveInputStream.read(byte[]) lacks an exact declaration in the view.
Counts concern graph method owners, not all references. Only a fully checked witness
can yield REACHABLE despite unrelated gaps. Missing paths or incomplete witnesses stay
UNVERIFIED. Reflection, inherited dispatch, paths through additional artifacts and input
feasibility are outside this validation. Static reachability does not prove exploitability.
