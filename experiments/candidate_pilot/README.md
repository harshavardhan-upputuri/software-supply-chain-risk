# Maven candidate runner

Use `runner.py` for new work. Schema 3 separates evidence by entry point and unresolved cause. Earlier JSON reports are historical. In particular, the original Pulsar launcher path starts in a dependency and used a partial classpath. It cannot count as a verified application result.

## Clean pinned Maven build

Use Python 3.11+, Maven, a full JDK 21 selected by JAVA_HOME, and a trusted GitHub source ZIP. Obtain the expected full commit and archive SHA-256 from independent trusted inputs. The build executes the project's plugins and extensions. Use an appropriate trusted Maven environment. Run from this directory with new output paths.

    python -B build.py SOURCE.zip MODULE --revision COMMIT --sha256 ZIP_SHA256 --output build.json
    python -B runner.py SOURCE.zip MODULE --build-record build.json --output result.json

MODULE is a relative reactor directory. Use a dot for the root project alone. The builder checks the archive digest, root and ZIP commit comment before extracting into a new target workspace. It rejects traversal, symlinks and duplicate paths. Git must be installed. Local Git settings preserve archive line endings. A wrapper distribution with a pinned SHA-256 is checked before use. Otherwise the builder uses Maven on PATH.

Each build uses a fresh Maven local repository, strict checksums, clean install with tests skipped, upstream reactor modules and pinned dependency plugin goals. Maven may still use configured mirrors and active profiles. Optional --threads N controls Maven reactor parallelism (default 1). The builder waits for Maven to exit without a fixed wall-time cutoff. A trailing BUILD SUCCESS log line alone is insufficient when a launcher loses its exit status.

The builder collects the full dependency tree before filtering test and provided entries. Filtering during tree construction can hide mediated compile dependencies. It requires exact agreement with Maven's runtime classpath, retaining Maven order. An in-reactor JAR with a custom filename must match the module coordinate in its tree and the installed artifact digest.

Only a successful build with a matching runtime tree and resolved classpath can emit BUILT. Keep the workspace with its record. A failed attempt writes UNVERIFIED with stage and error details. Do not reuse failed build outputs. The build log is target/WORKSPACE/build.log. Builds may require substantial disk space and network access.

The runner selects the recorded tree, module and isolated repository automatically. It rejects path overrides, rechecks the build log, module POM, JDK release, tree, classpath file and per-artifact fingerprints, and requires the same complete artifact set. Treat records as local trusted build evidence, not signed attestations. A successful build may still contain ambiguous ownership, missing graph declarations or unsupported packaging. Those cases retain the existing uncertainty policy.

For JARs containing versioned classes, RuntimeJar.java reads the JDK's effective class entries and produces a temporary class-only view shared by both engines. It checks duplicate entries and the selected logical-to-physical entry mapping. The report retains the original artifact digest and separate runtime view hash.

## Existing offline inputs

Use Python 3.11+, JAVA_HOME pointing at JDK 21, a trusted checkout compiled at the pinned GitHub ZIP revision and the sibling SootUp tool classpath. From this directory, prepare the tool classpath once if needed.

    mvn -f ../sootup_poc/pom.xml dependency:build-classpath "-Dmdep.outputFile=target/cp.txt"
    python runner.py SOURCE.zip MODULE --checkout CHECKOUT --tree RUNTIME_TREE --build-record BUILD.json --output result.json

MODULE is relative to the checkout. The selected POM must match the ZIP. The runner checks repository name and full revision against task metadata and reads the sibling mapper export. Use --tasks, --export or --tools for other input files. It never invokes the mapper.

Use --resolve instead of --tree to run Maven dependency:tree with runtime scope, -pl and -am in a trusted checkout. Otherwise provide a runtime tree explicitly or place it at MODULE/target/runtime.txt. Use --repo repeatedly to search additional local Maven repositories before ~/.m2/repository. The module uses target/classes or its built JAR. For same-group, same-version reactor classes, --compiled points to a directory containing one class directory per artifact ID. A POM-only module supplies no application bytecode. Candidate-only classpaths are no longer supported.

## Build provenance

A trusted build must supply a record for cached trees and local compiled outputs. Without it, discovery is still available but affected comparisons stay UNVERIFIED. The record is a build assertion, not independent proof of how the compiler ran. Generate it at build time from the clean pinned build, never from untrusted cached files under audit. Example shape with placeholder hashes:

    {
      "revision": "<full commit SHA>",
      "source_sha256": "<ZIP SHA-256>",
      "tree_sha256": "<runtime tree SHA-256>",
      "artifacts": {
        "group:artifact:version": "<compiled output fingerprint>",
        "group:dependency:version": "<JAR SHA-256>"
      }
    }

Use `runner.fingerprint(Path(...))` for each output. For directories it hashes sorted relative POSIX class paths in UTF-8, each followed by a NUL and the raw SHA-256 of that class. Files use ordinary SHA-256. Include every artifact where possible. The module, directories, snapshots, classified JARs and JARs without matching Maven identity metadata require recorded hashes. A conflicting embedded identity blocks analysis even with a matching hash. Keep the record and exact inputs with the report, which includes hashes for tools, outputs, task data, archive, tree and export.

## Interpretation

Discovery scans every available runtime artifact before loading candidates. It recognizes literal Java invocations in top-level bin scripts, Javadoc adjacent to public static methods in public top-level module classes, and direct HttpServlet overrides with standard handler descriptors. Source matching is heuristic. Generated sources, dynamic launchers, other frameworks and indirect overrides can be missed.

| Section | Root evidence |
| --- | --- |
| application | Launcher main owned by the selected module |
| dependency | Launcher main owned by another artifact, including a sibling module |
| library | Documented API owned by the selected module |
| callback | Servlet override with module or dependency origin recorded separately |

All discovered roots are selected by default. For bounded work use --limit N per section and --seed VALUE. The runner ranks signatures by SHA-256 of seed, NUL and signature before consulting any task candidates. Reports list selected roots, skipped counts and unmatched launchers. Empty sections and sampled results cannot establish project-wide absence.

Eligibility requires VERIFIED resolution, COMPLETE Maven resolution, JAR_VERIFIED method existence, AFFECTED OSV status and a COMPILE or RUNTIME module occurrence matching literal POM name (fallback artifact ID) and version. Exact owner and signature pairs retain all confirmation values.

## Ownership and uncertainty

Missing or unsupported runtime entries and unverified provenance still block all classifications. Invalid inputs or an incomplete inventory stop setup. The report distinguishes verified inputs from a globally conflict-free classpath. Only evaluate individual result records within their scope.

* The inventory groups effective class bytes by binary name and SHA-256. Identical copies share a single engine definition, retaining every original owner in duplicate_classes, duplicate_hashes and intermediate path attribution. A root or sink still requires a unique artifact owner. Repeated definitions inside one artifact fail setup.
* All variants with differing hashes are withheld from both engines. The union of their superclass and interface edges identifies affected descendants and possible virtual receiver types. Reachable class, type, field and invocation references are checked against those risks. An affected endpoint, method or dispatch blocks the comparison. When ASM already reaches an ambiguity, the report records the witness and skips CHA for that root. No variant is selected by classpath precedence.
* Unresolved graph evidence, dynamic invocation gaps, timeouts and inconsistent paths stay UNVERIFIED. A positive requires a nontrivial path of shared ASM and CHA edges. NO_PATH_FOUND applies only to a checked root and sink missed by both engines. Neither status proves feasibility or vulnerability attribution. Do not combine callback or dependency paths into an application path.

Per-root diagnostics count distinct affected methods once for unresolved_methods. Causes can overlap. PLATFORM_CLASS indicates a platform resource absent from the subject graph. MISSING_CLASS, MISSING_DECLARATION, NO_BODY, CHA_LOOKUP_FAILED and INVOKEDYNAMIC distinguish the other resolution gaps. AMBIGUOUS_CLASS, AMBIGUOUS_HIERARCHY and AMBIGUOUS_DISPATCH identify ownership risks. See the adjacent .findings.tsv.gz file for the root, engine, cause, affected method, one traversal predecessor when available, and detail. A witness is not an exhaustive list of incoming edges. Reflection, framework dispatch and dynamically loaded classes remain outside reliable coverage.

For a memory-constrained graph, --preflight also stops after ASM when reachable missing bodies or dynamic calls already require UNVERIFIED. These diagnostics cover ASM only and carry cha_skipped. If the JVM fails, the runner discards that batch's partial results and attempts a diagnostic-only ASM pass. That retry cannot produce a definitive verdict. Absence of a finding in ASM-only evidence does not establish complete coverage.

## Controlled regression tests

    python -B -m unittest -v test_runner test_build

The tests use temporary fixtures and the installed tool JARs. They compile a small Java module and dependency, exercise both engines and check selection stability, negative and positive evidence, missing dependencies, duplicate intermediate classes, provenance and conflicting ownership. No benchmark, mapper or backend execution is needed.

## Historical single-module candidate pilot

The [run report](report.json) covers only Flink Core at [e4ea3d81948efab5ef94d31ab3f6b84c92efb793](https://github.com/apache/flink/tree/e4ea3d81948efab5ef94d31ab3f6b84c92efb793/flink-core). The two public library roots are the documented [Class overload](https://github.com/apache/flink/blob/e4ea3d81948efab5ef94d31ab3f6b84c92efb793/flink-core/src/main/java/org/apache/flink/api/common/typeinfo/TypeInformation.java#L198-L208) and [TypeHint overload](https://github.com/apache/flink/blob/e4ea3d81948efab5ef94d31ab3f6b84c92efb793/flink-core/src/main/java/org/apache/flink/api/common/typeinfo/TypeInformation.java#L219-L232). They model callers asking for type information. No Flink job or cluster was run.

## Result

Both roots returned NO_PATH_FOUND for both exact ClassUtils signatures in org.apache.commons:commons-lang3:3.12.0. ASM checked the unique owning class and method descriptors, and SootUp resolved both bodies. The JSON contains the full four comparisons, source and export digests, JAR hashes, missing declarations and timings. Candidate paths are empty.

A control path agreed across both engines, shortened here:

    TypeInformation.of(Class)
      -> TypeExtractor.createTypeInfo(Class)
      -> TypeExtractor.createTypeInfo(Type)
      -> TypeExtractor.privateCreateTypeInfo
      -> TypeExtractor.createTypeInfoWithTypeHierarchy
      -> TypeExtractor.analyzePojo
      -> TypeExtractor.isValidPojoField
      -> ClassUtils.primitiveToWrapper(Class)

The control ends in a different method. The TypeHint root only reached its accessor. Argument construction before entering these APIs is outside the graph.

## Reproduction

Run in this directory on Windows with Python 3, Maven and JDK 21. Use a trusted Maven environment. The runtime tree and compile tree are separate. The four reactor modules are compiled from the pinned ZIP with javac targeting 17 and the export from the Flink parent POM. This is a Java source build, without Maven packaging, test code or generated resources. External dependency JARs must be present in the default local Maven repository. The analyzer uses the sibling experiment's SootUp 2.0.0 and ASM 9.7.1 tool classpath separately from the 20 subject entries.

    $env:JAVA_HOME = 'C:\Program Files\Java\jdk-21'
    $env:JAVA_TOOL_OPTIONS = '-XX:TieredStopAtLevel=1'
    python -B pilot.py pilot.json --prepare

For a repeat analysis with the existing verified source archive, Maven trees and local class outputs, use:

    python -B pilot.py pilot.json --reuse-build

The recorded 39.11 s repeat run includes 26.39 s in the analysis JVM. It excludes downloading, resolving Maven trees and compiling Flink. The first build needed the separate provided compile dependencies and the parent POM's Java RMI export. Use a fresh target directory for clean builds. The JSON config selects exactly one task, root set and ordered reactor. There are no embedded sink names or expected outcomes in the analyzer.

## Interpretation

CHA expands application and dependency classes. ASM independently traverses bytecode calls by declared owner and exact descriptor. Both must find a path for CANDIDATE_REACHABLE, though their paths may differ. Both must miss a resolved candidate from a resolved root for NO_PATH_FOUND. Disagreement or a failed graph or signature check gives UNVERIFIED. Setup failures abort the run. No verdict establishes vulnerable behavior or exploitability.

The Class root has 174 unresolved declarations, including 170 java.* references, three SLF4J binding references and an inherited getMessage call. JDK bodies, dynamic loading, reflection, invokedynamic callbacks, runtime providers and multi-release overrides are not comprehensively modeled. ASM does not expand virtual dispatch. CHA can include infeasible edges. These findings do not cover other APIs, modules or entry points.
