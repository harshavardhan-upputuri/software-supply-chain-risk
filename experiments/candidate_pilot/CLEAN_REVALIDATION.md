# Clean Maven revalidation

Both clean reactors exited successfully under JDK 21. All discovered roots were selected. Only Flink passed the class ownership gate. Neither run established a reachable candidate. No result establishes project-wide absence.

| Measurement | [Flink build](flink.clean.build.json) · [report](flink.clean.report.json) | [Pulsar build](pulsar.clean.build.json) · [report](pulsar.clean.report.json) |
|---|---:|---:|
| Module | flink-core | distribution/server |
| Revision prefix | e4ea3d8 | 137df29 |
| Maven | 3.8.6 | 3.9.9 |
| Reactor modules | 12 | 57 |
| Build wrapper time | 1,508.89 s | 3,130.48 s |
| Runner wall time | 179.58 s | 134.14 s |
| Available runtime entries | 20/20 | 335/335 |
| Effective versioned JAR views | 3 | 44 |
| Duplicate class names | 0 | 1,238 |
| Verified classpath | Yes | No |
| Unmatched launcher classes | 0 | 0 |

| Scope | Selected roots | Comparisons | NO_PATH_FOUND | UNVERIFIED |
|---|---:|---:|---:|---:|
| Flink library | 485 | 970 | 34 | 936 |
| Pulsar dependency launcher | 24 | 48 | 0 | 48 |
| Pulsar callback | 27 | 54 | 0 | 54 |

Neither selected module had a module-owned launcher main. Pulsar's distribution is a POM. Its launcher classes, including PulsarBrokerStarter and QuorumPeerMain, are owned by other runtime artifacts. Both candidates per project retain UNCONFIRMED_DIFF_ONLY.

## Evidence and changes from the [offline runs](REVALIDATION.md)

Flink's 20 entries now have clean provenance. An independent offline full-tree resolution reproduced the build record's 20 hashes and dependency order. The runner observed ClassUtils only in org.apache.commons:commons-lang3:3.12.0. Both engines missed both candidates for 17 roots with no reported gaps. The other 468 roots had 29,000 unresolved declaration or dynamic-call gaps summed across roots, with a maximum of 800 per root. Counts are not globally distinct. TypeInformation.of(Class) had 202 gaps and stayed unverified. TypeInformation.of(TypeHint) had zero and yielded two scoped misses.

Pulsar's earlier wrapper lost the exit code. Its log was never promoted to a verified record. The previous scope-filtered tree listed 305 dependencies, of which the offline pilot located 132. Resolving the complete tree before filtering matched all 335 entries on the fresh two-thread build. Maven warned about secondary repository metadata transfers. Strict checksums, TLS and HTTP blocking remained enabled.

Both ZooKeeper candidates have one observed owner, org.apache.zookeeper:zookeeper:3.9.2. No selected entry class was duplicated. Other definitions conflict, including different bytes for javax.ws.rs.BadRequestException in jakarta.ws.rs:jakarta.ws.rs-api:2.1.6 and javax.ws.rs:javax.ws.rs-api:2.1. The global uniqueness check therefore blocked graph construction. Pulsar unresolved declarations are unmeasured. The historical ZooKeeper path is dependency-scoped and remains unverified. Dropping a JAR or selecting an arbitrary duplicate would change the analyzed classpath.

The 14 controlled tests passed. Build and runner timings exclude failed attempts, separate diagnostic commands and test execution. The Flink record predates the full-tree change. Its runner invocation used the recorded tree, unaffected by the later change to standalone --resolve.
