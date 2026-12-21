# Corrected runner revalidation

Both offline runs completed discovery. Neither passed the classpath and provenance checks. The runner generated 1,010 UNVERIFIED root–candidate records and ran zero call graphs. Unresolved declarations, graph runtimes and path feasibility were therefore unmeasured. No build record was inferred from cached files.

| Measurement | [Flink Core](flink.revalidated.json) | [Pulsar distribution/server](pulsar.revalidated.json) |
|---|---:|---:|
| Pinned revision prefix | e4ea3d8 | 137df29 |
| Available runtime entries | 20/20 | 132/305 |
| Missing entries | 0 | 173 |
| Duplicate class names | 0 | 353 |
| JARs with unverified identity | 5 | 19 |
| JARs with unsupported versioned classes | 3 | 17 |
| Unmatched launcher classes | 0 | 22 |
| Application roots | 0 | 0 |
| Library roots | 485 | 0 |
| Dependency launcher roots | 0 | 2 |
| Callback roots | 0 | 18 |
| Eligible candidates | 2 | 2 |
| Successful runner wall time | 24.17 s | 26.73 s |

## Inputs and ownership

JDK 21, TieredStopAtLevel=1, default exhaustive selection, no Maven refresh. Both archive, tree and candidate-export hashes match their respective historical runner reports. All 16 Flink JAR hashes and the one previously loaded Pulsar JAR hash match. These comparisons establish continuity with prior inputs, not build provenance.

Flink used target/source.zip, the pinned checkout's flink-core/target/tree.txt and the four cached reactor class directories. Windows rejected a long class path on the first attempt (14.66 s). All 1,321 class files were copied to a shorter staging directory and individually byte-compared before retrying. Successful timings exclude staging and the failed attempt. All four compiled outputs lack trusted revision binding. Both ClassUtils candidates have one observed owner, org.apache.commons:commons-lang3:3.12.0.

Pulsar used target/callbacks-REVISION/source.zip, the pinned distribution/server runtime tree, target/repository and target/launch-REVISION ahead of the default Maven repository. Missing entries include pulsar-broker. One classifier or snapshot was unpinned. Duplicate definitions include javax.ws.rs.ApplicationPath from both Jakarta and Javax API artifacts. Both IPAuthenticationProvider candidates have one observed owner, org.apache.zookeeper:zookeeper:3.9.2. No selected root class was duplicated in either available inventory. Missing or unsupported definitions prevent a global ownership guarantee. All four candidates retain UNCONFIRMED_DIFF_ONLY.

## Scope and historical comparison

* [Flink historical runner](flink.runner.json) sampled 2 of 348 library roots, producing four UNVERIFIED results with 2 and 3 unresolved declarations per root respectively. The new discovery selected all 485 roots, retaining both sampled roots and 347 of the prior 348 discoveries. The 970 library comparisons are UNVERIFIED. Both TypeInformation.of overloads from the [original pilot](report.json) are present. That pilot reported four NO_PATH_FOUND results with 174 and 0 unresolved declarations and took 39.11 s including graph work.
* [Pulsar historical runner](pulsar.runner.json) loaded one JAR. ZooKeeperMain and QuorumPeerMain had 526 and 926 unresolved declarations respectively. Their four formerly application-scoped results included one shared path from QuorumPeerMain to getScheme. Both mains now belong to the dependency scope. All four comparisons are UNVERIFIED. No Pulsar-owned application path was established.
* Pulsar selected all 18 dependency-owned callbacks, including 12 from Jetty, four from Thrift and two from ZooKeeper. All 36 comparisons are UNVERIFIED. The two ZooKeeper callbacks previously produced four positives with 538 and 531 unresolved declarations. The [original callback pilot](pulsar.report.json) took 21.66 s including graph work. The new run neither confirms nor disproves those historical paths.

The first reusable runner reports did not record wall time. Original pilot timings cover different workloads and cannot serve as speed comparisons. Empty scopes indicate no discovered roots under the available inputs, not evidence of absence.
