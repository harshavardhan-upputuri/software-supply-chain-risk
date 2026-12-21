# Scoped ambiguity and unresolved causes

Reused both trusted clean build records on JDK 21. Artifact hashes, selected roots, source and export hashes matched the [clean runs](CLEAN_REVALIDATION.md). The checks also reconciled each root's cause counts with the compressed witness files. No Maven build or benchmark sweep was run.

| Scope | Roots | NO_PATH_FOUND | UNVERIFIED |
|---|---:|---:|---:|
| Flink library | 485 | 34 | 936 |
| Pulsar dependency launcher | 24 | 0 | 48 |
| Pulsar callback | 27 | 0 | 54 |

No candidate was confirmed reachable. Both modules have two eligible candidates and zero module-owned application roots. The classifications are unchanged, but the evidence now distinguishes causes per root.

## Flink

[Report](flink.p0.json) · [Witnesses](flink.p0.findings.tsv.gz) · 148.21 seconds

ASM and CHA completed for all 485 library roots. The 17 roots with no reported gaps yielded 34 scoped misses. The remaining 468 roots had 29,000 affected method occurrences across roots.

| Cause | Occurrences | Roots |
|---|---:|---:|
| Platform class outside subject graph | 24,944 | 458 |
| Dynamic invocation | 1,861 | 225 |
| Missing exact declaration | 1,371 | 89 |
| Missing non-platform class | 430 | 144 |
| Declaration without bytecode body | 394 | 101 |

Root counts overlap. A missing exact declaration can include inherited methods. No JDK or dynamic-call resolution was inferred.

## Pulsar

[Report](pulsar.p0.json) · [Witnesses](pulsar.p0.findings.tsv.gz) · 204.53 seconds

All 335 input artifacts passed provenance checks. Of 1,238 duplicated class names, 944 had identical effective bytes and retained all owner identities. The 294 differing names remain quarantined. No definition was chosen by artifact precedence.

An initial full callback CHA attempt exhausted the 3 GiB JVM heap. The final run used --preflight. ASM found potential dispatch or hierarchy conflicts in 24 launcher roots and 11 callback roots. These are conservative static risks, not proof a conflicting implementation executes. The other 16 callbacks had no detected ambiguity in the direct traversal but had independent resolution gaps. Thus 70 comparisons were blocked by reachable ambiguity and 32 by other gaps. Every root already required UNVERIFIED before CHA. The final Pulsar report contains ASM-only evidence, not a completed CHA comparison. Its 21,057 witness rows cover 20,697 affected method occurrences because a method can have multiple causes.

## Reproduce from this directory

    python -B -m unittest -v test_runner test_build
    python -B runner.py target/source.zip flink-core --build-record flink.clean.build.json --output flink.p0.json
    $rev = (Get-Content pulsar.clean.build.json -Raw | ConvertFrom-Json).revision
    python -B runner.py "target/callbacks-$rev/source.zip" distribution/server --build-record pulsar.clean.build.json --preflight --output pulsar.p0.json

All 16 controlled tests passed. Timings refer to the final runs only.
