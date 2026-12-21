# Maven provenance checkpoint • completed

Both clean builds and revalidations finished. Use [the clean-run summary](CLEAN_REVALIDATION.md) and the two *.clean.build.json and *.clean.report.json pairs. The Pulsar workspace is now target/my1yhzksb. The earlier timed-out attempt remains UNVERIFIED. No build is pending. The original pause notes below are historical.

## Original pause • 2026-12-20 16:08:29 local

Paused with both Maven builds running. Preserve target/ including each src, repo and build.log. No backend or mapper edits. No benchmark-wide execution.

## Completed

- build.py verifies pinned ZIP and commit, extracts a fresh workspace, uses isolated Maven clean install with strict checksums, collects runtime tree and classpath and hashes outputs. Supports checksum-pinned Maven distributions and isolated Git LF settings.
- runner.py checks build evidence without fallback to ~/.m2. Reactor JAR aliases require matching coordinates and identical bytes. RuntimeJar.java materializes JDK-selected classes for both analyzers. Duplicate ownership and incomplete evidence still block verdicts.
- README.md and test_build.py added/updated. Eight runner tests and three initial build tests passed together. Four build tests passed after adding wrapper and reactor checks. Latest Git configuration change still awaits validation.

## In progress

| Module | Shell session | Workspace under target | Pending record | Last observation |
|---|---|---|---|---|
| Flink flink-core | 63613 | moq8vtuk3 | flink.clean.build.json | Maven 3.8.6 scanning projects, JDK 21 |
| Pulsar distribution/server | 71765 | miip7ibse | pulsar.online.build.json | Maven 3.9.9, module 17/57, client checkstyle |

Earlier Flink attempts failed Maven version enforcement, then Windows CRLF expectations. Current attempt preserves LF bytes with checkout-local Git settings. No check was disabled. Pulsar started before reactor alias handling was added. Its original Python process may reject equivalent paths after Maven finishes or lack runtime_order. Several intermediate modules also had genuine tree/classpath disagreements. Check the selected module independently. Both builders have a 3600-second Maven timeout. No clean-run verdicts yet. Prior *.revalidated.json files remain historical.

## Resume in PowerShell

Inspect first. Missing records can mean a build is still running. Do not restart active builds, delete caches or promote failed records.

```powershell
Set-Location 'C:\Final Projects\Software-Supply-Chain\experiments\candidate_pilot'
$env:JAVA_HOME='C:\Program Files\Java\jdk-21'
$env:JAVA_TOOL_OPTIONS='-XX:TieredStopAtLevel=1'
Get-Content target/moq8vtuk3/build.log,target/miip7ibse/build.log -Tail 15
Get-Item flink.clean.build.json,pulsar.online.build.json -ErrorAction SilentlyContinue | ForEach-Object {
  Get-Content $_.FullName -Raw | ConvertFrom-Json | Select-Object workspace,status,stage,exit_code,error,seconds
}
```

Run each pending analysis only after a successful current-schema build. Preserve UNVERIFIED on any mismatch. The guard skips incomplete, failed or already analyzed inputs.

```powershell
foreach ($case in 'flink','pulsar') {
  $prior=Get-Content "$case.revalidated.json" -Raw | ConvertFrom-Json
  $record=if ($case -eq 'flink') {'flink.clean.build.json'} else {'pulsar.online.build.json'}
  $archive=if ($case -eq 'flink') {'target/source.zip'} else {"target/callbacks-$($prior.revision)/source.zip"}
  if (!(Test-Path $record) -or (Test-Path "$case.clean.report.json")) {continue}
  $b=Get-Content $record -Raw | ConvertFrom-Json
  if ($b.status -ne 'BUILT' -or $b.exit_code -ne 0 -or $null -eq $b.runtime_order) {continue}
  python -B runner.py $archive $prior.module_path --build-record $record --output "$case.clean.report.json"
}
```

If a process has definitively stopped without valid evidence, inspect its log and resolve the cause generically first. Only if a new clean build is necessary, use the following for that case alone, with network access and an unused record filename. Substitute that filename in the analysis command.

```powershell
$case='pulsar' # or 'flink'
$prior=Get-Content "$case.revalidated.json" -Raw | ConvertFrom-Json
$archive=if ($case -eq 'flink') {'target/source.zip'} else {"target/callbacks-$($prior.revision)/source.zip"}
python -B build.py $archive $prior.module_path --revision $prior.revision --sha256 $prior.source_sha256 --output "$case.retry.build.json"
```

Remaining work includes checking the final Git isolation change, verifying both selected modules, documenting any remaining blockers and comparing scoped outcomes against historical reports. Do not infer trusted provenance from cached artifacts alone.
