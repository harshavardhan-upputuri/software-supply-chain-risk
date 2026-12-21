# PowerShell 7, Windows. Run from any directory.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$all = [Diagnostics.Stopwatch]::StartNew()
try {
    New-Item -ItemType Directory -Force target | Out-Null
    $base = 'https://repo.maven.apache.org/maven2/org/codehaus/plexus/plexus-archiver/4.7.1/plexus-archiver-4.7.1'
    function Get-PinnedArtifact($suffix, $hash) {
        $file = "target/consumer$suffix"
        if (!(Test-Path $file)) {
            curl.exe -fsS "$base$suffix" -o $file
            if ($LASTEXITCODE) { throw "Download failed $suffix" }
        }
        if ((Get-FileHash $file).Hash -ne $hash) { throw "Unexpected SHA256 $file" }
        "$file SHA256 $hash"
    }
    Get-PinnedArtifact '-sources.jar' 'C29172936D06FC7BA0EB102F5356294FC776D848DCABFEA86579C7DF04283BDE'
    Get-PinnedArtifact '.pom' '39BF67788E1AA771B189B6F6386D29AF0293A463CA1E05E26937BDC1895E7A2F'
    New-Item -Force -ItemType Directory target/consumer/src/main/java | Out-Null
    Copy-Item target/consumer.pom target/consumer/pom.xml
    Push-Location target/consumer/src/main/java
    try { & "$env:JAVA_HOME/bin/jar.exe" xf ../../../../consumer-sources.jar org; if ($LASTEXITCODE) { throw 'Extraction failed' } } finally { Pop-Location }
    mvn -B -ntp -f target/consumer/pom.xml org.apache.maven.plugins:maven-clean-plugin:3.2.0:clean org.apache.maven.plugins:maven-compiler-plugin:3.13.0:compile "-Dmaven.compiler.release=8" org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath "-DincludeScope=compile" "-Dmdep.outputFile=target/cp.txt"
    if ($LASTEXITCODE) { throw 'Consumer compilation or classpath resolution failed' }
    $deps = (Get-Content -Raw target/consumer/target/cp.txt).Trim().Split(';')
    $compress = @($deps | Where-Object { (Split-Path $_ -Leaf) -like 'commons-compress-*.jar' })
    if ($compress.Count -ne 1 -or (Get-FileHash $compress[0]).Hash -ne 'C267F17160E9EF662B4D78B7F29DCA7C82B15C5CFF2CB6A9865EF4AB3DD5B787') { throw 'Wrong dependency' }
    mvn -B -ntp compile org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath "-Dmdep.outputFile=target/cp.txt"
    if ($LASTEXITCODE) { throw 'Analyzer build failed' }
    $cp = (Get-Content -Raw target/cp.txt).Trim()
    foreach ($case in 'positive','negative') {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $peak = 0L
        $proc = Start-Process -FilePath "$env:JAVA_HOME/bin/java.exe" -ArgumentList "-Xmx1g -cp `"target/classes;$cp`" Cross $case" -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput "target/$case.out" -RedirectStandardError "target/$case.err"
        while (!$proc.WaitForExit(50)) {
            $proc.Refresh()
            try { $peak = [Math]::Max($peak, $proc.PeakWorkingSet64) }
            catch [InvalidOperationException] { if (!$proc.HasExited) { throw } }
        }
        $proc.WaitForExit()
        $timer.Stop()
        Get-Content "target/$case.err","target/$case.out"
        "$case wall_ms=$($timer.ElapsedMilliseconds) observed_peak_working_set_bytes=$peak exit=$($proc.ExitCode)"
        if ($proc.ExitCode -ne 0 -or !$peak) { throw "$case validation failed" }
    }
    "total_ms=$($all.ElapsedMilliseconds)"
} catch {
    Write-Output 'FAIL UNVERIFIED'
    throw
} finally {
    Pop-Location
}
