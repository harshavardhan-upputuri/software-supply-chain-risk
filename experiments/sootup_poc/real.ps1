$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $jar = "$HOME/.m2/repository/org/apache/commons/commons-compress/1.20/commons-compress-1.20.jar"
    if (!(Test-Path $jar)) {
        mvn -B -ntp org.apache.maven.plugins:maven-dependency-plugin:3.7.0:get "-Dartifact=org.apache.commons:commons-compress:1.20" "-Dtransitive=false"
        if ($LASTEXITCODE) { throw 'Download failed' }
    }
    if ((Get-FileHash $jar).Hash -ne '0AEB625C948C697EA7B205156E112363B59ED5E2551212CD4E460BDB72C7C06E') { throw 'Unexpected artifact' }
    mvn -B -ntp compile org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath "-Dmdep.outputFile=target/cp.txt"
    if ($LASTEXITCODE) { throw 'Build failed' }
    $cp = (Get-Content -Raw target/cp.txt).Trim()
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo.FileName = "$env:JAVA_HOME/bin/java.exe"
    $proc.StartInfo.Arguments = '-Xmx1g -cp "target/classes;' + $cp + '" RealProject "' + $jar + '"'
    $proc.StartInfo.UseShellExecute = $false
    $peak = 0
    $timer = [Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    while (!$proc.WaitForExit(50)) {
        $proc.Refresh()
        try { $peak = [Math]::Max([long]$peak, $proc.PeakWorkingSet64) }
        catch [InvalidOperationException] { if (!$proc.HasExited) { throw } }
    }
    $timer.Stop()
    "wall_ms=$($timer.ElapsedMilliseconds) observed_peak_working_set_bytes=$peak exit=$($proc.ExitCode)"
    if ($proc.ExitCode) { throw 'Analysis failed' }
} catch {
    Write-Output 'UNVERIFIED'
    throw
} finally {
    Pop-Location
}
