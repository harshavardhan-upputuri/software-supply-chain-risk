$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    mvn -B -ntp clean test-compile org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath "-Dmdep.outputFile=target/cp.txt"
    if ($LASTEXITCODE) { throw 'Build failed, UNVERIFIED' }
    $cp = (Get-Content -Raw target/cp.txt).Trim()
    $jar = @($cp.Split(';') | Where-Object { (Split-Path $_ -Leaf) -eq 'commons-io-2.6.jar' })
    if ($jar.Count -ne 1) { throw 'Missing or ambiguous target, UNVERIFIED' }
    & "$env:JAVA_HOME/bin/java.exe" -cp "target/classes;$cp" Analyze $jar[0]
    if ($LASTEXITCODE) { throw 'Fixture checks failed' }
} finally {
    Pop-Location
}
