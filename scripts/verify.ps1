param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$logs = Join-Path $repo '.artifacts/verify'
New-Item -ItemType Directory -Force $logs | Out-Null
Push-Location $repo
try {
    foreach ($file in Get-ChildItem src/Connect.Server/wwwroot -Recurse -Filter '*.js') {
        node --check $file.FullName
        if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax failed: $($file.Name)" }
    }
    node --test scripts/workspace-protocol.test.mjs *> (Join-Path $logs 'workspace-protocol.log')
    if ($LASTEXITCODE -ne 0) { Get-Content (Join-Path $logs 'workspace-protocol.log') -Tail 35; throw 'Workspace protocol checks failed.' }
    if (-not $SkipBuild) {
        dotnet build src/Connect.Server/Connect.Server.csproj -c Release --nologo *> (Join-Path $logs 'build.log')
        if ($LASTEXITCODE -ne 0) { Get-Content (Join-Path $logs 'build.log') -Tail 35; throw 'Connect build failed.' }
    }
    dotnet test tests/Connect.Server.Tests/Connect.Server.Tests.csproj -c Release --nologo --logger 'trx;LogFileName=connect.trx' --results-directory $logs *> (Join-Path $logs 'tests.log')
    if ($LASTEXITCODE -ne 0) { Get-Content (Join-Path $logs 'tests.log') -Tail 40; throw 'Connect integration tests failed.' }
    git diff --check
    if ($LASTEXITCODE -ne 0) { throw 'Whitespace check failed.' }
    Write-Host "Connect build, JavaScript syntax and integration checks passed. Logs: $logs"
} finally { Pop-Location }
