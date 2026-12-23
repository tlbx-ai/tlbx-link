param(
    [Parameter(Mandatory)][ValidateSet('major','minor','patch')][string]$Bump,
    [Parameter(Mandatory)][string[]]$ReleaseNotes
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    if (@(git status --porcelain).Count -ne 0) { throw 'Commit intended source changes before releasing.' }
    $verifiedHead = git rev-parse HEAD
    & "$PSScriptRoot/verify.ps1"
    if ($LASTEXITCODE -ne 0) { throw 'Verification failed.' }
    if (@(git status --porcelain).Count -ne 0 -or (git rev-parse HEAD) -ne $verifiedHead) { throw 'Source changed during verification. Commit the final source and verify it again before tagging.' }
    $version = [version](Get-Content version.json -Raw | ConvertFrom-Json).version
    $next = switch ($Bump) { major { "$($version.Major+1).0.0" } minor { "$($version.Major).$($version.Minor+1).0" } patch { "$($version.Major).$($version.Minor).$($version.Build+1)" } }
    @{ version = $next } | ConvertTo-Json -Compress | Set-Content version.json
    $notesFile = Join-Path $repo '.artifacts/release-notes.txt'
    New-Item -ItemType Directory -Force (Split-Path $notesFile) | Out-Null
    $ReleaseNotes -join "`n" | Set-Content $notesFile
    git add version.json
    git commit -m "Release v$next"
    if ($LASTEXITCODE -ne 0) { throw 'Release commit failed.' }
    git tag -a "v$next" -F $notesFile
    if ($LASTEXITCODE -ne 0) { throw 'Release tag failed.' }
    git push origin HEAD "refs/tags/v$next"
    if ($LASTEXITCODE -ne 0) { throw 'Push failed; inspect and resume this release without creating another version.' }
    Write-Host "Published tag v$next. Verify deployment health before reporting live."
} finally { Pop-Location }
