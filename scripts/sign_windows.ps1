<#
.SYNOPSIS
    Tauri v2 Windows Authenticode signCommand hook for PC Optimizer Pro.
.DESCRIPTION
    Supports multiple signing backends selected via SIGN_PROVIDER env var:
      - signtool : CA OV/EV certificate loaded from SIGN_PFX_BASE64 + SIGN_PFX_PASSWORD
                   (written to a temporary file and securely wiped in finally).
      - azure    : Azure Artifact Signing via `dotnet sign code trusted-signing`.
      - signpath : SignPath OSS signing hook / deferred artifact marker.
      - none     : Skip signing gracefully with a warning (unsigned fork/dev builds).

    Never hardcode passwords, certificates, or API tokens in this script.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$FilePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ResolvedPath = $FilePath.Trim().Trim('"')
if (-not (Test-Path -LiteralPath $ResolvedPath -PathType Leaf)) {
    throw "sign_windows.ps1: Target file not found: $ResolvedPath"
}

$Provider = if ($env:SIGN_PROVIDER) { $env:SIGN_PROVIDER.Trim().ToLowerInvariant() } else { 'none' }
$TimestampUrl = if ($env:SIGN_TIMESTAMP_URL) { $env:SIGN_TIMESTAMP_URL.Trim() } else { 'http://timestamp.digicert.com' }

function Find-SignTool {
    $cmd = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path -LiteralPath $kitsRoot) {
        $candidate = Get-ChildItem -Path $kitsRoot -Filter 'signtool.exe' -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    throw 'signtool.exe not found in PATH or Windows Kits 10.'
}

function Invoke-SignToolWithPfx {
    param([Parameter(Mandatory = $true)][string]$TargetFile)

    if (-not $env:SIGN_PFX_BASE64 -or -not $env:SIGN_PFX_PASSWORD) {
        Write-Warning 'SIGN_PROVIDER=signtool set, but SIGN_PFX_BASE64 or SIGN_PFX_PASSWORD is missing. Skipping signing.'
        return
    }

    $signTool = Find-SignTool
    $tempPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("apexopt-" + [Guid]::NewGuid().ToString('N') + '.pfx')
    try {
        $pfxBytes = [Convert]::FromBase64String($env:SIGN_PFX_BASE64.Trim())
        [System.IO.File]::WriteAllBytes($tempPfx, $pfxBytes)

        & $signTool sign `
            /fd SHA256 `
            /tr $TimestampUrl `
            /td SHA256 `
            /f $tempPfx `
            /p $env:SIGN_PFX_PASSWORD `
            $TargetFile

        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE for $TargetFile"
        }
        Write-Host "Signed (signtool): $TargetFile"
    }
    finally {
        if (Test-Path -LiteralPath $tempPfx) {
            try {
                $len = (Get-Item -LiteralPath $tempPfx).Length
                if ($len -gt 0) {
                    $zeros = New-Object byte[] $len
                    [System.IO.File]::WriteAllBytes($tempPfx, $zeros)
                }
            }
            catch {
                # Best-effort overwrite before removal.
            }
            Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AzureArtifactSigning {
    param([Parameter(Mandatory = $true)][string]$TargetFile)

    $endpoint = $env:AZURE_SIGN_ENDPOINT
    $account = $env:AZURE_SIGN_ACCOUNT
    $profile = $env:AZURE_SIGN_PROFILE
    if (-not $endpoint -or -not $account -or -not $profile) {
        Write-Warning 'SIGN_PROVIDER=azure set, but AZURE_SIGN_ENDPOINT / AZURE_SIGN_ACCOUNT / AZURE_SIGN_PROFILE missing. Skipping signing.'
        return
    }

    $dotnet = Get-Command 'dotnet' -ErrorAction SilentlyContinue
    if (-not $dotnet) {
        throw 'dotnet CLI not found; required for Azure Artifact Signing.'
    }

    $signArgs = @(
        'sign', 'code', 'trusted-signing',
        '--endpoint', $endpoint,
        '--account', $account,
        '--profile', $profile,
        '--timestamp-url', $TimestampUrl,
        $TargetFile
    )
    & $dotnet.Source @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Azure Artifact Signing failed with exit code $LASTEXITCODE for $TargetFile"
    }
    Write-Host "Signed (azure): $TargetFile"
}

function Invoke-SignPathHook {
    param([Parameter(Mandatory = $true)][string]$TargetFile)

    $markerDir = if ($env:SIGNPATH_QUEUE_DIR) { $env:SIGNPATH_QUEUE_DIR } else { Join-Path ([System.IO.Path]::GetTempPath()) 'apexopt-signpath-queue' }
    if (-not (Test-Path -LiteralPath $markerDir)) {
        New-Item -ItemType Directory -Path $markerDir -Force | Out-Null
    }
    $hash = (Get-FileHash -LiteralPath $TargetFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifestLine = "$hash  $TargetFile"
    $manifestPath = Join-Path $markerDir 'artifacts.sha256'
    Add-Content -LiteralPath $manifestPath -Value $manifestLine -Encoding UTF8
    Write-Host "Queued for SignPath OSS signing: $TargetFile ($hash)"
}

switch ($Provider) {
    'signtool' { Invoke-SignToolWithPfx -TargetFile $ResolvedPath }
    'azure'    { Invoke-AzureArtifactSigning -TargetFile $ResolvedPath }
    'signpath' { Invoke-SignPathHook -TargetFile $ResolvedPath }
    'none'     { Write-Warning "SIGN_PROVIDER=none; skipping Authenticode signing for $ResolvedPath" }
    default    { throw "Unknown SIGN_PROVIDER='$Provider'. Expected signtool, azure, signpath, or none." }
}
