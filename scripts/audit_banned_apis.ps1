<#
.SYNOPSIS
    Static banned-API, security hygiene, and supply-chain audit for ApexOpt.

.DESCRIPTION
    Scans the repository for prohibited APIs, insecure configurations, unpinned
    GitHub Actions, stray signing/key files, and hardcoded secrets. Exits with
    code 0 if clean, or code 1 if any violation is detected.

    PowerShell 5.1 compatible.

.PARAMETER RepoRoot
    Root directory to scan. Defaults to the repository root (parent of scripts/).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}

$RepoRootFull = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/')
if (-not (Test-Path -LiteralPath $RepoRootFull -PathType Container)) {
    Write-Error "RepoRoot does not exist or is not a directory: $RepoRootFull"
    exit 1
}

$ExcludedDirs = @(
    '.git',
    'target',
    'node_modules',
    '.scratch',
    'build',
    '.gradle',
    'dist'
)

$ContentExcludedDirs = @(
    'docs'
)

$ContentExcludedRelPaths = @(
    'scripts/audit_banned_apis.ps1',
    'AGENTS.md'
)

$ContentExcludedRelPrefixes = @(
    '.agents/rules/'
)

$CodeExtensions = @(
    '.rs', '.ts', '.tsx', '.js', '.kt', '.kts',
    '.xml', '.manifest', '.json', '.toml', '.nsh', '.ps1', '.yml', '.yaml'
)

$SecretFileExtensions = @(
    '.pfx', '.jks', '.keystore', '.p12', '.key'
)

# Split sensitive literal patterns so this scanner stays easy to inspect
$LegacySecretToken = 'PCOpt' + '@123'
$LegacyDriverBase = 'Win' + 'Ring0'
$EmptyWsToken = 'Empty' + 'WorkingSet'
$SetProcWsToken = 'SetProcess' + 'WorkingSetSize'
$KillBgToken = 'killBackground' + 'Processes'
$ManageExtStorageToken = 'MANAGE_EXTERNAL' + '_STORAGE'
$RequireAdminToken = 'require' + 'Administrator'
$SetMpPrefToken = 'Set-Mp' + 'Preference'
$DisableRtToken = 'DisableRealtime' + 'Monitoring'
$DisableBmToken = 'DisableBehavior' + 'Monitoring'
$DisableIoavToken = 'DisableIOAV' + 'Protection'
$DisableScriptToken = 'DisableScript' + 'Scanning'
$DisableAntiSpyToken = 'DisableAnti' + 'Spyware'

$ContentRules = @(
    @{
        Id          = 'BAN-WINRING0'
        Pattern     = "\b${LegacyDriverBase}(?:x64)?\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        AllowInline = $true
        Message     = 'Prohibited vulnerable kernel driver reference (WinRing0/WinRing0x64).'
    },
    @{
        Id          = 'BAN-EMPTY-WORKING-SET'
        Pattern     = "\b${EmptyWsToken}\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $true
        Message     = 'Prohibited fake RAM booster API (EmptyWorkingSet).'
    },
    @{
        Id          = 'BAN-SET-PROCESS-WS'
        Pattern     = "\b${SetProcWsToken}\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $true
        Message     = 'Prohibited fake RAM booster API (SetProcessWorkingSetSize).'
    },
    @{
        Id          = 'BAN-KILL-BG-PROCESSES'
        Pattern     = "\b${KillBgToken}\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $true
        Message     = 'Prohibited Android fake RAM cleaner API (killBackgroundProcesses).'
    },
    @{
        Id          = 'BAN-MANAGE-EXTERNAL-STORAGE'
        Pattern     = "\b${ManageExtStorageToken}\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $true
        Message     = 'Prohibited broad Android storage permission (MANAGE_EXTERNAL_STORAGE).'
    },
    @{
        Id          = 'BAN-DESKTOP-ADMIN-MANIFEST'
        Pattern     = "\b${RequireAdminToken}\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $true
        PathPrefix  = 'apps/pc-desktop/'
        Message     = 'Desktop UI must remain standard-user (asInvoker), never requireAdministrator.'
    },
    @{
        Id          = 'BAN-DISABLE-DEFENDER'
        Pattern     = "\b(${SetMpPrefToken}|${DisableRtToken}|${DisableBmToken}|${DisableIoavToken}|${DisableScriptToken}|${DisableAntiSpyToken})\b"
        Options     = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        AllowInline = $true
        Message     = 'Prohibited OS security control tampering / Defender-disable API.'
    },
    @{
        Id          = 'BAN-CLEARTEXT-TRAFFIC'
        Pattern     = '(usesCleartextTraffic|cleartextTrafficPermitted)\s*=\s*["'']true["'']'
        Options     = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        AllowInline = $true
        Message     = 'Prohibited cleartext Android network traffic configuration.'
    },
    @{
        Id          = 'BAN-HARDCODED-SECRET'
        Pattern     = [regex]::Escape($LegacySecretToken)
        Options     = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        AllowInline = $false
        Message     = 'Prohibited hardcoded legacy password/secret detected.'
    },
    @{
        Id          = 'BAN-PRIVATE-KEY-MATERIAL'
        Pattern     = 'BEGIN\s+(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)\s+)?(?:PRIVATE\s+)?KEY\b'
        Options     = [System.Text.RegularExpressions.RegexOptions]::None
        AllowInline = $false
        Message     = 'Prohibited embedded private key material header detected.'
    }
)

$AllowCommentRegex = [regex]'(?:#|//|<!--)\s*audit-allow:\s*(.+?)(?:\s*-->)?\s*$'
$UsesActionRegex = [regex]'^\s*(?:-\s*)?uses:\s*[''"]?([^''"\s#]+)[''"]?'
$FullShaRegex = [regex]'@[0-9a-f]{40}\b'
$TestPathRegex = [regex]'(^|/)(tests?|__tests__|androidTest|src/test)(/|$)|(_test\.rs|\.test\.(ts|tsx|js)|\.spec\.(ts|tsx|js)|Test\.kt|Tests\.kt)$'
$NegatedAssertRegex = [regex]'(assert|expect|should|doesNotContain|assertFalse)\s*[!(]'

function Get-RelativeUnixPath {
    param(
        [string]$BasePath,
        [string]$FullPath
    )
    $normFull = [System.IO.Path]::GetFullPath($FullPath)
    if ($normFull.StartsWith($BasePath, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $normFull.Substring($BasePath.Length).TrimStart('\', '/')
        return $rel -replace '\\', '/'
    }
    return $normFull -replace '\\', '/'
}

function Test-HasExcludedSegment {
    param(
        [string]$RelUnixPath,
        [string[]]$DirNames
    )
    $segments = $RelUnixPath -split '/'
    if ($segments.Length -le 1) {
        return $false
    }
    for ($i = 0; $i -lt ($segments.Length - 1); $i++) {
        foreach ($dir in $DirNames) {
            if ([string]::Equals($segments[$i], $dir, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
    }
    return $false
}

function Test-IsContentExcludedFile {
    param(
        [string]$RelUnixPath
    )
    if (Test-HasExcludedSegment -RelUnixPath $RelUnixPath -DirNames $ContentExcludedDirs) {
        return $true
    }
    foreach ($exact in $ContentExcludedRelPaths) {
        if ([string]::Equals($RelUnixPath, $exact, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    foreach ($prefix in $ContentExcludedRelPrefixes) {
        if ($RelUnixPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

$Violations = New-Object System.Collections.Generic.List[object]
$AllowedSkips = New-Object System.Collections.Generic.List[object]
$FilesScanned = 0

function Add-Violation {
    param(
        [string]$RuleId,
        [string]$RelPath,
        [int]$LineNumber,
        [string]$Message,
        [string]$Snippet
    )
    $Violations.Add([pscustomobject]@{
        RuleId  = $RuleId
        Path    = $RelPath
        Line    = $LineNumber
        Message = $Message
        Snippet = $Snippet
    }) | Out-Null
}

# Enumerate files while pruning excluded directories early for speed
$DirStack = New-Object System.Collections.Generic.Stack[string]
$DirStack.Push($RepoRootFull)
$AllFiles = New-Object System.Collections.Generic.List[string]

while ($DirStack.Count -gt 0) {
    $currentDir = $DirStack.Pop()
    $entries = @()
    try {
        $entries = @(Get-ChildItem -LiteralPath $currentDir -Force -ErrorAction Stop)
    }
    catch {
        Write-Warning "Skipping unreadable directory: $currentDir ($($_.Exception.Message))"
        continue
    }

    foreach ($entry in $entries) {
        if ($entry.PSIsContainer) {
            # Avoid following symlink/junction directories to prevent loops
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                continue
            }
            $skipDir = $false
            foreach ($ex in $ExcludedDirs) {
                if ([string]::Equals($entry.Name, $ex, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $skipDir = $true
                    break
                }
            }
            if (-not $skipDir) {
                $DirStack.Push($entry.FullName)
            }
        }
        else {
            $AllFiles.Add($entry.FullName) | Out-Null
        }
    }
}

# Also inspect git-tracked files for secret extensions (catches tracked secrets even in excluded dirs)
$TrackedSecretSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
if (Test-Path -LiteralPath (Join-Path $RepoRootFull '.git')) {
    try {
        $gitCmd = Get-Command git -ErrorAction SilentlyContinue
        if ($null -ne $gitCmd) {
            $gitFiles = @(& git -C $RepoRootFull ls-files 2>$null)
            if ($LASTEXITCODE -eq 0) {
                foreach ($gf in $gitFiles) {
                    if ([string]::IsNullOrWhiteSpace($gf)) { continue }
                    $gExt = [System.IO.Path]::GetExtension($gf).ToLowerInvariant()
                    if ($SecretFileExtensions -contains $gExt) {
                        $normGf = ($gf -replace '\\', '/').TrimStart('/')
                        if ($TrackedSecretSet.Add($normGf)) {
                            Add-Violation -RuleId 'BAN-SECRET-FILE' -RelPath $normGf -LineNumber 0 `
                                -Message "Tracked secret/keystore file ($gExt) is prohibited in git." -Snippet $normGf
                        }
                    }
                }
            }
        }
    }
    catch {
        Write-Warning "Could not query git ls-files: $($_.Exception.Message)"
    }
}

foreach ($fullPath in $AllFiles) {
    $relPath = Get-RelativeUnixPath -BasePath $RepoRootFull -FullPath $fullPath
    $ext = [System.IO.Path]::GetExtension($fullPath).ToLowerInvariant()

    # Rule 10: secret/keystore files anywhere in the repo (excluding pruned build/cache dirs)
    if ($SecretFileExtensions -contains $ext) {
        if (-not $TrackedSecretSet.Contains($relPath)) {
            Add-Violation -RuleId 'BAN-SECRET-FILE' -RelPath $relPath -LineNumber 0 `
                -Message "Prohibited secret/keystore file ($ext) present inside repository." -Snippet $relPath
        }
        continue
    }

    if ($CodeExtensions -notcontains $ext) {
        continue
    }
    if (Test-IsContentExcludedFile -RelUnixPath $relPath) {
        continue
    }

    $FilesScanned++
    $lines = $null
    try {
        $lines = [System.IO.File]::ReadAllLines($fullPath, [System.Text.Encoding]::UTF8)
    }
    catch {
        Write-Warning "Could not read file as UTF-8: $relPath ($($_.Exception.Message))"
        continue
    }

    $isTestFile = $TestPathRegex.IsMatch($relPath)
    $isRustFile = ($ext -eq '.rs')
    $inRustCfgTest = $false
    $isWorkflowYaml = (
        (($ext -eq '.yml') -or ($ext -eq '.yaml')) -and
        ($relPath.StartsWith('.github/workflows/', [System.StringComparison]::OrdinalIgnoreCase))
    )

    for ($i = 0; $i -lt $lines.Length; $i++) {
        $lineNum = $i + 1
        $line = $lines[$i]

        if ($isRustFile -and $line -match '^\s*#\[\s*cfg\s*\(\s*test\s*\)\s*\]') {
            $inRustCfgTest = $true
        }

        $allowMatch = $AllowCommentRegex.Match($line)
        $hasAllowComment = $allowMatch.Success
        $allowReason = if ($hasAllowComment) { $allowMatch.Groups[1].Value.Trim() } else { '' }
        $canApplyInlineAllow = $false
        if ($hasAllowComment -and (-not [string]::IsNullOrWhiteSpace($allowReason))) {
            if ($isTestFile -or $inRustCfgTest -or $NegatedAssertRegex.IsMatch($line)) {
                $canApplyInlineAllow = $true
            }
        }

        # Rules 1-8 and 11: regex content checks
        foreach ($rule in $ContentRules) {
            if ($rule.ContainsKey('PathPrefix')) {
                if (-not $relPath.StartsWith($rule.PathPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    continue
                }
            }

            if ([regex]::IsMatch($line, $rule.Pattern, $rule.Options)) {
                if ($rule.AllowInline -and $canApplyInlineAllow) {
                    $AllowedSkips.Add([pscustomobject]@{
                        RuleId = $rule.Id
                        Path   = $relPath
                        Line   = $lineNum
                        Reason = $allowReason
                    }) | Out-Null
                }
                else {
                    $trimmed = $line.Trim()
                    if ($trimmed.Length -gt 140) {
                        $trimmed = $trimmed.Substring(0, 140) + '...'
                    }
                    # Avoid printing secret payloads verbatim
                    if ($rule.Id -eq 'BAN-HARDCODED-SECRET' -or $rule.Id -eq 'BAN-PRIVATE-KEY-MATERIAL') {
                        $trimmed = '<redacted>'
                    }
                    Add-Violation -RuleId $rule.Id -RelPath $relPath -LineNumber $lineNum `
                        -Message $rule.Message -Snippet $trimmed
                }
            }
        }

        # Rule 9: Unpinned GitHub Actions in .github/workflows/*.{yml,yaml}
        if ($isWorkflowYaml) {
            $trimmedLine = $line.TrimStart()
            if (-not $trimmedLine.StartsWith('#')) {
                $usesMatch = $UsesActionRegex.Match($line)
                if ($usesMatch.Success) {
                    $actionRef = $usesMatch.Groups[1].Value
                    # Local composite actions (./...) are allowed
                    if (-not $actionRef.StartsWith('./')) {
                        if (-not $FullShaRegex.IsMatch($actionRef)) {
                            Add-Violation -RuleId 'BAN-UNPINNED-ACTION' -RelPath $relPath -LineNumber $lineNum `
                                -Message "GitHub Action must be pinned to a full 40-character commit SHA: $actionRef" `
                                -Snippet $line.Trim()
                        }
                    }
                }
            }
        }
    }
}

Write-Output "ApexOpt static security audit scanned $FilesScanned code/config file(s) under: $RepoRootFull"

if ($AllowedSkips.Count -gt 0) {
    Write-Output "Transparent audit-allow exclusions ($($AllowedSkips.Count)):"
    foreach ($skip in $AllowedSkips) {
        Write-Output "  [AUDIT-ALLOW] $($skip.Path):$($skip.Line) ($($skip.RuleId)): $($skip.Reason)"
    }
}

if ($Violations.Count -gt 0) {
    Write-Output "Audit FAILED with $($Violations.Count) violation(s):"
    foreach ($v in $Violations) {
        $loc = if ($v.Line -gt 0) { "$($v.Path):$($v.Line)" } else { $v.Path }
        Write-Output "  [FAIL] $($v.RuleId) $loc - $($v.Message) | $($v.Snippet)"
    }
    exit 1
}

Write-Output "Audit PASSED: 0 violations found."
exit 0
