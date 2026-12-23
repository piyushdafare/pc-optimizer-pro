# Cross-compiles crates/opt-core for Android arm64-v8a and x86_64 with 16 KB ELF page-size
# alignment (Android 15+), verifies LOAD segment alignment via llvm-readelf, and generates
# Mozilla UniFFI Kotlin bindings into apps/android/app/src/main/kotlin.
#
# Compatible with Windows PowerShell 5.1+ and cross-platform pwsh (Linux CI).

[CmdletBinding()]
param(
    [switch]$DebugBuild,
    [switch]$SkipBindgen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$AndroidAppDir = Join-Path $RepoRoot 'apps/android/app/src/main'
$JniLibsDir = Join-Path $AndroidAppDir 'jniLibs'
$KotlinOutDir = Join-Path $AndroidAppDir 'kotlin'

function Assert-CommandAvailable {
    param([string]$Name, [string]$Hint)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required tool '$Name' was not found on PATH. $Hint"
    }
}

function Find-AndroidNdk {
    if ($env:ANDROID_NDK_HOME -and (Test-Path $env:ANDROID_NDK_HOME)) {
        return $env:ANDROID_NDK_HOME
    }
    if ($env:ANDROID_NDK_ROOT -and (Test-Path $env:ANDROID_NDK_ROOT)) {
        return $env:ANDROID_NDK_ROOT
    }
    foreach ($sdkVar in @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT)) {
        if ($sdkVar -and (Test-Path (Join-Path $sdkVar 'ndk'))) {
            $latest = Get-ChildItem -Path (Join-Path $sdkVar 'ndk') -Directory |
                Sort-Object Name -Descending |
                Select-Object -First 1
            if ($latest) {
                return $latest.FullName
            }
        }
    }
    throw "Android NDK not found. Install NDK via Android Studio / sdkmanager and set ANDROID_NDK_HOME."
}

function Find-LlvmReadelf {
    param([string]$NdkPath)
    $onPath = Get-Command 'llvm-readelf' -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }

    $prebuiltRoot = Join-Path $NdkPath 'toolchains/llvm/prebuilt'
    if (Test-Path $prebuiltRoot) {
        $match = Get-ChildItem -Path $prebuiltRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'llvm-readelf' -or $_.Name -eq 'llvm-readelf.exe' } |
            Select-Object -First 1
        if ($match) { return $match.FullName }
    }
    return $null
}

function Verify-16KbAlignment {
    param([string]$ReadelfPath, [string]$SoPath)
    $output = & $ReadelfPath -lW $SoPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "llvm-readelf failed on $SoPath : $output"
    }
    $loadLines = $output | Where-Object { $_ -match '^\s*LOAD\s+' }
    if (-not $loadLines) {
        throw "No ELF LOAD segments found in $SoPath"
    }
    foreach ($line in $loadLines) {
        $tokens = ($line.Trim() -split '\s+')
        $alignHex = $tokens[-1]
        $alignValue = [Convert]::ToInt64($alignHex.Replace('0x', ''), 16)
        if ($alignValue -lt 16384) {
            throw "16 KB alignment FAILED for $SoPath (LOAD alignment $alignHex < 0x4000): $line"
        }
    }
    Write-Host "  [OK] 16 KB ELF LOAD alignment verified: $SoPath"
}

Assert-CommandAvailable -Name 'cargo' -Hint 'Install Rust via rustup (https://rustup.rs/).'
Assert-CommandAvailable -Name 'cargo-ndk' -Hint 'Install via: cargo install cargo-ndk --locked'

$NdkPath = Find-AndroidNdk
$env:ANDROID_NDK_HOME = $NdkPath
Write-Host "Using Android NDK: $NdkPath"

# Ensure 16 KB max page size linker flag ONLY for Android targets (keeps host MSVC/GCC builds clean).
$PageFlag = '-C link-arg=-Wl,-z,max-page-size=16384'
foreach ($VarName in @('CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS', 'CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS')) {
    $Current = [Environment]::GetEnvironmentVariable($VarName)
    if (-not $Current) {
        [Environment]::SetEnvironmentVariable($VarName, $PageFlag)
    } elseif ($Current -notlike '*max-page-size=16384*') {
        [Environment]::SetEnvironmentVariable($VarName, "$Current $PageFlag")
    }
}

New-Item -ItemType Directory -Force -Path $JniLibsDir | Out-Null
New-Item -ItemType Directory -Force -Path $KotlinOutDir | Out-Null

$ProfileArgs = @()
if (-not $DebugBuild) {
    $ProfileArgs += '--release'
}

Write-Host "Building opt-core for arm64-v8a and x86_64 with 16 KB target RUSTFLAGS..."
Push-Location $RepoRoot
try {
    & cargo ndk -t arm64-v8a -t x86_64 -o $JniLibsDir build @ProfileArgs -p opt-core
    if ($LASTEXITCODE -ne 0) {
        throw "cargo ndk build failed with exit code $LASTEXITCODE"
    }

    $Readelf = Find-LlvmReadelf -NdkPath $NdkPath
    $SoFiles = @(
        (Join-Path $JniLibsDir 'arm64-v8a/libopt_core.so'),
        (Join-Path $JniLibsDir 'x86_64/libopt_core.so')
    )
    foreach ($so in $SoFiles) {
        if (-not (Test-Path $so)) {
            throw "Expected shared library missing: $so"
        }
        if ($Readelf) {
            Verify-16KbAlignment -ReadelfPath $Readelf -SoPath $so
        } else {
            Write-Warning "llvm-readelf not found; skipping ELF LOAD alignment check for $so"
        }
    }

    if (-not $SkipBindgen) {
        # Release `.so` files are stripped (`strip = true` in Cargo.toml), which removes
        # `.uniffi_meta` symbols. Generate Kotlin bindings from an unstripped host debug cdylib.
        Write-Host "Building unstripped host opt-core cdylib for UniFFI metadata..."
        & cargo build -p opt-core --lib
        if ($LASTEXITCODE -ne 0) {
            throw "host opt-core debug build failed with exit code $LASTEXITCODE"
        }
        $HostLib = if ($env:OS -eq 'Windows_NT') {
            Join-Path $RepoRoot 'target/debug/opt_core.dll'
        } elseif ((Test-Path Variable:IsMacOS) -and $IsMacOS) {
            Join-Path $RepoRoot 'target/debug/libopt_core.dylib'
        } else {
            Join-Path $RepoRoot 'target/debug/libopt_core.so'
        }
        if (-not (Test-Path $HostLib)) {
            throw "Expected host opt-core library missing: $HostLib"
        }
        Write-Host "Generating Mozilla UniFFI Kotlin bindings into $KotlinOutDir from $HostLib..."
        & cargo run -p opt-core --features bindgen --bin uniffi-bindgen -- generate `
            --library $HostLib `
            --language kotlin `
            --out-dir $KotlinOutDir
        if ($LASTEXITCODE -ne 0) {
            throw "uniffi-bindgen failed with exit code $LASTEXITCODE"
        }
        $GeneratedKt = Join-Path $KotlinOutDir 'uniffi/opt_core/opt_core.kt'
        if (-not (Test-Path $GeneratedKt)) {
            throw "Expected UniFFI Kotlin binding was not generated at $GeneratedKt"
        }
        Write-Host "  [OK] Generated UniFFI Kotlin bindings: $GeneratedKt"
    }

    Write-Host "Android UniFFI build complete."
} finally {
    Pop-Location
}
