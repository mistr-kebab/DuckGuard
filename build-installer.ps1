# Build installer for DuckGuard — publish + ISCC
# English, minimal comments
param(
    [string]$Configuration = "Release",
    [string]$Version = "",
    [string]$OutputDir = "dist",
    [switch]$NoPublish
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
if (-not $root) { $root = Split-Path -Parent $MyInvocation.MyCommand.Path }
Set-Location -LiteralPath $root

function Find-Dotnet {
    $candidates = @(
        "C:\Program Files\dotnet\dotnet.exe",
        "$env:ProgramFiles\dotnet\dotnet.exe",
        "${env:ProgramFiles(x86)}\dotnet\dotnet.exe"
    )
    foreach ($p in $candidates) { if (Test-Path -LiteralPath $p) { return $p } }
    $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd2 = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    if ($cmd2) { return $cmd2.Source }
    return "dotnet"
}

function Find-Iscc {
    $candidates = @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )
    foreach ($p in $candidates) { if (Test-Path -LiteralPath $p) { return $p } }
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

# Resolve version from assembly if not supplied
if (-not $Version) {
    $dll = Join-Path $root "src\DuckGuard.App\bin\$Configuration\net8.0-windows\DuckGuard.dll"
    if (Test-Path -LiteralPath $dll) {
        try { $v = (Get-Item $dll).VersionInfo.ProductVersion; if ($v -and $v -ne "0.0.0.0") { $Version = $v } } catch {}
    }
    if (-not $Version) {
        $csproj = Join-Path $root "src\DuckGuard.App\DuckGuard.App.csproj"
        if (Test-Path $csproj) {
            $m = Select-String -Path $csproj -Pattern "<Version>(.*)</Version>" | Select-Object -First 1
            if ($m) { $Version = $m.Matches[0].Groups[1].Value.Trim() }
        }
    }
    if (-not $Version) { $Version = "0.5.0" }
}
Write-Host "DuckGuard version: $Version" -ForegroundColor Cyan

if (-not $NoPublish) {
    Write-Host "Publishing DuckGuard ($Configuration)..." -ForegroundColor Cyan
    $dotnet = Find-Dotnet
    Write-Host "Using dotnet: $dotnet" -ForegroundColor DarkGray
    $publishDir = Join-Path $root "src\DuckGuard.App\bin\$Configuration\net8.0-windows\publish"
    # framework-dependent publish (requires .NET runtime on target) — use --self-contained for single-file if needed
    & "$dotnet" publish "src\DuckGuard.App\DuckGuard.App.csproj" -c $Configuration -o $publishDir --nologo
    if ($LASTEXITCODE -ne 0) { Write-Error "dotnet publish failed ($dotnet)"; exit $LASTEXITCODE }
    Write-Host "Publish output: $publishDir" -ForegroundColor Green
    Get-ChildItem -LiteralPath $publishDir -File | Select-Object -First 10 Name, Length | Format-Table -AutoSize | Out-String | Write-Host
} else {
    Write-Host "Skipping publish (--NoPublish)" -ForegroundColor Yellow
}

$iss = Join-Path $root "installer\DuckGuard.iss"
if (-not (Test-Path $iss)) { Write-Error "ISS not found: $iss"; exit 1 }

$iscc = Find-Iscc
if (-not $iscc) {
    Write-Warning "ISCC.exe not found. Install Inno Setup 6 from https://jrsoftware.org/isinfo.php"
    Write-Host "To build manually: iscc /DAppVersion=$Version installer\DuckGuard.iss" -ForegroundColor Yellow
    Write-Host "Publish output is ready in src\DuckGuard.App\bin\$Configuration\net8.0-windows\publish\" -ForegroundColor Yellow
    exit 0
}

Write-Host "Compiling installer with ISCC ($iscc)..." -ForegroundColor Cyan
$out = Join-Path $root $OutputDir
New-Item -ItemType Directory -Path $out -Force | Out-Null

# ISCC defines AppVersion via /D, OutputDir is defined in .iss as ..\dist (relative to installer\ folder)
& "$iscc" "/DAppVersion=$Version" "$iss"
if ($LASTEXITCODE -ne 0) { Write-Error "ISCC failed"; exit $LASTEXITCODE }

$exe = Get-ChildItem -LiteralPath $out -Filter "DuckGuard-Setup-*.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($exe) { Write-Host "Installer built: $($exe.FullName)" -ForegroundColor Green } else { Write-Host "Installer output in $out" -ForegroundColor Yellow }
