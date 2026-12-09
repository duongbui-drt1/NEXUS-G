<#
.SYNOPSIS
    Builds all NEXUS GUARD 1.0.0 Windows x64 release artifacts (NGService.exe, ngctl.exe,
    self-contained offline NGTray.exe, NGSetup-1.0.0-x64.msi) and generates SHA256SUMS.txt.
#>
param(
    [string]$Version = "1.0.0",
    [string]$OutDir = "dist/release-$Version"
)

$ErrorActionPreference = "Stop"

Write-Host "=== Building NEXUS GUARD $Version (Windows x64) ===" -ForegroundColor Cyan
cargo build --workspace --release

$payloadDir = Join-Path $OutDir "payload"
$trayDir = Join-Path $payloadDir "tray"
New-Item -ItemType Directory -Path $trayDir -Force | Out-Null

Copy-Item "target/release/NGService.exe" (Join-Path $payloadDir "NGService.exe") -Force
Copy-Item "target/release/ngctl.exe" (Join-Path $payloadDir "ngctl.exe") -Force

dotnet publish desktop/NGTray/NGTray.csproj `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $trayDir

$payloadAbs = (Resolve-Path $payloadDir).Path
dotnet build installer/NGSetup/NGSetup.wixproj -c Release -p:PayloadDir="$payloadAbs"

$msi = Get-ChildItem -Path installer/NGSetup/bin -Recurse -Filter "*.msi" | Select-Object -First 1
if (-not $msi) {
    throw "NGSetup MSI build did not produce an .msi file."
}

$artifactsDir = Join-Path $OutDir "artifacts"
New-Item -ItemType Directory -Path $artifactsDir -Force | Out-Null
Copy-Item "target/release/NGService.exe" (Join-Path $artifactsDir "NGService-$Version-x64.exe") -Force
Copy-Item "target/release/ngctl.exe" (Join-Path $artifactsDir "ngctl-$Version-x64.exe") -Force
Copy-Item (Join-Path $trayDir "NGTray.exe") (Join-Path $artifactsDir "NGTray-$Version-x64.exe") -Force
Copy-Item $msi.FullName (Join-Path $artifactsDir "NGSetup-$Version-x64.msi") -Force

& "$PSScriptRoot/generate-checksums.ps1" -ArtifactsDir $artifactsDir
Write-Host "=== Release artifacts ready in $artifactsDir ===" -ForegroundColor Green
