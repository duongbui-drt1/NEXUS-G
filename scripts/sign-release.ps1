<#
.SYNOPSIS
    Signs NEXUS GUARD release executables and MSI using signtool.exe when a valid
    Authenticode certificate (PFX or cert store thumbprint) is provided.
#>
param(
    [Parameter(Mandatory = $true)][string]$ArtifactsDir,
    [string]$PfxPath = "",
    [string]$PfxPasswordEnv = "NG_SIGNING_PFX_PASSWORD",
    [string]$CertThumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
    $kitPath = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Select-Object -Last 1
    if ($kitPath) { $signtool = $kitPath.FullName }
}
if (-not $signtool) {
    throw "signtool.exe not found. Install Windows 10/11 SDK Signing Tools."
}

$targets = Get-ChildItem -Path $ArtifactsDir -Include "*.exe","*.msi" -Recurse
foreach ($file in $targets) {
    Write-Host "Signing $($file.Name)..."
    if ($PfxPath) {
        $pw = [Environment]::GetEnvironmentVariable($PfxPasswordEnv)
        if (-not $pw) { throw "Environment variable $PfxPasswordEnv is empty." }
        & $signtool sign /fd SHA256 /f $PfxPath /p $pw /tr $TimestampUrl /td SHA256 $file.FullName
    } elseif ($CertThumbprint) {
        & $signtool sign /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 $file.FullName
    } else {
        throw "Provide either -PfxPath or -CertThumbprint to sign artifacts."
    }
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed on $($file.FullName)"
    }
}
Write-Host "All artifacts signed successfully." -ForegroundColor Green
