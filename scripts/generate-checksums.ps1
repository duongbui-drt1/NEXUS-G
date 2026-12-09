<#
.SYNOPSIS
    Generates deterministic SHA256SUMS.txt for all NEXUS GUARD release artifacts.
#>
param(
    [Parameter(Mandatory = $true)][string]$ArtifactsDir
)

$ErrorActionPreference = "Stop"
$outFile = Join-Path $ArtifactsDir "SHA256SUMS.txt"

$files = Get-ChildItem -Path $ArtifactsDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name
$lines = foreach ($f in $files) {
    $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($f.Name)"
}

$lines | Set-Content -Path $outFile -Encoding ASCII
Write-Host "Wrote checksums to ${outFile}:"
Get-Content $outFile
