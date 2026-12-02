#requires -Version 5.1
<#
.SYNOPSIS
    Packages a GitHub Release portable + installer bundle for PacketWeir (Windows x64).
#>
param(
    [string]$Version = '0.2.4'
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $repoRoot 'target\release'
$distRoot = Join-Path $repoRoot 'dist'
$bundleName = "PacketWeir-v$Version-win64"
$stageDir = Join-Path $distRoot $bundleName
$zipPath = Join-Path $distRoot "$bundleName.zip"

$uiBin = Join-Path $releaseDir 'packetweir-ui.exe'
$svcBin = Join-Path $releaseDir 'packetweir-service.exe'

if (-not (Test-Path -LiteralPath $uiBin)) { throw "Missing release binary: $uiBin (run cargo build --workspace --release first)" }
if (-not (Test-Path -LiteralPath $svcBin)) { throw "Missing release binary: $svcBin (run cargo build --workspace --release first)" }

if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }

New-Item -ItemType Directory -Force -Path $stageDir, (Join-Path $stageDir 'drivers'), (Join-Path $stageDir 'geoip') | Out-Null

# Binaries
Copy-Item -LiteralPath $uiBin -Destination (Join-Path $stageDir 'packetweir-ui.exe') -Force
Copy-Item -LiteralPath $svcBin -Destination (Join-Path $stageDir 'packetweir-service.exe') -Force

# Installer / Uninstaller scripts
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-packetweir.ps1') -Destination (Join-Path $stageDir 'install-packetweir.ps1') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'uninstall-packetweir.ps1') -Destination (Join-Path $stageDir 'uninstall-packetweir.ps1') -Force

# WinDivert drivers (optional)
$drvSrc = Join-Path $repoRoot 'data\drivers'
if (Test-Path -LiteralPath $drvSrc) {
    Get-ChildItem -Path $drvSrc -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageDir "drivers\$($_.Name)") -Force
    }
}

# GeoIP / ASN MMDB databases (optional)
$geoSrc = Join-Path $repoRoot 'data\geoip'
if (Test-Path -LiteralPath $geoSrc) {
    Get-ChildItem -Path $geoSrc -Filter '*.mmdb' | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageDir "geoip\$($_.Name)") -Force
    }
}

# Docs & License
foreach ($doc in @('README.md', 'LICENSE', 'PLAN.md')) {
    $p = Join-Path $repoRoot $doc
    if (Test-Path -LiteralPath $p) {
        Copy-Item -LiteralPath $p -Destination (Join-Path $stageDir $doc) -Force
    }
}

# Generate SHA-256 checksums file for transparency
$hashLines = Get-ChildItem -Path $stageDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $rel = $_.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
    "$h  $rel"
}
Set-Content -Path (Join-Path $stageDir 'SHA256SUMS.txt') -Value $hashLines -Encoding ASCII

Compress-Archive -Path "$stageDir\*" -DestinationPath $zipPath -CompressionLevel Optimal -Force
Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
$zipMb = [math]::Round((Get-Item -LiteralPath $zipPath).Length / 1MB, 2)
Write-Output "RELEASE_BUNDLE_OK: $zipPath ($zipMb MB)"
