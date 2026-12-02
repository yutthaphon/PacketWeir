#requires -Version 5.1
<#
.SYNOPSIS
  Downloads open-source runtime assets for PacketWeir:
  1. Official Microsoft-signed WinDivert 2.2.2-A (LGPLv3) -> data\drivers\
  2. DB-IP Lite Country & ASN MMDB (CC-BY-4.0) -> data\geoip\
#>
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$driverDir = Join-Path $root 'data\drivers'
$geoipDir  = Join-Path $root 'data\geoip'
New-Item -ItemType Directory -Force -Path $driverDir, $geoipDir | Out-Null

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Expand-GzipFile {
    param([string]$GzPath, [string]$OutPath)
    $inFs  = [System.IO.File]::OpenRead($GzPath)
    $gz    = New-Object System.IO.Compression.GZipStream($inFs, [System.IO.Compression.CompressionMode]::Decompress)
    $outFs = [System.IO.File]::Create($OutPath)
    try {
        $gz.CopyTo($outFs)
    } finally {
        $outFs.Close()
        $gz.Close()
        $inFs.Close()
    }
}

# 1. Fetch WinDivert 2.2.2-A (pre-signed x64 binaries)
$wdDll = Join-Path $driverDir 'WinDivert.dll'
$wdSys = Join-Path $driverDir 'WinDivert64.sys'
if (-not ((Test-Path $wdDll) -and (Test-Path $wdSys))) {
    Write-Output "[1/2] Downloading WinDivert 2.2.2-A (signed x64)..."
    $zipPath = Join-Path $env:TEMP 'WinDivert-2.2.2-A.zip'
    $extDir  = Join-Path $env:TEMP 'WinDivert-2.2.2-A-extract'
    $wdUrls = @(
        'https://reqrypt.org/download/WinDivert-2.2.2-A.zip',
        'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
    )
    $wdDownloaded = $false
    foreach ($u in $wdUrls) {
        try {
            Invoke-WebRequest -Uri $u -OutFile $zipPath -UseBasicParsing -TimeoutSec 30
            $wdDownloaded = $true
            break
        } catch {
            Write-Warning "  Mirror failed ($u): $_"
        }
    }
    try {
        if (-not $wdDownloaded) { throw 'All WinDivert mirrors failed' }
        if (Test-Path $extDir) { Remove-Item $extDir -Recurse -Force }
        Expand-Archive -Path $zipPath -DestinationPath $extDir -Force
        $x64 = Get-ChildItem -Path $extDir -Recurse -Filter 'WinDivert64.sys' | Select-Object -First 1
        if ($x64) {
            $x64Dir = $x64.DirectoryName
            Copy-Item (Join-Path $x64Dir 'WinDivert.dll') $wdDll -Force
            Copy-Item (Join-Path $x64Dir 'WinDivert64.sys') $wdSys -Force
            Write-Output "  OK: Installed WinDivert.dll + WinDivert64.sys -> $driverDir"
        } else {
            Write-Warning "  WinDivert64.sys not found in archive."
        }
    } catch {
        Write-Warning "  Could not download WinDivert (offline/rate-limited): $_"
    }
} else {
    Write-Output "[1/2] WinDivert already present in $driverDir"
}

# 2. Fetch DB-IP Lite Country & ASN MMDB (tries current YYYY-MM and recent months gracefully)
$now = Get-Date
$candidateMonths = @(
    $now.ToString('yyyy-MM'),
    $now.AddMonths(-1).ToString('yyyy-MM'),
    '2026-11', '2026-10', '2026-06', '2025-12', '2025-06', '2025-03'
) | Select-Object -Unique

foreach ($kind in @('country', 'asn')) {
    $outMmdb = Join-Path $geoipDir "dbip-$kind-lite.mmdb"
    if (Test-Path $outMmdb) {
        Write-Output "[2/2] $outMmdb already present"
        continue
    }
    $ok = $false
    foreach ($ym in $candidateMonths) {
        $url = "https://download.db-ip.com/free/dbip-$kind-lite-$ym.mmdb.gz"
        $tmpGz = Join-Path $env:TEMP "dbip-$kind-lite-$ym.mmdb.gz"
        try {
            Write-Output "[2/2] Trying $url ..."
            Invoke-WebRequest -Uri $url -OutFile $tmpGz -UseBasicParsing -TimeoutSec 25
            Expand-GzipFile -GzPath $tmpGz -OutPath $outMmdb
            Remove-Item $tmpGz -Force -ErrorAction SilentlyContinue
            Write-Output "  OK: Installed $outMmdb ($([Math]::Round((Get-Item $outMmdb).Length / 1MB, 2)) MB)"
            $ok = $true
            break
        } catch {
            Remove-Item $tmpGz -Force -ErrorAction SilentlyContinue
        }
    }
    if (-not $ok) {
        Write-Warning "  Could not fetch DB-IP $kind MMDB (PacketWeir will use built-in offline GeoIP/ASN classifier)."
    }
}
