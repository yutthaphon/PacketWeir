#requires -Version 5.1
<#
.SYNOPSIS
    Installs PacketWeir (UI, Windows Service, WinDivert driver, and offline GeoIP/ASN databases).
.DESCRIPTION
    Self-elevates if not running as Administrator, installs files into C:\Program Files\PacketWeir
    and C:\ProgramData\PacketWeir, installs and starts PacketWeirService, creates Desktop & Start Menu
    shortcuts, and optionally registers --minimized Windows Auto-Start.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\PacketWeir",
    [switch]$NoAutostart,
    [switch]$NoDesktopShortcut
)

$ErrorActionPreference = 'Stop'

# Self-elevate if not Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Requesting Administrator privileges (UAC)...' -ForegroundColor Cyan
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-InstallDir', "`"$InstallDir`"")
    if ($NoAutostart) { $argList += '-NoAutostart' }
    if ($NoDesktopShortcut) { $argList += '-NoDesktopShortcut' }
    Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait
    exit $LASTEXITCODE
}

$srcRoot = $PSScriptRoot
if (-not (Test-Path (Join-Path $srcRoot 'packetweir-ui.exe'))) {
    $parent = Split-Path -Parent $srcRoot
    if (Test-Path (Join-Path $parent 'packetweir-ui.exe')) {
        $srcRoot = $parent
    } elseif (Test-Path (Join-Path $parent 'target\release\packetweir-ui.exe')) {
        $srcRoot = Join-Path $parent 'target\release'
    } else {
        throw "Could not locate packetweir-ui.exe next to installer ($PSScriptRoot)."
    }
}

$dataDir = Join-Path $env:ProgramData 'PacketWeir'
Write-Host "Installing PacketWeir to '$InstallDir'..." -ForegroundColor Cyan

# Stop existing instances cleanly
Stop-Service -Name 'PacketWeirService' -Force -ErrorAction SilentlyContinue
Get-Process -Name 'packetweir-ui','packetweir-service' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
& sc.exe stop WinDivert 2>&1 | Out-Null
Start-Sleep -Milliseconds 600

New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir 'drivers'), (Join-Path $dataDir 'drivers'), (Join-Path $dataDir 'geoip') | Out-Null

# Copy main binaries
Copy-Item -LiteralPath (Join-Path $srcRoot 'packetweir-ui.exe') -Destination (Join-Path $InstallDir 'packetweir-ui.exe') -Force
Copy-Item -LiteralPath (Join-Path $srcRoot 'packetweir-service.exe') -Destination (Join-Path $InstallDir 'packetweir-service.exe') -Force

# Copy uninstall script if bundled
$uninstallSrc = Join-Path $PSScriptRoot 'uninstall-packetweir.ps1'
if (Test-Path -LiteralPath $uninstallSrc) {
    Copy-Item -LiteralPath $uninstallSrc -Destination (Join-Path $InstallDir 'uninstall-packetweir.ps1') -Force
}

# Copy WinDivert driver files (optional — WFP still runs without WinDivert)
$drvCandidates = @(
    (Join-Path $srcRoot 'drivers'),
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'data\drivers')
)
foreach ($d in $drvCandidates) {
    if (Test-Path (Join-Path $d 'WinDivert.dll')) {
        Copy-Item -LiteralPath (Join-Path $d 'WinDivert.dll') -Destination (Join-Path $InstallDir 'drivers\WinDivert.dll') -Force
        Copy-Item -LiteralPath (Join-Path $d 'WinDivert.dll') -Destination (Join-Path $dataDir 'drivers\WinDivert.dll') -Force
        if (Test-Path (Join-Path $d 'WinDivert64.sys')) {
            Copy-Item -LiteralPath (Join-Path $d 'WinDivert64.sys') -Destination (Join-Path $InstallDir 'drivers\WinDivert64.sys') -Force
            Copy-Item -LiteralPath (Join-Path $d 'WinDivert64.sys') -Destination (Join-Path $dataDir 'drivers\WinDivert64.sys') -Force
        }
        Write-Host 'Installed WinDivert driver bundle.' -ForegroundColor Green
        break
    }
}

# Copy GeoIP / ASN MMDB files if present
$geoCandidates = @(
    (Join-Path $srcRoot 'geoip'),
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'data\geoip')
)
foreach ($g in $geoCandidates) {
    if (Test-Path $g) {
        Get-ChildItem -Path $g -Filter '*.mmdb' -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $dataDir "geoip\$($_.Name)") -Force
            Write-Host "Installed GeoIP database: $($_.Name)" -ForegroundColor Green
        }
    }
}

# Install and start PacketWeirService (LocalSystem)
$svcExe = Join-Path $InstallDir 'packetweir-service.exe'
Write-Host 'Registering & starting PacketWeirService...' -ForegroundColor Cyan
& $svcExe --install-and-start
Start-Sleep -Milliseconds 700
$svc = Get-Service -Name 'PacketWeirService' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    Write-Host 'PacketWeirService is RUNNING.' -ForegroundColor Green
} else {
    Write-Warning 'PacketWeirService was registered; start it from Services or relaunch UI.'
}

# Create Start Menu & Desktop Shortcuts
$uiExe = Join-Path $InstallDir 'packetweir-ui.exe'
$ws = New-Object -ComObject WScript.Shell

$startMenuDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PacketWeir'
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null
$smLink = $ws.CreateShortcut((Join-Path $startMenuDir 'PacketWeir.lnk'))
$smLink.TargetPath = $uiExe
$smLink.WorkingDirectory = $InstallDir
$smLink.Description = 'PacketWeir — Network Firewall, Traffic Shaper & Privacy Suite'
$smLink.Save()

if (-not $NoDesktopShortcut) {
    $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
    $dtLink = $ws.CreateShortcut((Join-Path $desktop 'PacketWeir.lnk'))
    $dtLink.TargetPath = $uiExe
    $dtLink.WorkingDirectory = $InstallDir
    $dtLink.Description = 'PacketWeir — Network Firewall, Traffic Shaper & Privacy Suite'
    $dtLink.Save()
}

# Optional Windows Auto-Start (--minimized -> Zero-RAM System Tray)
if (-not $NoAutostart) {
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if (Test-Path $runKey) {
        Set-ItemProperty -Path $runKey -Name 'PacketWeir' -Value "`"$uiExe`" --minimized"
        Write-Host 'Enabled Windows Auto-Start (--minimized Zero-RAM Tray mode).' -ForegroundColor Green
    }
}

Write-Host "`nPacketWeir installation complete!" -ForegroundColor Green
