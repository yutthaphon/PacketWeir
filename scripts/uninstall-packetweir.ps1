#requires -Version 5.1
<#
.SYNOPSIS
    Uninstalls PacketWeir cleanly from Windows.
.DESCRIPTION
    Stops PacketWeir UI and PacketWeirService, unregisters the Windows Service,
    stops the WinDivert driver if loaded, removes Auto-Start and shortcuts,
    and removes the installation directory. Preserves user settings/history in
    C:\ProgramData\PacketWeir unless -PurgeData is specified.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\PacketWeir",
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Requesting Administrator privileges (UAC)...' -ForegroundColor Cyan
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-InstallDir', "`"$InstallDir`"")
    if ($PurgeData) { $argList += '-PurgeData' }
    Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait
    exit $LASTEXITCODE
}

Write-Host 'Stopping PacketWeir UI and Windows Service...' -ForegroundColor Cyan
Get-Process -Name 'packetweir-ui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-Service -Name 'PacketWeirService' -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

$svcExe = Join-Path $InstallDir 'packetweir-service.exe'
if (Test-Path -LiteralPath $svcExe) {
    & $svcExe --uninstall 2>&1 | Out-Null
} else {
    & sc.exe delete PacketWeirService 2>&1 | Out-Null
}

Get-Process -Name 'packetweir-service' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
& sc.exe stop WinDivert 2>&1 | Out-Null
Start-Sleep -Milliseconds 400

# Remove Auto-Start entry
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path $runKey) {
    Remove-ItemProperty -Path $runKey -Name 'PacketWeir' -ErrorAction SilentlyContinue
}

# Remove shortcuts
$startMenuDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PacketWeir'
if (Test-Path $startMenuDir) { Remove-Item -LiteralPath $startMenuDir -Recurse -Force -ErrorAction SilentlyContinue }

$commonDesktopLink = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'PacketWeir.lnk'
if (Test-Path $commonDesktopLink) { Remove-Item -LiteralPath $commonDesktopLink -Force -ErrorAction SilentlyContinue }

$userDesktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) 'PacketWeir.lnk'
if (Test-Path $userDesktopLink) { Remove-Item -LiteralPath $userDesktopLink -Force -ErrorAction SilentlyContinue }

# Remove program files
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed '$InstallDir'." -ForegroundColor Green
}

if ($PurgeData) {
    $dataDir = Join-Path $env:ProgramData 'PacketWeir'
    if (Test-Path -LiteralPath $dataDir) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Purged data directory '$dataDir'." -ForegroundColor Yellow
    }
} else {
    Write-Host "User rules & history kept in '$env:ProgramData\PacketWeir' (pass -PurgeData to delete)." -ForegroundColor DarkGray
}

Write-Host "`nPacketWeir uninstalled cleanly." -ForegroundColor Green
