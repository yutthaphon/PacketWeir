#requires -Version 5.1
<#
.SYNOPSIS
    Compiles packetweir-setup and builds the self-contained Windows Setup executable:
    dist\PacketWeir-Setup-v0.2.0-x64.exe
#>
param(
    [string]$Version = '0.2.6'
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $repoRoot 'target\release'
$distDir = Join-Path $repoRoot 'dist'
$stageDir = Join-Path $distDir '_setup_stage'
$outExe = Join-Path $distDir "PacketWeir-Setup-v$Version-x64.exe"
$shaFile = "$outExe.sha256"

Push-Location $repoRoot
try {
    Write-Output 'Building Svelte frontend...'
    if (Get-Command bun -ErrorAction SilentlyContinue) {
        & bun run --cwd ui build
    } else {
        & pnpm --dir ui build
    }
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed (exit $LASTEXITCODE)" }

    Write-Output 'Running packetweir-setup unit tests...'
    & cargo test -p packetweir-setup
    if ($LASTEXITCODE -ne 0) { throw "cargo test -p packetweir-setup failed (exit $LASTEXITCODE)" }

    Write-Output 'Building packetweir-setup (release)...'
    & cargo build --release -p packetweir-setup
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release -p packetweir-setup failed (exit $LASTEXITCODE)" }

    $uiBin = Join-Path $releaseDir 'packetweir-ui.exe'
    $svcBin = Join-Path $releaseDir 'packetweir-service.exe'
    $stubBin = Join-Path $releaseDir 'packetweir-setup.exe'

    if (-not (Test-Path -LiteralPath $uiBin)) { throw "Missing $uiBin — build packetweir-ui --release first" }
    if (-not (Test-Path -LiteralPath $svcBin)) { throw "Missing $svcBin — build packetweir-service --release first" }
    if (-not (Test-Path -LiteralPath $stubBin)) { throw "Missing $stubBin" }

    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
    if (Test-Path -LiteralPath $outExe) { Remove-Item -LiteralPath $outExe -Force }

    New-Item -ItemType Directory -Force -Path $stageDir, (Join-Path $stageDir 'drivers'), (Join-Path $stageDir 'geoip') | Out-Null

    Copy-Item -LiteralPath $uiBin -Destination (Join-Path $stageDir 'packetweir-ui.exe') -Force
    Copy-Item -LiteralPath $svcBin -Destination (Join-Path $stageDir 'packetweir-service.exe') -Force

    $drvSrc = Join-Path $repoRoot 'data\drivers'
    if (Test-Path -LiteralPath $drvSrc) {
        Get-ChildItem -Path $drvSrc -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageDir "drivers\$($_.Name)") -Force
        }
    }

    $geoSrc = Join-Path $repoRoot 'data\geoip'
    if (Test-Path -LiteralPath $geoSrc) {
        Get-ChildItem -Path $geoSrc -Filter '*.mmdb' | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageDir "geoip\$($_.Name)") -Force
        }
    }

    foreach ($doc in @('README.md', 'LICENSE')) {
        $p = Join-Path $repoRoot $doc
        if (Test-Path -LiteralPath $p) {
            Copy-Item -LiteralPath $p -Destination (Join-Path $stageDir $doc) -Force
        }
    }

    Write-Output "Packing self-extracting installer -> $outExe"
    $proc = Start-Process -FilePath $stubBin -ArgumentList '--pack', "`"$stageDir`"", "`"$outExe`"" -NoNewWindow -PassThru
    $null = $proc.Handle
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "packetweir-setup --pack failed with exit code $($proc.ExitCode)"
    }

    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue

    $hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $leaf = Split-Path -Leaf $outExe
    Set-Content -Path $shaFile -Value "$hash  $leaf" -Encoding ASCII

    $sizeMb = [math]::Round((Get-Item -LiteralPath $outExe).Length / 1MB, 2)
    $stubKb = [math]::Round((Get-Item -LiteralPath $stubBin).Length / 1KB, 1)
    Write-Output "SETUP_BUILD_OK: $outExe ($sizeMb MB, stub=$stubKb KB, sha256=$hash)"
} finally {
    Pop-Location
}
