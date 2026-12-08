# Provision or remove an elevated ReFS VHDX for the Windows experiment job.
#
# Usage:
#   pwsh -File scripts/provision-windows.ps1 -Action provision
#   pwsh -File scripts/provision-windows.ps1 -Action cleanup
#
# ReFS block cloning is advertised by fsutil and exercised with CopyFileW. The
# script never falls back to NTFS. FERUN_EXPERIMENT_ROOT is written to
# GITHUB_ENV for later steps.
param(
    [ValidateSet('provision', 'cleanup')]
    [string]$Action = 'provision'
)

$ErrorActionPreference = 'Stop'
$runnerTemp = $env:RUNNER_TEMP
if ([string]::IsNullOrWhiteSpace($runnerTemp)) { throw 'RUNNER_TEMP is not set' }
$base = Join-Path $runnerTemp 'ferun-experiment'
$image = Join-Path $base 'refs.vhdx'
$statePath = Join-Path $base 'refs.state.json'

function Invoke-DiskPart([string]$Script) {
    New-Item -ItemType Directory -Force -Path $base | Out-Null
    $path = Join-Path $base 'diskpart-refs.txt'
    Set-Content -Path $path -Value $Script -Encoding ascii
    try {
        $output = (& diskpart.exe /s $path 2>&1 | Out-String)
        Write-Host $output
        if ($LASTEXITCODE -ne 0 -or $output -match 'Virtual Disk Service error') {
            throw "diskpart failed ($LASTEXITCODE)"
        }
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

function Remove-Vhdx {
    if (Test-Path -LiteralPath $image) {
        try {
            $detach = @"
select vdisk file="$image"
detach vdisk
"@
            Invoke-DiskPart $detach
        } catch {
            Write-Warning "detach failed: $($_.Exception.Message)"
        }
    }
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $image -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
}

if ($Action -eq 'cleanup') { Remove-Vhdx; exit 0 }

New-Item -ItemType Directory -Force -Path $base | Out-Null
if (Test-Path -LiteralPath $image) { throw "$image already exists; cleanup first" }

# Dev Drive requires a documented 50 GB minimum virtual size. It is a
# dynamically expanding VHDX, so host allocation follows actual use.
$create = @"
create vdisk file="$image" maximum=51200 type=expandable
select vdisk file="$image"
attach vdisk
"@
Invoke-DiskPart $create

$diskImage = Get-DiskImage -ImagePath $image -ErrorAction Stop
$disk = $diskImage | Get-Disk
if (-not $disk) { throw 'attached VHDX produced no disk' }
if ($disk.PartitionStyle -eq 'RAW') {
    $disk = Initialize-Disk -Number $disk.Number -PartitionStyle GPT -Confirm:$false -PassThru
}
$partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
$volume = Format-Volume -Partition $partition -FileSystem ReFS `
    -NewFileSystemLabel 'FerunExperiment' -DevDrive -Force -Confirm:$false
if (-not $volume.DriveLetter) {
    $volume = Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber | Get-Volume
}
if (-not $volume.DriveLetter) { throw 'ReFS volume did not receive a drive letter' }
if ($volume.FileSystem -ne 'ReFS') { throw "Format-Volume produced $($volume.FileSystem), not ReFS" }

$letter = [string]$volume.DriveLetter
$root = Join-Path "${letter}:" 'ferun-experiment'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$volumeInfo = (& fsutil.exe fsinfo volumeinfo "${letter}:" 2>&1 | Out-String)
Write-Host $volumeInfo
if ($volumeInfo -notmatch 'Supports Block Cloning') {
    throw 'ReFS volume does not advertise block cloning'
}
if ($volumeInfo -notmatch 'ReFS') { throw 'volume does not report ReFS' }

# Exercise the actual write path the harness uses. CopyFileW block-clones
# automatically on ReFS/Dev Drive in Windows 11 24H2 / Server 2025 or later.
$probe = Join-Path $root '.cow-probe.bin'
$clone = Join-Path $root '.cow-clone.bin'
$bytes = New-Object byte[] (8 * 1024 * 1024)
(New-Object Random 42).NextBytes($bytes)
[System.IO.File]::WriteAllBytes($probe, $bytes)
$code = @"
using System;
using System.Runtime.InteropServices;
public class FerunCopy {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool CopyFileW(string src, string dst, bool failIfExists);
}
"@
Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
if (-not [FerunCopy]::CopyFileW($probe, $clone, $true)) {
    throw 'CopyFileW probe failed'
}
if (-not [System.Linq.Enumerable]::SequenceEqual(
        [System.IO.File]::ReadAllBytes($probe),
        [System.IO.File]::ReadAllBytes($clone))) {
    throw 'CopyFileW clone content mismatch'
}
$extents = (& fsutil.exe file queryExtentsAndRefCounts $clone 2>&1 | Out-String)
Write-Host $extents
$refs = [regex]::Matches($extents, 'Ref:\s*0x([0-9a-fA-F]+)') |
    ForEach-Object { [Convert]::ToInt64($_.Groups[1].Value, 16) }
if (-not $refs -or -not ($refs | Where-Object { $_ -gt 1 })) {
    throw 'CopyFileW did not produce shared ReFS clusters; refusing to claim CoW'
}
Remove-Item -LiteralPath $probe -Force
Remove-Item -LiteralPath $clone -Force

$state = [pscustomobject]@{
    imagePath = $image
    root = $root
    driveLetter = $letter
    fileSystem = $volume.FileSystem
    blockCloning = $true
}
$state | ConvertTo-Json | Set-Content -Path $statePath -Encoding utf8
Write-Host "refs_block_cloning=yes"
Write-Host "root=$root"
if ($env:GITHUB_ENV) {
    "FERUN_EXPERIMENT_ROOT=$root" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
} else {
    $env:FERUN_EXPERIMENT_ROOT = $root
}
Write-Host 'fixture ready'
