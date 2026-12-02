# Provision or remove a VHDX fixture for the Ferun Windows verification job.
#
# Usage:
#   windows-fixture.ps1 -Action provision -FileSystem ReFS -DevDrive
#   windows-fixture.ps1 -Action provision -FileSystem NTFS
#   windows-fixture.ps1 -Action cleanup   -FileSystem ReFS -DevDrive
#   windows-fixture.ps1 -Action cleanup   -FileSystem NTFS
#
# Provisioning formats exactly the requested filesystem. It does not fall back
# to NTFS/ReFS: if Format-Volume cannot produce the requested volume (for
# example Dev Drive support is unavailable), the step fails. FERUN_FIXTURE_ROOT
# is written to GITHUB_ENV for the following cargo test step.
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('provision', 'cleanup')]
  [string]$Action,

  [Parameter(Mandatory = $true)]
  [ValidateSet('ReFS', 'NTFS')]
  [string]$FileSystem,

  [switch]$DevDrive
)

$ErrorActionPreference = 'Stop'

$runnerTemp = $env:RUNNER_TEMP
if ([string]::IsNullOrWhiteSpace($runnerTemp)) {
  throw 'RUNNER_TEMP is not set'
}

$base = Join-Path $runnerTemp 'ferun-fixtures'
$key = $FileSystem.ToLowerInvariant()
$image = Join-Path $base "$key.vhdx"
$statePath = Join-Path $base "$key.state.json"

function Invoke-DiskPart {
  param([Parameter(Mandatory = $true)][string]$Script)

  $scriptPath = Join-Path $base "diskpart-$key.txt"
  Set-Content -Path $scriptPath -Value $Script -Encoding ascii
  try {
    $output = (& diskpart.exe /s $scriptPath 2>&1 | Out-String)
    Write-Host $output
    if ($LASTEXITCODE -ne 0 -or $output -match 'Virtual Disk Service error') {
      throw "diskpart failed with exit code $LASTEXITCODE"
    }
  } finally {
    Remove-Item -Path $scriptPath -Force -ErrorAction SilentlyContinue
  }
}

function Remove-Fixture {
  if ([string]::IsNullOrWhiteSpace($image) -or -not (Test-Path -LiteralPath $image)) {
    Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
    return
  }

  try {
    if (Get-Command Dismount-DiskImage -ErrorAction SilentlyContinue) {
      Dismount-DiskImage -ImagePath $image -ErrorAction Stop | Out-Null
    }
  } catch {
    Write-Warning "Dismount-DiskImage failed: $($_.Exception.Message)"
  }

  # Fallback for an image attached by diskpart rather than Mount-DiskImage.
  if (Test-Path -LiteralPath $image) {
    try {
      $detachScript = @"
select vdisk file="$image"
detach vdisk
"@
      Invoke-DiskPart -Script $detachScript
    } catch {
      Write-Warning "diskpart detach failed: $($_.Exception.Message)"
    }
  }

  Start-Sleep -Seconds 1
  Remove-Item -LiteralPath $image -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
}

if ($Action -eq 'cleanup') {
  Remove-Fixture
  exit 0
}

$expect = $env:FERUN_FIXTURE_EXPECT_COW
$requiredExpect = if ($FileSystem -eq 'ReFS') { 'yes' } else { 'no' }
if ($expect -ne $requiredExpect) {
  throw "FERUN_FIXTURE_EXPECT_COW must be '$requiredExpect' for $FileSystem, got '$expect'"
}
if ($DevDrive -and $FileSystem -ne 'ReFS') {
  throw 'Dev Drive is only meaningful with ReFS'
}

New-Item -ItemType Directory -Force -Path $base | Out-Null
if (Test-Path -LiteralPath $image) {
  throw "$image already exists; run the cleanup action first"
}

if ($DevDrive) {
  $devDriveSystemQuery = (& fsutil.exe devdrv query 2>&1 | Out-String)
  Write-Host $devDriveSystemQuery
  if ($devDriveSystemQuery -notmatch 'Developer volumes are enabled') {
    Write-Host 'Dev Drive support is not enabled; attempting fsutil devdrv enable'
    Write-Host (& fsutil.exe devdrv enable 2>&1 | Out-String)
    $devDriveSystemQuery = (& fsutil.exe devdrv query 2>&1 | Out-String)
    Write-Host $devDriveSystemQuery
    if ($devDriveSystemQuery -notmatch 'Developer volumes are enabled') {
      throw 'Dev Drive support is not enabled on this runner; a reboot may be required'
    }
  }
}

# Dev Drive has a documented 50 GB minimum. The VHDX is dynamically expanding,
# so its host file starts small; the virtual volume is 64 GiB (above the
# minimum even after GPT/partition overhead).
$sizeMb = if ($DevDrive) { 65536 } else { 16384 }
$createScript = @"
create vdisk file="$image" maximum=$sizeMb type=expandable
select vdisk file="$image"
attach vdisk
"@
Invoke-DiskPart -Script $createScript

$diskImage = Get-DiskImage -ImagePath $image -ErrorAction Stop
$disk = $diskImage | Get-Disk
if (-not $disk) {
  throw "attached VHDX $image did not produce a disk"
}

if ($disk.PartitionStyle -eq 'RAW') {
  $disk = Initialize-Disk -Number $disk.Number -PartitionStyle GPT -Confirm:$false -PassThru
}
$partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
$label = if ($FileSystem -eq 'ReFS') { 'FerunReFS' } else { 'FerunNTFS' }

$formatArgs = @{
  Partition          = $partition
  FileSystem         = $FileSystem
  NewFileSystemLabel = $label
  Force              = $true
  Confirm            = $false
}
if ($DevDrive) {
  $formatArgs['DevDrive'] = $true
}
Write-Host ("Format-Volume -FileSystem {0}{1} -NewFileSystemLabel {2}" -f `
    $FileSystem, $(if ($DevDrive) { ' -DevDrive' } else { '' }), $label)
$volume = Format-Volume @formatArgs
if (-not $volume.DriveLetter) {
  $volume = Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber | Get-Volume
}
if (-not $volume.DriveLetter) {
  throw "formatted $FileSystem volume did not receive a drive letter"
}

$letter = [string]$volume.DriveLetter
if ($volume.FileSystem -ne $FileSystem) {
  throw "requested $FileSystem but Format-Volume produced $($volume.FileSystem)"
}

$root = Join-Path "${letter}:" 'ferun-fixtures'
New-Item -ItemType Directory -Force -Path $root | Out-Null

$volumeInfo = (& fsutil.exe fsinfo volumeinfo "${letter}:" 2>&1 | Out-String)
Write-Host $volumeInfo
$hasBlockCloning = $volumeInfo -match 'Supports Block Cloning'
if ($requiredExpect -eq 'yes' -and -not $hasBlockCloning) {
  throw "$FileSystem volume does not advertise block cloning"
}
if ($requiredExpect -eq 'no' -and $hasBlockCloning) {
  throw "NTFS volume unexpectedly advertises block cloning"
}

if ($FileSystem -eq 'ReFS') {
  Write-Host (& fsutil.exe fsinfo refsinfo "${letter}:" 2>&1 | Out-String)
}
if ($DevDrive) {
  $devDriveQuery = (& fsutil.exe devdrv query "${letter}:" 2>&1 | Out-String)
  Write-Host $devDriveQuery
  if ($LASTEXITCODE -ne 0) {
    throw "fsutil devdrv query failed for ${letter}:"
  }
}

Write-Host '--- Ferun fixture evidence ---'
Write-Host "requested_fs=$FileSystem"
Write-Host "actual_fs=$($volume.FileSystem)"
Write-Host "dev_drive=$([bool]$DevDrive)"
Write-Host "expected_cow=$expect"
Write-Host "block_cloning_flag=$hasBlockCloning"
Write-Host "vhd_path=$image"
Write-Host "fixture_root=$root"
$volume | Format-List | Out-String | Write-Host
$partition | Format-List | Out-String | Write-Host

$state = [pscustomobject]@{
  imagePath   = $image
  root        = $root
  driveLetter = $letter
  fileSystem  = $volume.FileSystem
  devDrive    = [bool]$DevDrive
  expectCow   = $expect
}
$state | ConvertTo-Json | Set-Content -Path $statePath -Encoding utf8

if ($env:GITHUB_ENV) {
  "FERUN_FIXTURE_ROOT=$root" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
} else {
  $env:FERUN_FIXTURE_ROOT = $root
  Write-Host "FERUN_FIXTURE_ROOT=$root"
}
if ($env:GITHUB_STEP_SUMMARY) {
  @"
### Ferun Windows $FileSystem fixture
- VHDX: ``$image``
- Root: ``$root``
- File system: ``$($volume.FileSystem)``
- Dev Drive: ``$([bool]$DevDrive)``
- Expected CoW: ``$expect``
- Block cloning flag: ``$hasBlockCloning``
"@ | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
}

Write-Host "fixture ready: $root"
