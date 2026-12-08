# Explicit hosted validation for a real, user-level Ferun install lifecycle on
# Windows.
#
# This script is for a GitHub-hosted verification run, not a developer
# workstation. A real run requires GITHUB_ACTIONS=true and refuses to proceed
# without the built Ferun binary. `-Mode check` is inert: it validates
# local command availability and prints the planned phases; it never runs
# `ferun install`, `ferun maintain`, a scheduler command, or any apply
# operation.
#
# Lifecycle:
#   real ferun install -> expect the exact deferred-v0.1 refusal (exit code 1
#   and exact reason) -> verify no owned file or directory changed and the
#   current-user/hourly task is still absent. There is no second passing path:
#   a native install success is an unexpected regression and fails this run.
#
# The scheduled command is the product's fixed `ferun maintain` contract. This
# script never invokes `ferun maintain`, `ferun gc`, or `ferun dedupe` directly
# and never triggers Task Scheduler for this release.
#
# Current product behavior is an explicit deferred-v0.1 refusal before any
# install input is loaded or any owned file/directory is written. This script
# treats only that exact contract as the expected pass outcome for this
# release: install exit code 1, the exact deferred-v0.1 reason, no owned file or
# directory change, and the task still absent. Any other exit code, reason, or
# side effect fails closed. An unexpected successful install is always a
# failure, never a scheduler pass. A future scheduler implementation is a new
# validation contract, not an inferred pass from this script.
#
# Task Scheduler is per-user but its task database is machine-local. This script
# therefore uses only the current interactive user, never SYSTEM, never
# HIGHEST, and refuses to start if the fixed owned task name already exists.
# If an unexpected success needs cleanup, only the product uninstall bound to
# this run's isolated receipt may run; there is no optimistic task deletion and
# no guessed path. Cleanup evidence is reported separately and never converts a
# run into a pass.
#
# Environment for a real run:
#   GITHUB_ACTIONS=true
#   RUNNER_TEMP=<hosted runner temp>
#   FERUN_HOSTED_BIN=<absolute built ferun.exe>
# Optional:
#   FERUN_HOSTED_ARTIFACT_DIR=<artifact directory>
#   FERUN_HOSTED_CARGO=<absolute Cargo executable>
#   FERUN_HOSTED_TASK_NAME=<owned task name, default FerunMaintenance>
#
# Product seam (not changed here): a platform-only scheduler implementation in
# a new src/install/scheduler/windows_task.rs plus non-Unix input trust. The
# mac-owned dispatcher owners land those later; this validation consumes only
# the public install/uninstall contract and native Task Scheduler.
#
# Exit codes: 0 pass (the exact deferred-v0.1 refusal), 1 contract/harness
# failure, 2 environment refusal. An unexpected native success is exit 1, never
# a lifecycle result.

param(
  [ValidateSet('run', 'check')]
  [string]$Mode = 'run'
)

$ErrorActionPreference = 'Stop'

$script:Schema = 'ferun.hosted-install-result/v1'
$script:Platform = 'windows'
$script:TaskName = if ([string]::IsNullOrWhiteSpace($env:FERUN_HOSTED_TASK_NAME)) {
  'FerunMaintenance'
} else {
  $env:FERUN_HOSTED_TASK_NAME
}
$script:Phase = 'startup'
$script:ArtifactDir = ''
$script:ResultFile = ''
$script:InstallExit = ''
$script:InstallReason = ''
$script:HookInstalled = $false
$script:ProfileInstalled = $false
$script:SchedulerRegistered = $false
$script:TriggerCount = 0
$script:Completion = 'not-attempted'
$script:UninstallExit = ''
$script:UninstallRemoved = $false
$script:UninstallAttempted = $false
$script:CleanupUninstallExit = ''
$script:CleanupUninstallRemoved = $false
$script:CleanupNote = ''
$script:Restoration = 'not-checked'
$script:TaskAbsent = 'not-checked'
$script:InstallAttempted = $false
$script:DeferredV01 = $false
$script:Finished = $false
$script:Root = ''
$script:ReceiptPath = ''
$script:Elevated = $false
$script:PreHookTree = ''
$script:PreCargoHash = ''
$script:PreStateTree = ''
$script:PreSchedTree = ''
$script:PreGitconfigHash = ''
$script:PreHooksPath = ''

function Log([string]$Message) {
  Write-Host $Message
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
  $encoding = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($Path, $Text, $encoding)
}

function Use-ArtifactDirectory {
  if (-not [string]::IsNullOrWhiteSpace($env:FERUN_HOSTED_ARTIFACT_DIR)) {
    $script:ArtifactDir = $env:FERUN_HOSTED_ARTIFACT_DIR
  } elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_WORKSPACE)) {
    $script:ArtifactDir = Join-Path $env:GITHUB_WORKSPACE 'hosted-artifacts\windows'
  } else {
    $script:ArtifactDir = Join-Path (Get-Location).Path 'hosted-artifacts\windows'
  }
  New-Item -ItemType Directory -Force -Path $script:ArtifactDir | Out-Null
  $script:ResultFile = Join-Path $script:ArtifactDir 'result.json'
}

function Write-Result([string]$Status, [string]$Reason) {
  if ([string]::IsNullOrWhiteSpace($script:ResultFile)) {
    return
  }
  $document = [ordered]@{
    schema = $script:Schema
    platform = $script:Platform
    status = $Status
    reason = $Reason
    phase = $script:Phase
    install_exit = [string]$script:InstallExit
    install_reason = $script:InstallReason
    hook_installed = [bool]$script:HookInstalled
    profile_installed = [bool]$script:ProfileInstalled
    scheduler_registered = [bool]$script:SchedulerRegistered
    trigger_count = [int]$script:TriggerCount
    completion = $script:Completion
    uninstall_exit = [string]$script:UninstallExit
    uninstall_removed = [bool]$script:UninstallRemoved
    cleanup_uninstall_exit = [string]$script:CleanupUninstallExit
    cleanup_uninstall_removed = [bool]$script:CleanupUninstallRemoved
    cleanup_note = $script:CleanupNote
    restoration = $script:Restoration
    task_absent = [string]$script:TaskAbsent
    deferred_v0_1 = [bool]$script:DeferredV01
    elevated_token = [bool]$script:Elevated
  }
  Write-Utf8NoBom $script:ResultFile ($document | ConvertTo-Json -Depth 4)
}

# The only cleanup this harness may perform is the product's own uninstall,
# bound to the isolated receipt written by this run's install command. There is
# no optimistic task deletion and no guessed path: without that exact receipt
# the harness leaves the ephemeral runner to teardown and reports why.
function Invoke-ProvenCleanup {
  if ($script:UninstallAttempted) {
    return
  }
  if ([string]::IsNullOrWhiteSpace($script:ReceiptPath) -or
    -not (Test-Path -LiteralPath $script:ReceiptPath -PathType Leaf)) {
    $script:CleanupNote = 'no install receipt owned by this run is present; no uninstall was attempted'
    return
  }
  $item = Get-Item -LiteralPath $script:ReceiptPath -Force
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    $script:CleanupNote = 'the isolated receipt is a reparse point; no uninstall was attempted'
    return
  }
  $savedPhase = $script:Phase
  Run-Uninstall
  $script:Phase = $savedPhase
  $script:CleanupUninstallExit = [string]$script:UninstallExit
  $script:CleanupUninstallRemoved = [bool]$script:UninstallRemoved
  if ($script:UninstallExit -eq 0 -and $script:UninstallRemoved) {
    $script:CleanupNote = 'the product uninstall removed the receipt-owned install'
  } else {
    $script:CleanupNote = "the product uninstall did not prove removal (exit=$($script:UninstallExit), removed=$($script:UninstallRemoved))"
  }
}

function Finish([string]$Status, [int]$Code, [string]$Reason) {
  $script:Finished = $true
  if ($script:InstallAttempted -and $Status -ne 'pass') {
    Invoke-ProvenCleanup
  }
  if ($script:CleanupNote -and $Status -ne 'pass') {
    $Reason = "$Reason; cleanup: $($script:CleanupNote)"
  }
  Write-Result $Status $Reason
  Log "$Status`: $Reason"
  exit $Code
}

function Fail([string]$Reason) {
  Finish 'fail' 1 $Reason
}

function UsageFail([string]$Reason) {
  Finish 'fail' 2 $Reason
}

function Get-FileSha([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return 'absent'
  }
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-TreeRows([string]$RootPath, [string]$Directory) {
  # Walk one level at a time so empty directories are explicit and reparse
  # points are recorded without walking into their targets.
  foreach ($entry in (Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop |
    Sort-Object FullName)) {
    $relative = $entry.FullName.Substring($RootPath.Length).TrimStart('\')
    if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      "link`t$relative`t$($entry.Target)"
    } elseif ($entry.PSIsContainer) {
      "dir`t$relative"
      Get-TreeRows $RootPath $entry.FullName
    } else {
      "file`t$relative`t$(Get-FileSha $entry.FullName)"
    }
  }
}

function Get-TreeManifest([string]$RootPath) {
  try {
    $item = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop
  } catch [System.Management.Automation.ItemNotFoundException] {
    return 'absent'
  }
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    return "link`t.`t$($item.Target)"
  }
  if (-not $item.PSIsContainer) {
    return "file`t.`t$(Get-FileSha $RootPath)"
  }
  return ((@("dir`t.") + @(Get-TreeRows $RootPath $RootPath)) -join "`n")
}

function Get-HooksPath {
  $value = & git config --global --get core.hooksPath 2>$null
  if ($LASTEXITCODE -ne 0) {
    return ''
  }
  return (($value | Out-String).Trim())
}

function ManifestNow {
  $parts = @(
    "hook`t$((Get-TreeManifest (Join-Path $script:Root 'git-hooks')))",
    "cargo-config`t$((Get-FileSha (Join-Path $script:Root 'cargo-home\config.toml')))",
    "state`t$((Get-TreeManifest (Join-Path $script:Root 'AppData\Local\ferun')))",
    "scheduler`t$((Get-TreeManifest (Join-Path $script:Root 'home\AppData\Local\ferun\scheduler')))",
    "gitconfig`t$((Get-FileSha (Join-Path $script:Root 'gitconfig')))",
    "hooks-path`t$(Get-HooksPath)"
  )
  return ($parts -join "`n")
}

function StateMatchesPre {
  return (
    ((Get-TreeManifest (Join-Path $script:Root 'git-hooks')) -eq $script:PreHookTree) -and
    ((Get-FileSha (Join-Path $script:Root 'cargo-home\config.toml')) -eq $script:PreCargoHash) -and
    ((Get-TreeManifest (Join-Path $script:Root 'AppData\Local\ferun')) -eq $script:PreStateTree) -and
    ((Get-TreeManifest (Join-Path $script:Root 'home\AppData\Local\ferun\scheduler')) -eq $script:PreSchedTree) -and
    ((Get-FileSha (Join-Path $script:Root 'gitconfig')) -eq $script:PreGitconfigHash) -and
    ((Get-HooksPath) -eq $script:PreHooksPath)
  )
}

function Get-TaskPresence {
  $output = (& schtasks.exe /Query /TN $script:TaskName /FO LIST 2>&1 | Out-String)
  if ($LASTEXITCODE -eq 0) {
    return 'present'
  }
  if ($output -match 'cannot find|does not exist|not found|No MSFT|The specified task') {
    return 'absent'
  }
  return 'unknown'
}

function Test-TaskPresent {
  return ((Get-TaskPresence) -eq 'present')
}

function Run-Uninstall {
  $script:Phase = 'uninstall'
  $script:UninstallAttempted = $true
  $script:UninstallRemoved = $false
  $stdout = Join-Path $script:ArtifactDir 'uninstall.stdout'
  $stderr = Join-Path $script:ArtifactDir 'uninstall.stderr'
  & $env:FERUN_HOSTED_BIN uninstall --json > $stdout 2> $stderr
  $script:UninstallExit = $LASTEXITCODE
  if ($script:UninstallExit -eq 0) {
    $text = Get-Content -Raw -LiteralPath $stdout
    if ($text -match '"removed"\s*:\s*true') {
      $script:UninstallRemoved = $true
    }
  }
}

function CheckOnly {
  Use-ArtifactDirectory
  $script:Phase = 'check'
  $missing = @()
  foreach ($command in @('git', 'cargo', 'schtasks.exe')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
      $missing += $command
    }
  }
  if ($missing.Count -ne 0) {
    Fail ("inert check: required local commands are missing: " + ($missing -join ', '))
  }
  Write-Result 'check' 'inert path validation only; no install, maintain, scheduler, or apply was executed'
  Log 'check: ok (inert)'
  exit 0
}

if ($Mode -eq 'check') {
  CheckOnly
}

try {
  Use-ArtifactDirectory
  Remove-Item -LiteralPath $script:ResultFile -Force -ErrorAction SilentlyContinue
  if ($env:GITHUB_ACTIONS -ne 'true') {
    UsageFail 'GITHUB_ACTIONS must be exactly true; refusing a non-hosted run'
  }
  if ($env:OS -ne 'Windows_NT') {
    UsageFail 'this hosted validation is Windows-only'
  }
  if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    UsageFail 'RUNNER_TEMP must be set by the hosted runner'
  }
  if ([string]::IsNullOrWhiteSpace($env:FERUN_HOSTED_BIN) -or
    -not (Test-Path -LiteralPath $env:FERUN_HOSTED_BIN -PathType Leaf)) {
    UsageFail 'FERUN_HOSTED_BIN must name the built ferun executable'
  }
  foreach ($command in @('git', 'cargo')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
      UsageFail "required command is unavailable: $command"
    }
  }
  $principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
  $script:Elevated = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($script:Elevated) {
    Log 'warning: the runner token is elevated; only per-user Task Scheduler operations are used and SYSTEM/HIGHEST are rejected'
  }

  $script:Root = Join-Path $env:RUNNER_TEMP ('ferun-hosted-install-' + [guid]::NewGuid().ToString('N'))
  $homeDir = Join-Path $script:Root 'home'
  $cargoHome = Join-Path $script:Root 'cargo-home'
  $localAppData = Join-Path $script:Root 'AppData\Local'
  $gitconfig = Join-Path $script:Root 'gitconfig'
  $gitconfigSystem = Join-Path $script:Root 'gitconfig-system'
  $hookRoot = Join-Path $script:Root 'git-hooks'
  $worktree = Join-Path $script:Root 'repo'
  $target = Join-Path $worktree 'target'
  $inputs = Join-Path $script:Root 'inputs.json'
  $audit = Join-Path $script:Root 'audit.jsonl'
  $schedulerDir = Join-Path $homeDir 'AppData\Local\ferun\scheduler'
  $stateDir = Join-Path $localAppData 'ferun'
  $cargoConfig = Join-Path $cargoHome 'config.toml'
  $hookPath = Join-Path $hookRoot 'post-commit'
  $originalHome = $env:USERPROFILE
  $originalRustup = $env:RUSTUP_HOME

  foreach ($directory in @($script:Root, $homeDir, $cargoHome, $localAppData,
      $hookRoot, $worktree, (Join-Path $worktree 'src'), $target)) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
  }
  Write-Utf8NoBom $gitconfig ''
  Write-Utf8NoBom $gitconfigSystem ''
  Write-Utf8NoBom (Join-Path $worktree 'Cargo.toml') "[package]`nname = `"ferun-hosted-fixture`"`nversion = `"0.1.0`"`nedition = `"2021`"`n"
  Write-Utf8NoBom (Join-Path $worktree 'src\lib.rs') "pub fn marker() -> &'static str { `"hosted`" }`n"
  Write-Utf8NoBom (Join-Path $target 'CACHEDIR.TAG') 'Signature: 8a477f597d28d172789f06886806bc55'
  Write-Utf8NoBom $hookPath "#!/bin/sh`nprintf 'preexisting-hook:%s\n' `"`$*`"`n"
  Write-Utf8NoBom $cargoConfig "[net]`noffline = true`n# hosted pre-existing key`n"

  $cargo = if (-not [string]::IsNullOrWhiteSpace($env:FERUN_HOSTED_CARGO)) {
    $env:FERUN_HOSTED_CARGO
  } elseif (Get-Command rustup -ErrorAction SilentlyContinue) {
    ((& rustup which cargo) | Out-String).Trim()
  } else {
    (Get-Command cargo).Source
  }
  $cargo = (Resolve-Path -LiteralPath $cargo).Path
  $ferun = (Resolve-Path -LiteralPath $env:FERUN_HOSTED_BIN).Path
  $inputsDocument = [ordered]@{
    schema = 'ferun.maintenance.inputs/v1'
    targets = @(
      [ordered]@{
        worktree = $worktree
        target = $target
        cargo = $cargo
        audit = $audit
      }
    )
  }
  Write-Utf8NoBom $inputs ($inputsDocument | ConvertTo-Json -Depth 5)

  $env:USERPROFILE = $homeDir
  $env:HOME = $homeDir
  $env:CARGO_HOME = $cargoHome
  $env:LOCALAPPDATA = $localAppData
  $env:GIT_CONFIG_GLOBAL = $gitconfig
  $env:GIT_CONFIG_SYSTEM = $gitconfigSystem
  $env:GIT_CONFIG_NOSYSTEM = '1'
  $env:CARGO_INCREMENTAL = '0'
  if (-not [string]::IsNullOrWhiteSpace($originalRustup) -and
    (Test-Path -LiteralPath $originalRustup)) {
    $env:RUSTUP_HOME = $originalRustup
  } elseif (-not [string]::IsNullOrWhiteSpace($originalHome)) {
    $candidate = Join-Path $originalHome '.rustup'
    if (Test-Path -LiteralPath $candidate) {
      $env:RUSTUP_HOME = $candidate
    }
  }

  $presence = Get-TaskPresence
  if ($presence -ne 'absent') {
    UsageFail "refusing task name $($script:TaskName): expected an absent owned task, got presence=$presence"
  }

  $script:PreHookTree = Get-TreeManifest $hookRoot
  $script:PreCargoHash = Get-FileSha $cargoConfig
  $script:PreStateTree = Get-TreeManifest $stateDir
  $script:PreSchedTree = Get-TreeManifest $schedulerDir
  $script:PreGitconfigHash = Get-FileSha $gitconfig
  $script:PreHooksPath = Get-HooksPath
  $preFixtureTree = Get-TreeManifest $script:Root
  ManifestNow | Set-Content -LiteralPath (Join-Path $script:ArtifactDir 'pre-install.manifest') -Encoding ascii

  $script:ReceiptPath = Join-Path $stateDir 'install-receipt.json'

  $script:Phase = 'install'
  $script:InstallAttempted = $true
  $installStdout = Join-Path $script:ArtifactDir 'install.stdout'
  $installStderr = Join-Path $script:ArtifactDir 'install.stderr'
  & $ferun install --inputs $inputs --hook-root $hookRoot --cargo $cargo --json `
    > $installStdout 2> $installStderr
  $script:InstallExit = $LASTEXITCODE

  if ($script:InstallExit -ne 0) {
    $script:InstallReason = ((Get-Content -Raw -LiteralPath $installStderr) -replace '\s+', ' ').Trim()
    $deferredReason = 'ferun install is not available on Windows in this release: native Task Scheduler ownership and ancestor trust are deferred to a later version. No files or scheduler entries were created; use a supported host for a real install.'
    $expectedReason = "ferun install: $deferredReason"
    if ($script:InstallExit -ne 1) {
      Fail "install refused with exit code $($script:InstallExit); deferred-v0.1 requires exactly exit code 1: $($script:InstallReason)"
    }
    if (-not [string]::Equals($script:InstallReason, $expectedReason, [System.StringComparison]::Ordinal)) {
      Fail "install refused with an inexact deferred-v0.1 reason; expected '$expectedReason', got '$($script:InstallReason)'"
    }
    if ((Get-TreeManifest $script:Root) -cne $preFixtureTree -or
      (Get-HooksPath) -cne $script:PreHooksPath) {
      Fail "install refused but changed owned files or directories: $($script:InstallReason)"
    }
    $presenceAfterRefusal = Get-TaskPresence
    if ($presenceAfterRefusal -ne 'absent') {
      Fail "install refused but task presence changed from absent to $presenceAfterRefusal"
    }
    $script:HookInstalled = $false
    $script:ProfileInstalled = $false
    $script:SchedulerRegistered = $false
    $script:TaskAbsent = 'true'
    $script:Restoration = 'exact'
    $script:DeferredV01 = $true
    Finish 'pass' 0 "deferred-v0.1: install refused with exact exit code 1 and the exact deferred reason, changed no owned file or directory, and left the task absent: $($script:InstallReason)"
  }

  # A zero exit is an unexpected native success for this release, not a second
  # passing path. There is no task query, trigger, or lifecycle pass here. If
  # the isolated receipt exists, the product uninstall may clean up; otherwise
  # the run fails without deleting or guessing anything.
  Invoke-ProvenCleanup
  ManifestNow | Set-Content -LiteralPath (Join-Path $script:ArtifactDir 'post-unexpected-install-success.manifest') -Encoding ascii
  $script:Restoration = if (StateMatchesPre) { 'exact' } else { 'drift' }
  $presenceAfterSuccess = Get-TaskPresence
  $script:TaskAbsent = if ($presenceAfterSuccess -eq 'absent') { 'true' } else { 'false' }
  Fail "install unexpectedly succeeded with exit code 0 on Windows; this release's only contract is the exact deferred-v0.1 refusal, and the regressed install must be fixed rather than accepted (task presence=$presenceAfterSuccess, restoration=$($script:Restoration))"
} catch {
  if ($script:InstallAttempted) {
    Invoke-ProvenCleanup
  }
  if (-not $script:Finished) {
    $reason = "unexpected: " + $_.Exception.Message
    if ($script:CleanupNote) {
      $reason = "$reason; cleanup: $($script:CleanupNote)"
    }
    Write-Result 'fail' $reason
  }
  Log ("fail: " + $_.Exception.Message)
  exit 1
}
