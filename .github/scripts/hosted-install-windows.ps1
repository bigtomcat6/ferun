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
#   real ferun install -> query the registered current-user/hourly task ->
#   run that task exactly once through Task Scheduler -> verify the task's last
#   result completed successfully -> ferun uninstall -> verify task
#   disappearance and exact restoration of the pre-install hook, Cargo config,
#   Git config, Ferun state, and scheduler definition directory.
#
# The scheduled command is the product's fixed `ferun maintain` contract. This
# script never invokes `ferun maintain`, `ferun gc`, or `ferun dedupe` directly;
# the only trigger is `schtasks.exe /Run` for the registered task.
#
# Current product behavior is an explicit deferred-v0.1 refusal before any
# install input is loaded or any owned file/directory is written. This script
# treats only that exact contract as the expected pass outcome for this
# release: install exit code 1, the exact deferred-v0.1 reason, no owned file or
# directory change, and the task still absent. Any other exit code, reason, or
# side effect fails closed. It never converts a partial install or an unrelated
# refusal into a scheduler pass. A future scheduler implementation is a new
# validation contract, not an inferred pass from this script.
#
# Task Scheduler is per-user but its task database is machine-local. This script
# therefore uses only the current interactive user, never SYSTEM, never
# HIGHEST, and verifies the product XML's InteractiveToken/LeastPrivilege
# principal. It refuses to start if the fixed owned task name already exists.
# Cleanup fallback is reported separately and never converts a run into a pass.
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
# Exit codes: 0 pass, 1 contract/harness failure, 2 environment refusal,
# 3 non-pass because the product refused or a capability is unavailable.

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
$script:Restoration = 'not-checked'
$script:TaskAbsent = 'not-checked'
$script:CleanupFallback = $false
$script:TaskObserved = $false
$script:InstallSucceeded = $false
$script:DeferredV01 = $false
$script:Finished = $false
$script:Root = ''
$script:Elevated = $false
$script:PreHookTree = ''
$script:PreCargoHash = ''
$script:PreStateTree = ''
$script:PreSchedTree = ''
$script:PreGitconfigHash = ''
$script:PreHooksPath = ''
$script:FerunPath = ''
$script:InputsPath = ''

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
    restoration = $script:Restoration
    task_absent = [string]$script:TaskAbsent
    deferred_v0_1 = [bool]$script:DeferredV01
    cleanup_fallback = [bool]$script:CleanupFallback
    elevated_token = [bool]$script:Elevated
  }
  Write-Utf8NoBom $script:ResultFile ($document | ConvertTo-Json -Depth 4)
}

function Cleanup {
  if ($script:TaskObserved -and $script:InstallSucceeded -and
    -not $script:UninstallRemoved -and $Mode -eq 'run') {
    # Safety only. The product uninstall is the sole proof of task
    # disappearance; this best-effort fallback prevents an ephemeral runner
    # from leaving an hourly task behind, and is reported as such.
    & schtasks.exe /Delete /TN $script:TaskName /F *> $null
    if ($LASTEXITCODE -eq 0) {
      $script:CleanupFallback = $true
    }
  }
  if (-not [string]::IsNullOrWhiteSpace($script:Root) -and
    (Test-Path -LiteralPath $script:Root)) {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Finish([string]$Status, [int]$Code, [string]$Reason) {
  $script:Finished = $true
  Cleanup
  Write-Result $Status $Reason
  Log "$Status`: $Reason"
  exit $Code
}

function NonPass([string]$Reason) {
  Finish 'non-pass' 3 $Reason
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

function Get-TaskXml {
  $xml = & schtasks.exe /Query /TN $script:TaskName /XML 2>$null
  if ($LASTEXITCODE -ne 0) {
    return $null
  }
  return ($xml -join "`n")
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

function Get-TaskInfo {
  if (-not (Test-TaskPresent)) {
    return $null
  }
  $lines = & schtasks.exe /Query /TN $script:TaskName /V /FO LIST 2>$null
  if ($LASTEXITCODE -ne 0) {
    return $null
  }
  $fields = @{}
  foreach ($line in $lines) {
    if ($line -match '^\s*([^:]+):\s*(.*)$') {
      $fields[$Matches[1].Trim()] = $Matches[2].Trim()
    }
  }
  $lastResult = -1
  if ($fields.ContainsKey('Last Result')) {
    $rawResult = $fields['Last Result']
    if ($rawResult -eq '0') {
      $lastResult = 0
    } elseif ($rawResult -match '^0x([0-9a-fA-F]+)$') {
      $lastResult = [Convert]::ToInt32($Matches[1], 16)
    } else {
      [void][int]::TryParse($rawResult, [ref]$lastResult)
    }
  }
  $lastRun = [datetime]::MinValue
  if ($fields.ContainsKey('Last Run Time')) {
    [void][datetime]::TryParse($fields['Last Run Time'], [ref]$lastRun)
  }
  return [pscustomobject]@{
    LastResult = $lastResult
    LastRun = $lastRun
    Status = $fields['Status']
    RunAsUser = $fields['Run As User']
  }
}

function Test-TaskHourly {
  $xml = Get-TaskXml
  if ($null -eq $xml) {
    return $false
  }
  if ($xml -notmatch '<Interval>PT1H</Interval>') { return $false }
  if ($xml -notmatch '<LogonType>InteractiveToken</LogonType>') { return $false }
  if ($xml -notmatch '<RunLevel>LeastPrivilege</RunLevel>') { return $false }
  if ($xml -match 'S-1-5-18|<UserId>SYSTEM</UserId>') { return $false }
  if ($xml -notmatch 'maintain') { return $false }
  if ($xml -notmatch '--inputs') { return $false }
  if ($xml -notmatch [regex]::Escape($script:FerunPath)) { return $false }
  if ($xml -notmatch [regex]::Escape($script:InputsPath)) { return $false }
  $info = Get-TaskInfo
  if ($null -eq $info -or $info.Status -match 'Disabled') { return $false }
  return $true
}

function Run-Uninstall {
  $script:Phase = 'uninstall'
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

function Require-UninstallRemoved([string]$Context) {
  if (-not $script:UninstallRemoved) {
    Fail "uninstall exited 0 without removed:true during $Context; refusing to treat the receipt as removed"
  }
}

function Verify-Restoration {
  ManifestNow | Set-Content -LiteralPath (Join-Path $script:ArtifactDir 'post-uninstall.manifest') -Encoding ascii
  if (-not (StateMatchesPre)) {
    $script:Restoration = 'drift'
    Fail 'uninstall did not restore the pre-install state exactly'
  }
  $script:Restoration = 'exact'
  $presence = Get-TaskPresence
  $script:TaskAbsent = if ($presence -eq 'absent') { 'true' } else { 'false' }
  if ($presence -ne 'absent') {
    Fail "cannot verify owned task disappearance after uninstall (presence=$presence)"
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
  $script:InputsPath = $inputs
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
  $script:FerunPath = $ferun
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

  $script:Phase = 'install'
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

  $script:InstallSucceeded = $true
  $report = Get-Content -Raw -LiteralPath $installStdout | ConvertFrom-Json
  if ($report.schema -ne 'ferun.install/v1') {
    Fail 'ferun install exited successfully but its report schema is unexpected'
  }
  $reportedHook = [string]$report.hook.hook_path
  if (-not (Test-Path -LiteralPath $reportedHook -PathType Leaf)) {
    Fail "install reported hook evidence at a path that does not exist: $reportedHook"
  }
  if ((Get-FileSha $reportedHook) -ne ([string]$report.hook.sha256).ToLowerInvariant()) {
    Fail 'installed hook bytes do not match the reported SHA-256'
  }
  $script:HookInstalled = $true
  if ($null -ne $report.profile) {
    if (-not (Test-Path -LiteralPath ([string]$report.profile.path) -PathType Leaf)) {
      Fail 'install reported a profile but the Cargo config file does not exist'
    }
    $script:ProfileInstalled = $true
  }
  $applySupported = [bool]$report.maintenance_apply_supported

  $script:Phase = 'query'
  $taskXml = Get-TaskXml
  if ($null -eq $taskXml) {
    $taskXml = ''
  }
  Write-Utf8NoBom (Join-Path $script:ArtifactDir 'task-query.xml') $taskXml
  $info = Get-TaskInfo
  $info | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $script:ArtifactDir 'task-query.json') -Encoding ascii
  $script:TaskObserved = Test-TaskPresent
  if (-not (Test-TaskPresent) -or -not (Test-TaskHourly)) {
    $script:SchedulerRegistered = $false
    $nonRegistration = [string]$report.scheduler.non_registration
    if ($nonRegistration -ne 'unvalidated_native_scheduler') {
      Fail "install succeeded without a current-user/hourly task but did not report the typed unvalidated_native_scheduler reason (got '$nonRegistration')"
    }
    Log "install completed hook/profile changes but no current-user/hourly task was observed ($nonRegistration)"
    Run-Uninstall
    if ($script:UninstallExit -ne 0) {
      Fail "partial install could not be uninstalled: $((Get-Content -Raw -LiteralPath (Join-Path $script:ArtifactDir 'uninstall.stderr')).Trim())"
    }
    Require-UninstallRemoved 'typed partial install'
    Verify-Restoration
    NonPass "install succeeded for hook/profile but intentionally did not register the current-user/hourly task ($nonRegistration); partial artifacts were asserted and uninstall restored the pre-install state exactly"
  }
  $script:SchedulerRegistered = $true

  $script:Phase = 'trigger'
  $before = Get-TaskInfo
  $beforeTime = if ($null -ne $before) { $before.LastRun } else { [datetime]::MinValue }
  $triggerLog = Join-Path $script:ArtifactDir 'trigger.log'
  & schtasks.exe /Run /TN $script:TaskName *> $triggerLog
  $triggerStatus = $LASTEXITCODE
  $script:TriggerCount = 1
  $after = $null
  $deadline = (Get-Date).AddSeconds(120)
  do {
    Start-Sleep -Milliseconds 500
    $after = Get-TaskInfo
    if ($null -ne $after -and $after.LastRun -gt $beforeTime -and
      $after.LastResult -ne 267009 -and $after.Status -notmatch 'Running') {
      break
    }
  } while ((Get-Date) -lt $deadline)

  $triggerDetails = Join-Path $script:ArtifactDir 'trigger.stdout'
  & schtasks.exe /Query /TN $script:TaskName /V /FO LIST *> $triggerDetails
  $completionVerified = $false
  if ($null -ne $after -and $triggerStatus -eq 0 -and $after.LastResult -eq 0 -and
    $after.LastRun -gt $beforeTime) {
    $completionVerified = $true
    $script:Completion = 'verified'
  } else {
    $script:Completion = 'failed'
  }
  @{
    trigger_status = $triggerStatus
    before_last_run = $beforeTime.ToString('o')
    after_last_run = if ($null -ne $after) { $after.LastRun.ToString('o') } else { '' }
    last_result = if ($null -ne $after) { $after.LastResult } else { 'unknown' }
    status = if ($null -ne $after) { $after.Status } else { 'unknown' }
    completion = $script:Completion
  } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:ArtifactDir 'trigger-verification.json') -Encoding ascii

  Run-Uninstall
  if ($script:UninstallExit -ne 0) {
    Fail "uninstall failed after the task ran: $((Get-Content -Raw -LiteralPath (Join-Path $script:ArtifactDir 'uninstall.stderr')).Trim())"
  }
  Require-UninstallRemoved 'complete lifecycle'
  Verify-Restoration

  if (-not $completionVerified) {
    NonPass "the registered hourly task was triggered once but did not complete successfully; uninstall removed the task and restored the pre-install state"
  }
  if (-not $applySupported) {
    NonPass 'the scheduled task completed, but the install report says GC/dedupe apply is unsupported on this target; no full lifecycle pass is claimed'
  }

  $script:Phase = 'complete'
  Finish 'pass' 0 'real install, current-user/hourly task query, one native trigger, verified completion, uninstall, task disappearance, and exact pre-install restoration all passed'
} catch {
  if ($script:InstallSucceeded) {
    Run-Uninstall
  }
  if (-not $script:Finished) {
    Write-Result 'fail' ("unexpected: " + $_.Exception.Message)
  }
  Log ("fail: " + $_.Exception.Message)
  Cleanup
  exit 1
}
