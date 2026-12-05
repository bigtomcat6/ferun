//! Command-line parsing and dispatch for `ferun {du,gc,dedupe}`.

use crate::config::Config;
use crate::dedupe::{DedupeError, DedupeOptions};
use crate::du;
use crate::gc::{GcError, GcOptions};
use crate::report::{CommandReport, render_human};
use crate::roots::{self, ResolvedRoots};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
ferun {du,gc,dedupe} [PATH ...] [--json] [--config FILE]

Commands:
  du       Read-only target inventory and duplicate candidates
  gc       Conservative stale build-state cleanup
  dedupe   Byte-identical native copy-on-write deduplication

Options:
  --json              Emit the versioned JSON report instead of human text
  --config FILE       Load TOML configuration (roots, excludes, idle_days,
                      stale_days, min_file_size, audit)
  --apply             gc/dedupe only: perform the plan. The exact flag takes
                      no value. Requires explicit direct Cargo target roots
                      (positional or --config roots). Without --audit the
                      trusted account state path is used on Unix.
  --audit FILE        Optional with --apply: JSONL audit destination outside
                      target roots with an existing parent. Overrides the
                      default audit path.
  -h, --help          Show this help
  -V, --version       Show the package version

Default ages: idle_days=7, stale_days=30. min_file_size defaults to 16 KiB
and is never accepted below that hard dedupe floor. Age 0 is valid.
";

#[cfg(all(
    feature = "hosted-trial",
    any(target_os = "macos", target_os = "linux")
))]
const TRIAL_USAGE: &str = "\
Explicit hosted trial (requires FERUN_HOSTED_TRIAL=1, CARGO_CACHE_RUSTC_INFO=0,
and an opt-in build):
  seed DEST          Seed an absent DEST/target from a proved donor worktree
                      --donor DIR --cargo FILE --trial-root DIR [--reuse-members]
  gc TARGET          Scope-admitted incremental GC for TARGET (requires --apply)
                      --trial-worktree DIR --trial-cargo FILE --trial-root DIR
  --trial-root DIR   Absolute host-allocated APFS trial root containing all paths
  --reuse-members    Clone the whole donor target but keep only reviewed local
                      Cargo whole units; without it every local unit is dropped
                      and only registry/git units are preserved verbatim
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandKind {
    Du,
    Gc,
    Dedupe,
    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    Seed,
}

/// Parsed trial flags. Kept outside `CommandKind` so the default surface is
/// unchanged when `hosted-trial` is not compiled.
#[derive(Debug, Default)]
#[allow(dead_code)]
struct TrialOptions {
    donor: Option<PathBuf>,
    cargo: Option<PathBuf>,
    trial_root: Option<PathBuf>,
    trial_worktree: Option<PathBuf>,
    trial_cargo: Option<PathBuf>,
    reuse_members: bool,
}

#[allow(dead_code)]
impl TrialOptions {
    fn any(&self) -> bool {
        self.donor.is_some()
            || self.cargo.is_some()
            || self.trial_root.is_some()
            || self.trial_worktree.is_some()
            || self.trial_cargo.is_some()
            || self.reuse_members
    }
}

#[derive(Debug)]
struct Args {
    command: CommandKind,
    paths: Vec<PathBuf>,
    json: bool,
    config: Option<PathBuf>,
    apply: bool,
    audit: Option<PathBuf>,
    #[allow(dead_code)]
    trial: Box<TrialOptions>,
}

/// Entry point used by `main`.
pub fn main_entry() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(ParseOutcome::Help) => {
            print!("{USAGE}");
            #[cfg(all(
                feature = "hosted-trial",
                any(target_os = "macos", target_os = "linux")
            ))]
            print!("{TRIAL_USAGE}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version) => {
            println!("ferun {}", crate::version());
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(args)) => run(args),
        Err(message) => {
            eprintln!("ferun: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[derive(Debug)]
enum ParseOutcome {
    Help,
    Version,
    Run(Args),
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut command = None;
    let mut paths = Vec::new();
    let mut json = false;
    let mut config = None;
    let mut apply = false;
    let mut audit = None;
    #[allow(unused_mut)]
    let mut trial = TrialOptions::default();
    let mut options_done = false;

    while let Some(raw) = args.next() {
        let value = raw.to_string_lossy().into_owned();
        if !options_done && value == "--" {
            options_done = true;
            continue;
        }
        if !options_done && value.starts_with("--") {
            let (name, inline) = match value.split_once('=') {
                Some((name, inline)) => (name.to_owned(), Some(inline.to_owned())),
                None => (value.clone(), None),
            };
            match name.as_str() {
                "--help" => return Ok(ParseOutcome::Help),
                "--version" => return Ok(ParseOutcome::Version),
                "--json" => json = true,
                "--apply" => {
                    // Boolean mutation must be the exact flag. Treating
                    // `--apply=false` as enabled is a destructive ambiguity.
                    if inline.is_some() {
                        return Err("--apply takes no value; write the exact flag".to_owned());
                    }
                    apply = true;
                }
                "--config" => {
                    let value = inline
                        .or_else(|| {
                            args.next()
                                .map(|value| value.to_string_lossy().into_owned())
                        })
                        .ok_or_else(|| "--config requires a file path".to_owned())?;
                    if value.is_empty() {
                        return Err("--config requires a non-empty file path".to_owned());
                    }
                    config = Some(PathBuf::from(value));
                }
                "--audit" => {
                    let value = if inline.is_some() {
                        let exact = raw.to_str().ok_or_else(|| {
                            "use a separate --audit argument for a non-UTF-8 path".to_owned()
                        })?;
                        exact.strip_prefix("--audit=").map(OsString::from)
                    } else {
                        args.next()
                    }
                    .ok_or_else(|| "--audit requires a file path".to_owned())?;
                    if value.is_empty() {
                        return Err("--audit requires a non-empty file path".to_owned());
                    }
                    let path = PathBuf::from(value);
                    crate::audit::validate_raw_path(&path).map_err(|error| error.to_string())?;
                    audit = Some(path);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--donor" => {
                    trial.donor = Some(option_path_value(&mut args, inline, "--donor")?);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--cargo" => {
                    trial.cargo = Some(option_path_value(&mut args, inline, "--cargo")?);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--trial-root" => {
                    trial.trial_root = Some(option_path_value(&mut args, inline, "--trial-root")?);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--trial-worktree" => {
                    trial.trial_worktree =
                        Some(option_path_value(&mut args, inline, "--trial-worktree")?);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--trial-cargo" => {
                    trial.trial_cargo =
                        Some(option_path_value(&mut args, inline, "--trial-cargo")?);
                }
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "--reuse-members" => {
                    if inline.is_some() {
                        return Err(
                            "--reuse-members takes no value; write the exact flag".to_owned()
                        );
                    }
                    trial.reuse_members = true;
                }
                _ => return Err(format!("unknown option {name}")),
            }
            continue;
        }
        if !options_done && (value == "-h") {
            return Ok(ParseOutcome::Help);
        }
        if !options_done && (value == "-V") {
            return Ok(ParseOutcome::Version);
        }
        if !options_done && value.starts_with('-') && value != "-" {
            return Err(format!("unknown option {value}"));
        }
        if command.is_none() {
            command = Some(match value.as_str() {
                "du" => CommandKind::Du,
                "gc" => CommandKind::Gc,
                "dedupe" => CommandKind::Dedupe,
                #[cfg(all(
                    feature = "hosted-trial",
                    any(target_os = "macos", target_os = "linux")
                ))]
                "seed" => CommandKind::Seed,
                _ => return Err(format!("unknown command {value:?}")),
            });
        } else {
            paths.push(PathBuf::from(raw));
        }
    }

    let command = command.ok_or_else(|| "missing command".to_owned())?;
    if matches!(command, CommandKind::Du) && apply {
        return Err("du is read-only; --apply is not allowed".to_owned());
    }
    if matches!(command, CommandKind::Du) && audit.is_some() {
        return Err("du is read-only; --audit is not allowed".to_owned());
    }
    if apply && paths.is_empty() && config.is_none() {
        return Err(
            "--apply requires explicit Cargo target roots or --config with direct target roots; \
             the implicit \".\" project scan is not allowed"
                .to_owned(),
        );
    }
    if !matches!(command, CommandKind::Du) && audit.is_some() && !apply {
        return Err("--audit requires --apply".to_owned());
    }
    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    {
        if matches!(command, CommandKind::Seed) {
            if apply {
                return Err(
                    "seed is not gated by --apply; write the seed command directly".to_owned(),
                );
            }
            if audit.is_some() {
                return Err("seed does not accept --audit".to_owned());
            }
            if config.is_some() {
                return Err("seed does not accept --config".to_owned());
            }
            if paths.len() != 1 {
                return Err("seed requires exactly one destination worktree".to_owned());
            }
            if trial.donor.is_none() || trial.cargo.is_none() || trial.trial_root.is_none() {
                return Err("seed requires --donor, --cargo, and --trial-root".to_owned());
            }
            if trial.trial_worktree.is_some() || trial.trial_cargo.is_some() {
                return Err(
                    "seed uses --donor and --cargo, not --trial-worktree/--trial-cargo".to_owned(),
                );
            }
        } else if trial.any() {
            if !matches!(command, CommandKind::Gc) {
                return Err("--trial-* flags are only valid with gc".to_owned());
            }
            if !apply {
                return Err("hosted trial gc requires the exact --apply flag".to_owned());
            }
            if config.is_some() {
                return Err("hosted trial gc does not accept --config".to_owned());
            }
            if paths.len() != 1 {
                return Err("hosted trial gc requires exactly one target root".to_owned());
            }
            if audit.is_none() {
                return Err("hosted trial gc requires an explicit --audit file".to_owned());
            }
            if trial.donor.is_some() || trial.cargo.is_some() {
                return Err(
                    "gc uses --trial-worktree and --trial-cargo, not --donor/--cargo".to_owned(),
                );
            }
            if trial.reuse_members {
                return Err("--reuse-members is only valid with seed".to_owned());
            }
            if trial.trial_worktree.is_none()
                || trial.trial_cargo.is_none()
                || trial.trial_root.is_none()
            {
                return Err(
                    "hosted trial gc requires --trial-worktree, --trial-cargo, and --trial-root"
                        .to_owned(),
                );
            }
        }
    }
    Ok(ParseOutcome::Run(Args {
        command,
        paths,
        json,
        config,
        apply,
        audit,
        trial: Box::new(trial),
    }))
}

#[cfg(all(
    feature = "hosted-trial",
    any(target_os = "macos", target_os = "linux")
))]
fn option_path_value(
    args: &mut impl Iterator<Item = OsString>,
    inline: Option<String>,
    name: &str,
) -> Result<PathBuf, String> {
    let value = inline
        .or_else(|| {
            args.next()
                .map(|value| value.to_string_lossy().into_owned())
        })
        .ok_or_else(|| format!("{name} requires a path"))?;
    if value.is_empty() {
        return Err(format!("{name} requires a non-empty path"));
    }
    Ok(PathBuf::from(value))
}

fn run(args: Args) -> ExitCode {
    // Windows must refuse before Config::load, audit creation, locks, or any
    // other filesystem mutation. The native clone/GC backends stay compiled and
    // testable, but the CLI trial does not expose apply without audited-handle
    // privacy.
    #[cfg(windows)]
    if args.apply {
        eprintln!(
            "ferun {}: --apply is unavailable on Windows in this v0.1 trial: \
             audited-handle privacy is not implemented, so no filesystem change was attempted. \
             Read-only preview remains available; native backend tests remain available.",
            command_name(args.command)
        );
        return ExitCode::from(2);
    }

    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    if matches!(args.command, CommandKind::Seed) {
        return run_seed_trial(&args);
    }
    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    if args.trial.any() {
        return run_gc_trial(&args);
    }

    let config = match Config::load(args.config.as_deref(), &args.paths) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("ferun: {error}");
            return ExitCode::from(2);
        }
    };
    let resolved = if args.apply {
        match resolve_apply_scope(&args, &config) {
            Ok(resolved) => resolved,
            Err(message) => {
                eprintln!("ferun {}: {message}", command_name(args.command));
                return ExitCode::from(2);
            }
        }
    } else if preview_scope_is_explicit(&args) {
        // Explicit positional paths and config-declared roots may name an
        // ancestor workspace. Read-only previews expose every Cargo-tagged
        // target below it; mutation never uses this resolver.
        roots::resolve(&config.roots)
    } else {
        // The implicit `.` convenience keeps its documented top-level scope.
        roots::resolve_default(&config.roots)
    };
    // An explicit --audit path is preflighted here. Without one, gc/dedupe
    // resolve the trusted account state path inside the apply path, after all
    // planning and lock preflight, and AuditLog::open creates only that
    // default's missing standard state components. Previews never reach it.
    let audit = match args.audit.as_deref() {
        Some(path) if args.apply => match validate_audit_destination(path, &resolved.targets) {
            Ok(path) => Some(path),
            Err(message) => {
                eprintln!("ferun {}: {message}", command_name(args.command));
                return ExitCode::from(2);
            }
        },
        _ => args.audit,
    };

    let report = match args.command {
        CommandKind::Du => match du::run(&resolved, &config) {
            Ok(report) => report,
            Err(error) => {
                eprintln!("ferun du: {error}");
                return ExitCode::from(1);
            }
        },
        CommandKind::Gc => match crate::gc::run(
            &resolved,
            &config,
            &GcOptions {
                apply: args.apply,
                audit,
            },
        ) {
            Ok(report) => report,
            Err(error) => {
                report_error("gc", &error);
                return ExitCode::from(1);
            }
        },
        CommandKind::Dedupe => match crate::dedupe::run(
            &resolved,
            &config,
            &DedupeOptions {
                apply: args.apply,
                audit,
            },
        ) {
            Ok(report) => report,
            Err(error) => {
                report_dedupe_error(&error);
                return ExitCode::from(1);
            }
        },
        #[cfg(all(
            feature = "hosted-trial",
            any(target_os = "macos", target_os = "linux")
        ))]
        CommandKind::Seed => unreachable!("seed is dispatched before config loading"),
    };

    emit_report(&report, args.json)
}

fn emit_report(report: &CommandReport, json: bool) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("ferun: cannot serialize report: {error}");
                return ExitCode::from(1);
            }
        }
    } else {
        print!("{}", render_human(report));
    }
    if report.complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(all(
    feature = "hosted-trial",
    any(target_os = "macos", target_os = "linux")
))]
fn run_seed_trial(args: &Args) -> ExitCode {
    let (Some(donor), Some(cargo), Some(trial_root)) = (
        args.trial.donor.clone(),
        args.trial.cargo.clone(),
        args.trial.trial_root.clone(),
    ) else {
        eprintln!("ferun seed: internal trial arguments are incomplete");
        return ExitCode::from(2);
    };
    let Some(destination) = args.paths.first() else {
        eprintln!("ferun seed: missing destination worktree");
        return ExitCode::from(2);
    };
    let options = crate::seed::trial::SeedTrialOptions {
        destination_worktree: destination.clone(),
        donor_worktree: donor,
        cargo,
        trial_root,
        reuse_members: args.trial.reuse_members,
    };
    match crate::seed::trial::run_seed(&options) {
        Ok(report) => {
            let complete = report.complete;
            if !complete {
                let reason = report.reason.unwrap_or("seed was not published");
                eprintln!(
                    "ferun seed: refusing to publish: {reason}; no staging or target state was \
                     created"
                );
            }
            // B's scenario-one runner reads seed stdout as one JSON object and
            // does not pass --json. Always emit the outcome object, including a
            // structured zero-admission refusal; --json is accepted only to
            // keep the flag surface consistent.
            match serde_json::to_string_pretty(&report) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("ferun seed: cannot serialize report: {error}");
                    return ExitCode::from(1);
                }
            }
            if complete {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("ferun seed: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

#[cfg(all(
    feature = "hosted-trial",
    any(target_os = "macos", target_os = "linux")
))]
fn run_gc_trial(args: &Args) -> ExitCode {
    let (Some(worktree), Some(cargo), Some(trial_root), Some(audit)) = (
        args.trial.trial_worktree.clone(),
        args.trial.trial_cargo.clone(),
        args.trial.trial_root.clone(),
        args.audit.clone(),
    ) else {
        eprintln!("ferun gc: internal trial arguments are incomplete");
        return ExitCode::from(2);
    };
    let Some(target) = args.paths.first() else {
        eprintln!("ferun gc: missing target root");
        return ExitCode::from(2);
    };
    let options = crate::seed::trial::GcTrialOptions {
        target: target.clone(),
        worktree,
        cargo,
        trial_root,
        audit,
    };
    match crate::seed::trial::run_gc(&options) {
        Ok(report) => emit_report(&report, args.json),
        Err(error) => {
            eprintln!("ferun gc: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

fn resolve_apply_scope(args: &Args, config: &Config) -> Result<ResolvedRoots, String> {
    // Config::load has already applied CLI-path precedence. For mutation these
    // roots must be direct target roots; the strict resolver intentionally does
    // not expand projects, profiles, Cargo config, or inherited environment
    // overrides.
    if args.paths.is_empty() {
        let config_path = args
            .config
            .as_deref()
            .ok_or_else(|| "--apply requires explicit Cargo target roots or --config".to_owned())?;
        if !config_declares_roots(config_path)? {
            return Err(format!(
                "config {} does not declare non-empty roots; --apply requires direct Cargo \
                 target roots in the config",
                config_path.display()
            ));
        }
    }
    roots::resolve_for_apply(&config.roots).map_err(|error| error.to_string())
}

/// Whether the preview root set was supplied explicitly.
///
/// Positional paths are always explicit. A config file only makes its roots
/// explicit when it actually declares a non-empty `roots` array; the built-in
/// `roots = ["."]` default is a top-level read-only convenience, not
/// authorization to recursively walk the current directory. Configuration has
/// already been loaded successfully, so a read failure here degrades to the
/// conservative default rather than widening the scan.
fn preview_scope_is_explicit(args: &Args) -> bool {
    if !args.paths.is_empty() {
        return true;
    }
    args.config
        .as_deref()
        .is_some_and(|path| config_declares_roots(path).unwrap_or(false))
}

fn config_declares_roots(path: &Path) -> Result<bool, String> {
    let text = fs::read_to_string(path)
        .map_err(|source| format!("cannot read config {}: {source}", path.display()))?;
    let value: toml::Value = text
        .parse()
        .map_err(|error| format!("invalid config {}: {error}", path.display()))?;
    Ok(value
        .get("roots")
        .and_then(toml::Value::as_array)
        .is_some_and(|roots| !roots.is_empty()))
}

/// Early, non-mutating explicit-audit-path acceptance.
///
/// An explicit `--audit FILE` must have an already-existing parent outside
/// every authorized target root. Without the flag, gc/dedupe use the trusted
/// account state path instead; that path is resolved and securely created only
/// in the apply path. This validator never creates, opens, truncates, or
/// inspects the audit file itself; the audit owner enforces ownership,
/// permissions, link-count, no-symlink, and handle-relative privacy rules at
/// apply time.
pub(crate) fn validate_audit_destination(
    path: &Path,
    targets: &[PathBuf],
) -> Result<PathBuf, String> {
    crate::audit::validate_raw_path(path).map_err(|error| error.to_string())?;
    let normalized = std::path::absolute(path)
        .map_err(|error| format!("cannot resolve audit path {}: {error}", path.display()))?;
    let parent = normalized
        .parent()
        .ok_or_else(|| "--audit requires an existing parent directory".to_owned())?;

    // Reject a lexically inside-target destination before touching the
    // filesystem, including a target root itself.
    for target in targets {
        let target = lexical_path(target);
        if normalized == target || normalized.starts_with(&target) {
            return Err(format!(
                "refusing audit log {}: it is inside target {}",
                normalized.display(),
                target.display()
            ));
        }
    }

    // The parent must already exist. Canonicalize it so platform aliases
    // (for example macOS `/var` -> `/private/var`) resolve once, then reject
    // any alias that reaches an authorized target. The audit owner repeats
    // this check handle-relative at open time.
    let canonical_parent = fs::canonicalize(parent).map_err(|source| {
        format!(
            "refusing audit log {}: parent {} must already exist: {source}",
            normalized.display(),
            parent.display()
        )
    })?;
    if !canonical_parent.is_dir() {
        return Err(format!(
            "refusing audit log {}: parent {} is not a directory",
            normalized.display(),
            parent.display()
        ));
    }
    if let Ok(metadata) = fs::symlink_metadata(&normalized) {
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "refusing audit log {}: path is a symlink, not a file",
                normalized.display()
            ));
        }
        if !metadata.is_file() {
            return Err(format!(
                "refusing audit log {}: path exists and is not a regular file",
                normalized.display()
            ));
        }
    }
    for target in targets {
        let canonical_target = fs::canonicalize(target).unwrap_or_else(|_| lexical_path(target));
        if canonical_parent == canonical_target || canonical_parent.starts_with(&canonical_target) {
            return Err(format!(
                "refusing audit log {}: parent {} resolves inside target {}",
                normalized.display(),
                parent.display(),
                target.display()
            ));
        }
    }
    Ok(normalized)
}

fn lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn command_name(command: CommandKind) -> &'static str {
    match command {
        CommandKind::Du => "du",
        CommandKind::Gc => "gc",
        CommandKind::Dedupe => "dedupe",
        #[cfg(all(
            feature = "hosted-trial",
            any(target_os = "macos", target_os = "linux")
        ))]
        CommandKind::Seed => "seed",
    }
}

fn report_error(command: &str, error: &GcError) {
    eprintln!("ferun {command}: {error}");
}

fn report_dedupe_error(error: &DedupeError) {
    eprintln!("ferun dedupe: {error}");
}

#[allow(dead_code)]
fn _assert_report_type(_: &CommandReport) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(values: &[&str]) -> Result<ParseOutcome, String> {
        parse(values.iter().map(OsString::from))
    }

    #[test]
    fn parses_short_surface() {
        let ParseOutcome::Run(args) =
            parse_args(&["du", "a", "--json", "--config", "c.toml"]).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Du);
        assert_eq!(args.paths, vec![PathBuf::from("a")]);
        assert!(args.json);
        assert_eq!(args.config, Some(PathBuf::from("c.toml")));
        assert!(!args.apply);
    }

    #[test]
    fn parses_equals_forms_and_apply_audit() {
        let ParseOutcome::Run(args) =
            parse_args(&["gc", "--apply", "--audit=a.jsonl", "--config=c.toml"]).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Gc);
        assert!(args.apply);
        assert_eq!(args.audit, Some(PathBuf::from("a.jsonl")));
        assert_eq!(args.config, Some(PathBuf::from("c.toml")));
    }

    #[test]
    fn apply_is_only_the_exact_flag_with_no_value() {
        for value in ["--apply=false", "--apply=true", "--apply=0", "--apply="] {
            let error =
                parse_args(&["gc", value, "--audit", "a.jsonl", "target"]).expect_err(value);
            assert!(error.contains("--apply takes no value"), "{error}");
        }
        assert!(parse_args(&["gc", "--apply", "--audit", "a.jsonl", "target"]).is_ok());
    }

    #[test]
    fn apply_requires_explicit_scope_and_accepts_an_optional_audit() {
        // The trusted account state destination is the default when --audit is
        // omitted; it is resolved only by the apply path, never by parsing.
        assert!(parse_args(&["gc", "--apply", "target"]).is_ok());
        assert!(parse_args(&["dedupe", "--apply", "target"]).is_ok());
        assert!(parse_args(&["gc", "--apply", "--config", "c.toml"]).is_ok());
        // Audit given but no root/config is rejected; implicit "." is not
        // authorization to mutate.
        assert!(parse_args(&["gc", "--apply", "--audit", "a.jsonl"]).is_err());
        assert!(
            parse_args(&["gc", "--apply", "--audit", "a.jsonl", "target"]).is_ok(),
            "positional explicit roots should be accepted"
        );
        assert!(
            parse_args(&[
                "dedupe", "--apply", "--audit", "a.jsonl", "--config", "c.toml"
            ])
            .is_ok(),
            "explicit --config roots should be accepted"
        );
        // Read-only preview still works without either.
        assert!(parse_args(&["gc", "target"]).is_ok());
        assert!(parse_args(&["gc"]).is_ok());
    }

    #[test]
    fn rejects_read_only_conflicts_and_unknown_options() {
        assert!(parse_args(&["du", "--apply"]).is_err());
        assert!(parse_args(&["du", "--audit", "x"]).is_err());
        assert!(parse_args(&["gc", "--audit", "x"]).is_err());
        assert!(parse_args(&["gc", "--wat"]).is_err());
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["gc", "--config="]).is_err());
        assert!(parse_args(&["gc", "--audit="]).is_err());
    }

    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    #[test]
    fn parses_hosted_trial_seed_and_gc_surface() {
        let ParseOutcome::Run(args) = parse_args(&[
            "seed",
            "/destination",
            "--donor",
            "/donor",
            "--cargo",
            "/cargo",
            "--trial-root",
            "/trial",
            "--reuse-members",
            "--json",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Seed);
        assert!(args.trial.reuse_members);
        assert_eq!(args.trial.donor, Some(PathBuf::from("/donor")));
        assert_eq!(args.trial.cargo, Some(PathBuf::from("/cargo")));
        assert_eq!(args.trial.trial_root, Some(PathBuf::from("/trial")));

        let ParseOutcome::Run(args) = parse_args(&[
            "gc",
            "/trial/worktree/target",
            "--apply",
            "--audit",
            "/trial/audit.jsonl",
            "--trial-worktree",
            "/trial/worktree",
            "--trial-cargo",
            "/cargo",
            "--trial-root",
            "/trial",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Gc);
        assert!(args.apply);
        assert_eq!(args.audit, Some(PathBuf::from("/trial/audit.jsonl")));
        assert_eq!(
            args.trial.trial_worktree,
            Some(PathBuf::from("/trial/worktree"))
        );
        assert_eq!(args.trial.trial_cargo, Some(PathBuf::from("/cargo")));
        assert_eq!(args.trial.trial_root, Some(PathBuf::from("/trial")));
    }

    #[cfg(all(
        feature = "hosted-trial",
        any(target_os = "macos", target_os = "linux")
    ))]
    #[test]
    fn hosted_trial_flags_refuse_wrong_commands_and_values() {
        assert!(parse_args(&["du", "--trial-root", "/trial"]).is_err());
        assert!(
            parse_args(&["seed", "/dest", "--reuse-members=1"]).is_err(),
            "--reuse-members is a boolean exact flag"
        );
        assert!(parse_args(&["seed", "/dest"]).is_err());
        assert!(
            parse_args(&["seed", "/dest", "--reuse-members"]).is_err(),
            "seed still requires its donor, cargo, and trial root"
        );
        assert!(
            parse_args(&[
                "gc",
                "/trial/worktree/target",
                "--apply",
                "--audit",
                "/trial/audit.jsonl",
                "--trial-worktree",
                "/trial/worktree",
                "--trial-cargo",
                "/cargo",
                "--trial-root",
                "/trial",
                "--reuse-members",
            ])
            .is_err(),
            "--reuse-members is seed-only"
        );
        assert!(
            parse_args(&[
                "gc",
                "/trial/worktree/target",
                "--audit",
                "/trial/audit.jsonl",
                "--trial-worktree",
                "/trial/worktree",
                "--trial-cargo",
                "/cargo",
                "--trial-root",
                "/trial",
            ])
            .is_err(),
            "trial gc needs the exact --apply flag"
        );
    }

    #[test]
    fn apply_scope_requires_direct_config_roots_and_no_implicit_default() {
        use std::fs;
        use tempfile::TempDir;
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(target.join("debug/.cargo-lock"), b"").unwrap();

        let config_path = dir.path().join("ferun.toml");
        fs::write(&config_path, "idle_days = 0\n").unwrap();
        let args = Args {
            command: CommandKind::Gc,
            paths: Vec::new(),
            json: true,
            config: Some(config_path.clone()),
            apply: true,
            audit: Some(dir.path().join("audit.jsonl")),
            trial: Box::new(TrialOptions::default()),
        };
        let config = Config::load(Some(&config_path), &[]).unwrap();
        let error = resolve_apply_scope(&args, &config).unwrap_err();
        assert!(error.contains("does not declare"), "{error}");

        fs::write(&config_path, "roots = [\"target\"]\nidle_days = 0\n").unwrap();
        let config = Config::load(Some(&config_path), &[]).unwrap();
        let resolved = resolve_apply_scope(&args, &config).unwrap();
        assert_eq!(resolved.targets, vec![target]);
    }

    #[test]
    fn rejected_apply_scope_never_creates_an_audit_file() {
        use std::fs;
        use tempfile::TempDir;
        let dir = TempDir::new().unwrap();
        let project = dir.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let args = Args {
            command: CommandKind::Gc,
            paths: vec![project],
            json: true,
            config: None,
            apply: true,
            audit: Some(audit.clone()),
            trial: Box::new(TrialOptions::default()),
        };
        let code = run(args);
        assert_eq!(code, ExitCode::from(2));
        assert!(
            !audit.exists(),
            "a rejected apply scope must not create the audit file"
        );
    }

    #[test]
    fn audit_validation_requires_existing_parent_outside_targets() {
        use std::fs;
        use tempfile::TempDir;
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(target.join("debug/.cargo-lock"), b"").unwrap();
        let targets = vec![target.clone()];

        // Existing outside parent is accepted without creating the file.
        let audit = dir.path().join("audit.jsonl");
        validate_audit_destination(&audit, &targets).unwrap();
        assert!(!audit.exists(), "validation must not create the audit file");

        // Missing parent fails.
        let missing = dir.path().join("missing/audit.jsonl");
        let error = validate_audit_destination(&missing, &targets).unwrap_err();
        assert!(error.contains("must already exist"), "{error}");

        // Inside-target destinations fail before opening.
        let inside = target.join("audit.jsonl");
        let error = validate_audit_destination(&inside, &targets).unwrap_err();
        assert!(error.contains("inside target"), "{error}");
        let profile_inside = target.join("debug/audit.jsonl");
        let error = validate_audit_destination(&profile_inside, &targets).unwrap_err();
        assert!(error.contains("inside target"), "{error}");

        // A directory is not a file destination.
        let directory = dir.path().join("audit-dir");
        fs::create_dir_all(&directory).unwrap();
        let error = validate_audit_destination(&directory, &targets).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
        let error = validate_audit_destination(&dir.path().join(".."), &targets).unwrap_err();
        assert!(error.contains("file path"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn audit_validation_rejects_alias_into_target() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use tempfile::TempDir;
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(target.join("debug/.cargo-lock"), b"").unwrap();
        let alias = dir.path().join("alias");
        symlink(&target, &alias).unwrap();

        let error =
            validate_audit_destination(&alias.join("audit.jsonl"), std::slice::from_ref(&target))
                .unwrap_err();
        assert!(error.contains("resolves inside target"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn audit_preflight_rejects_parent_traversal_before_rewriting() {
        let dir = tempfile::TempDir::new().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(real.join("child")).unwrap();
        std::os::unix::fs::symlink(real.join("child"), dir.path().join("hop")).unwrap();
        let path = dir.path().join("hop/../audit.jsonl");
        assert!(validate_audit_destination(&path, &[]).is_err());
        assert!(parse_args(&["gc", "target", "--apply", "--audit=hop/../audit.jsonl"]).is_err());
        assert!(!dir.path().join("audit.jsonl").exists());
        assert!(!real.join("audit.jsonl").exists());
    }

    #[test]
    fn cli_paths_keep_explicit_nested_roots_until_inventory() {
        use std::fs;
        use tempfile::TempDir;
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
        let dir = TempDir::new().unwrap();
        let outer = dir.path().join("target");
        let outer_profile = outer.join("debug");
        fs::create_dir_all(outer_profile.join("deps")).unwrap();
        fs::write(outer.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(outer_profile.join(".cargo-lock"), b"").unwrap();
        fs::write(outer_profile.join("deps/outer.rlib"), b"outer").unwrap();

        let nested = outer_profile.join("nested-target");
        let nested_profile = nested.join("debug");
        fs::create_dir_all(nested_profile.join("deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested_profile.join(".cargo-lock"), b"").unwrap();
        fs::write(nested_profile.join("deps/nested.rlib"), b"nested").unwrap();

        let ParseOutcome::Run(args) = parse_args(&[
            "du",
            "--json",
            outer.to_str().unwrap(),
            nested.to_str().unwrap(),
        ])
        .unwrap() else {
            panic!("expected run");
        };
        let config = Config::load(None, &args.paths).unwrap();
        let resolved = roots::resolve(&config.roots);
        assert_eq!(resolved.targets, vec![outer, nested.clone()]);
        let inventory = crate::inventory::discover(&resolved.targets, &config.excludes).unwrap();
        assert_eq!(inventory.targets.len(), 2);
        assert!(inventory.targets.iter().any(|target| target.root == nested));
    }
}
