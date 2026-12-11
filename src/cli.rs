//! Command-line parsing and dispatch for `ferun {du,gc,seed,dedupe}`.

use crate::config::Config;
use crate::dedupe::{DedupeError, DedupeOptions};
use crate::du;
use crate::gc::{GcError, GcOptions, TrustedGcScope};
use crate::report::{CommandReport, render_human};
use crate::roots::{self, ResolvedRoots};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
ferun {du,gc,seed,dedupe} [PATH ...] [--json] [--config FILE]
ferun gc TARGET --worktree WORKSPACE --cargo CARGO --apply [--audit FILE] [--json] [--config FILE]
ferun seed DEST --donor SOURCE --cargo CARGO [--reuse-members] [--json]
ferun install --inputs FILE --hook-root DIR --cargo CARGO [--reuse-members] [--no-slim-debuginfo] [--json]
ferun uninstall [--json]
ferun maintain --inputs FILE [--json]

Commands:
  du       Read-only target inventory and duplicate candidates
  gc       Conservative stale build-state cleanup
  seed     Seed an absent DEST/target from a donor worktree (macOS APFS only)
  dedupe   Byte-identical native copy-on-write deduplication
  install  Register the global Git hook, slim Cargo profile, and hourly scheduler
  uninstall Remove only the receipt-owned install artifacts
  maintain Run one explicit GC plus dedupe for every validated target

Options:
  --json              Emit the versioned JSON report instead of human text.
                      seed always writes one JSON object to stdout.
  --config FILE       Load TOML configuration (roots, excludes, idle_days,
                      stale_days, min_file_size, audit)
  --apply             gc/dedupe only: perform the plan. The exact flag takes
                      no value. Requires explicit direct Cargo target roots
                      (positional or --config roots). Without --audit the
                      trusted account state path is used on Unix.
  --audit FILE        Optional with --apply: JSONL audit destination outside
                      target roots with an existing parent. Overrides the
                      default audit path.
  --worktree DIR      gc --apply only: absolute worktree whose direct target
                      is TARGET. Requires --cargo and binds the exact modern
                      producer for lock-first scoped GC. Also the internal
                      hook helper's checked worktree.
  --cargo FILE        Absolute Cargo executable. Required with gc --apply
                      --worktree; required by seed and install.
  --inputs FILE       install/maintain: owner-controlled ferun.maintenance.inputs/v1
                      JSON outside every repository.
  --hook-root DIR     install only: absolute hooks directory created and set as
                      global core.hooksPath only when effective config is absent.
  --donor DIR         seed only: donor worktree in the same Git repository.
  --reuse-members     seed/install: explicitly reuse reviewed local whole
                      units. Reuse is off by default: without this exact flag
                      every local unit is dropped and only registry/git units
                      are preserved verbatim.
  --no-local-reuse    Explicit legacy spelling for the default (members off).
  --no-slim-debuginfo install only: skip the default Cargo slim-debuginfo block.
  -h, --help          Show this help
  -V, --version       Show the package version

Default ages: idle_days=7, stale_days=30. min_file_size defaults to 16 KiB
and is never accepted below that hard dedupe floor. Age 0 is valid.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandKind {
    Du,
    Gc,
    Seed,
    Dedupe,
    Install,
    Uninstall,
    HookSeed,
    Maintain,
}

#[derive(Debug)]
struct Args {
    command: CommandKind,
    paths: Vec<PathBuf>,
    json: bool,
    config: Option<PathBuf>,
    apply: bool,
    audit: Option<PathBuf>,
    /// gc --apply only: explicit worktree for lock-first modern scope admission.
    worktree: Option<PathBuf>,
    /// Absolute Cargo executable for seed or gc --apply --worktree.
    cargo: Option<PathBuf>,
    /// seed only: donor worktree.
    donor: Option<PathBuf>,
    /// seed/install/hook-seed: explicit opt-in to local member reuse.
    reuse_members: bool,
    /// seed/install/hook-seed: explicit legacy opt-out (the default).
    no_local_reuse: bool,
    /// install/hook-seed only: owner-controlled inputs JSON.
    inputs: Option<PathBuf>,
    /// install only: explicit hooks directory used when core.hooksPath is absent.
    hook_root: Option<PathBuf>,
    /// install only: skip the default Cargo slim-debuginfo block.
    no_slim_debuginfo: bool,
}

/// Entry point used by `main`.
pub fn main_entry() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(ParseOutcome::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version) => {
            println!("ferun {}", crate::version());
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(args)) => run(*args),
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
    Run(Box<Args>),
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut command = None;
    let mut paths = Vec::new();
    let mut json = false;
    let mut config = None;
    let mut apply = false;
    let mut audit = None;
    let mut worktree = None;
    let mut cargo = None;
    let mut donor = None;
    let mut reuse_members = false;
    let mut no_local_reuse = false;
    let mut inputs = None;
    let mut hook_root = None;
    let mut no_slim_debuginfo = false;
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
                "--worktree" => {
                    worktree = Some(option_path_value(&mut args, inline, "--worktree")?);
                }
                "--cargo" => {
                    cargo = Some(option_path_value(&mut args, inline, "--cargo")?);
                }
                "--donor" => {
                    donor = Some(option_path_value(&mut args, inline, "--donor")?);
                }
                "--reuse-members" => {
                    if inline.is_some() {
                        return Err(
                            "--reuse-members takes no value; write the exact flag".to_owned()
                        );
                    }
                    reuse_members = true;
                }
                "--no-local-reuse" => {
                    if inline.is_some() {
                        return Err(
                            "--no-local-reuse takes no value; write the exact flag".to_owned()
                        );
                    }
                    no_local_reuse = true;
                }
                "--inputs" => {
                    inputs = Some(option_path_value(&mut args, inline, "--inputs")?);
                }
                "--hook-root" => {
                    hook_root = Some(option_path_value(&mut args, inline, "--hook-root")?);
                }
                "--no-slim-debuginfo" => {
                    if inline.is_some() {
                        return Err(
                            "--no-slim-debuginfo takes no value; write the exact flag".to_owned()
                        );
                    }
                    no_slim_debuginfo = true;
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
                "seed" => CommandKind::Seed,
                "dedupe" => CommandKind::Dedupe,
                "install" => CommandKind::Install,
                "uninstall" => CommandKind::Uninstall,
                "hook-seed" => CommandKind::HookSeed,
                "maintain" => CommandKind::Maintain,
                _ => return Err(format!("unknown command {value:?}")),
            });
        } else {
            paths.push(PathBuf::from(raw));
        }
    }

    let command = command.ok_or_else(|| "missing command".to_owned())?;
    if reuse_members && no_local_reuse {
        return Err(
            "--reuse-members and --no-local-reuse describe opposite member-reuse choices"
                .to_owned(),
        );
    }

    match command {
        CommandKind::Seed => {
            if apply {
                return Err("seed writes its target directly and does not take --apply".to_owned());
            }
            if audit.is_some() {
                return Err("seed does not accept --audit".to_owned());
            }
            if config.is_some() {
                return Err("seed does not accept --config".to_owned());
            }
            if worktree.is_some() {
                return Err("seed uses --donor and --cargo, not --worktree".to_owned());
            }
            if inputs.is_some() || hook_root.is_some() || no_slim_debuginfo {
                return Err("--inputs/--hook-root/--no-slim-debuginfo are install-only".to_owned());
            }
            if paths.len() != 1 {
                return Err("seed requires exactly one destination worktree".to_owned());
            }
            if donor.is_none() || cargo.is_none() {
                return Err("seed requires --donor and --cargo".to_owned());
            }
            if let Some(cargo) = &cargo {
                require_absolute_path("--cargo", cargo)?;
            }
        }
        CommandKind::Gc => {
            if donor.is_some() {
                return Err("--donor is only valid with seed".to_owned());
            }
            if reuse_members || no_local_reuse {
                return Err(
                    "--reuse-members/--no-local-reuse are only valid with seed or install"
                        .to_owned(),
                );
            }
            if inputs.is_some() || hook_root.is_some() || no_slim_debuginfo {
                return Err("--inputs/--hook-root/--no-slim-debuginfo are install-only".to_owned());
            }
            match (worktree.as_ref(), cargo.as_ref()) {
                (None, None) => {}
                (Some(_), Some(_)) => {
                    if !apply {
                        return Err(
                            "gc --worktree/--cargo bind an apply-only producer; add the exact \
                             --apply flag"
                                .to_owned(),
                        );
                    }
                    if paths.len() != 1 {
                        return Err(
                            "gc --worktree/--cargo require exactly one explicit target root"
                                .to_owned(),
                        );
                    }
                }
                (Some(_), None) => {
                    return Err("gc --worktree requires --cargo".to_owned());
                }
                (None, Some(_)) => {
                    return Err("gc --cargo requires --worktree".to_owned());
                }
            }
            if let Some(worktree) = &worktree {
                require_absolute_path("--worktree", worktree)?;
            }
            if let Some(cargo) = &cargo {
                require_absolute_path("--cargo", cargo)?;
            }
        }
        CommandKind::Du | CommandKind::Dedupe => {
            if worktree.is_some() {
                return Err("--worktree is only valid with gc --apply or hook-seed".to_owned());
            }
            if cargo.is_some() {
                return Err("--cargo is only valid with seed, install, or gc --apply".to_owned());
            }
            if donor.is_some() {
                return Err("--donor is only valid with seed".to_owned());
            }
            if reuse_members || no_local_reuse {
                return Err(
                    "--reuse-members/--no-local-reuse are only valid with seed or install"
                        .to_owned(),
                );
            }
            if inputs.is_some() || hook_root.is_some() || no_slim_debuginfo {
                return Err("--inputs/--hook-root/--no-slim-debuginfo are install-only".to_owned());
            }
        }
        CommandKind::Maintain => {
            if !paths.is_empty() {
                return Err("maintain takes no positional paths".to_owned());
            }
            if apply || audit.is_some() || config.is_some() || donor.is_some() {
                return Err("maintain accepts only --inputs and --json".to_owned());
            }
            if worktree.is_some() || cargo.is_some() || hook_root.is_some() {
                return Err("maintain accepts only --inputs and --json".to_owned());
            }
            if reuse_members || no_local_reuse || no_slim_debuginfo {
                return Err("maintain accepts only --inputs and --json".to_owned());
            }
            let Some(inputs) = &inputs else {
                return Err("maintain requires --inputs FILE".to_owned());
            };
            require_absolute_path("--inputs", inputs)?;
        }
        CommandKind::Install => {
            if !paths.is_empty() {
                return Err("install takes no positional paths".to_owned());
            }
            if apply {
                return Err("install does not take --apply".to_owned());
            }
            if audit.is_some() {
                return Err("install does not accept --audit".to_owned());
            }
            if config.is_some() {
                return Err("install does not accept --config".to_owned());
            }
            if donor.is_some() {
                return Err("install does not accept --donor".to_owned());
            }
            if worktree.is_some() {
                return Err("install does not accept --worktree".to_owned());
            }
            let Some(inputs) = &inputs else {
                return Err("install requires --inputs FILE".to_owned());
            };
            let Some(hook_root) = &hook_root else {
                return Err("install requires --hook-root DIR".to_owned());
            };
            let Some(cargo) = &cargo else {
                return Err("install requires --cargo ABSOLUTE".to_owned());
            };
            require_absolute_path("--inputs", inputs)?;
            require_absolute_path("--hook-root", hook_root)?;
            require_absolute_path("--cargo", cargo)?;
        }
        CommandKind::Uninstall => {
            if !paths.is_empty() {
                return Err("uninstall takes no positional paths".to_owned());
            }
            if apply || audit.is_some() || config.is_some() || donor.is_some() || worktree.is_some()
            {
                return Err("uninstall accepts only --json".to_owned());
            }
            if cargo.is_some() || inputs.is_some() || hook_root.is_some() {
                return Err("uninstall accepts only --json".to_owned());
            }
            if reuse_members || no_local_reuse || no_slim_debuginfo {
                return Err("uninstall accepts only --json".to_owned());
            }
        }
        CommandKind::HookSeed => {
            if !paths.is_empty() {
                return Err("hook-seed takes no positional paths".to_owned());
            }
            if apply || audit.is_some() || config.is_some() || donor.is_some() {
                return Err("hook-seed is an internal install helper".to_owned());
            }
            if hook_root.is_some() || no_slim_debuginfo {
                return Err("hook-seed is an internal install helper".to_owned());
            }
            let Some(inputs) = &inputs else {
                return Err("hook-seed requires --inputs FILE".to_owned());
            };
            let Some(worktree) = &worktree else {
                return Err("hook-seed requires --worktree DIR".to_owned());
            };
            require_absolute_path("--inputs", inputs)?;
            require_absolute_path("--worktree", worktree)?;
            if let Some(cargo) = &cargo {
                require_absolute_path("--cargo", cargo)?;
            }
        }
    }

    if matches!(command, CommandKind::Du) && apply {
        return Err("du is read-only; --apply is not allowed".to_owned());
    }
    if matches!(command, CommandKind::Du) && audit.is_some() {
        return Err("du is read-only; --audit is not allowed".to_owned());
    }
    if matches!(command, CommandKind::Gc | CommandKind::Dedupe)
        && apply
        && paths.is_empty()
        && config.is_none()
    {
        return Err(
            "--apply requires explicit Cargo target roots or --config with direct target roots; \
             the implicit \".\" project scan is not allowed"
                .to_owned(),
        );
    }
    if matches!(command, CommandKind::Gc | CommandKind::Dedupe) && audit.is_some() && !apply {
        return Err("--audit requires --apply".to_owned());
    }

    Ok(ParseOutcome::Run(Box::new(Args {
        command,
        paths,
        json,
        config,
        apply,
        audit,
        worktree,
        cargo,
        donor,
        reuse_members,
        no_local_reuse,
        inputs,
        hook_root,
        no_slim_debuginfo,
    })))
}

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

fn require_absolute_path(name: &str, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{name} must be an absolute path, got {}",
            path.display()
        ));
    }
    Ok(())
}

fn run(args: Args) -> ExitCode {
    // Ordinary installation is a user-level operation and never loads the
    // scan/mutation config. Refuse on unsupported scheduler targets before any
    // filesystem write.
    if matches!(args.command, CommandKind::Install) {
        return run_install(&args);
    }
    if matches!(args.command, CommandKind::Uninstall) {
        return run_uninstall(&args);
    }
    if matches!(args.command, CommandKind::HookSeed) {
        return run_hook_seed(&args);
    }
    if matches!(args.command, CommandKind::Maintain) {
        return run_maintain(&args);
    }

    // Windows must refuse before Config::load, audit creation, locks, or any
    // other filesystem mutation. The native clone/GC backends stay compiled and
    // testable, but the CLI does not expose apply without audited-handle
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

    // Seed writes a target directly and never loads the scan/mutation config.
    if matches!(args.command, CommandKind::Seed) {
        return run_seed(&args);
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
        CommandKind::Gc => {
            let options = GcOptions {
                apply: args.apply,
                audit,
            };
            let trusted = match (&args.worktree, &args.cargo) {
                (Some(worktree), Some(cargo)) => {
                    let Some(target_root) = args.paths.first().cloned() else {
                        eprintln!(
                            "ferun gc: --worktree/--cargo require exactly one explicit target root"
                        );
                        return ExitCode::from(2);
                    };
                    Some(TrustedGcScope {
                        cargo: cargo.clone(),
                        worktree: worktree.clone(),
                        target_root,
                    })
                }
                _ => None,
            };
            let result = match &trusted {
                Some(scope)
                    if std::env::var_os(crate::gc::ORDINARY_MAINTENANCE_GC).as_deref()
                        == Some(std::ffi::OsStr::new("1")) =>
                {
                    crate::gc::run_trusted_ordinary(&resolved, &config, &options, scope)
                }
                Some(scope) => crate::gc::run_trusted(&resolved, &config, &options, scope),
                None => crate::gc::run(&resolved, &config, &options),
            };
            match result {
                Ok(report) => report,
                Err(error) => {
                    report_error("gc", &error);
                    return ExitCode::from(1);
                }
            }
        }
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
        CommandKind::Seed => unreachable!("seed is dispatched before config loading"),
        CommandKind::Install
        | CommandKind::Uninstall
        | CommandKind::HookSeed
        | CommandKind::Maintain => {
            unreachable!("install commands are dispatched before config loading")
        }
    };

    emit_report(&report, args.json)
}

#[cfg(target_os = "macos")]
fn run_seed(args: &Args) -> ExitCode {
    let (Some(donor), Some(cargo)) = (args.donor.clone(), args.cargo.clone()) else {
        eprintln!("ferun seed: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    let Some(destination) = args.paths.first() else {
        eprintln!("ferun seed: missing destination worktree");
        return ExitCode::from(2);
    };
    let options = crate::seed::entry::SeedOptions {
        destination_worktree: destination.clone(),
        donor_worktree: donor,
        cargo,
        local_reuse: args.reuse_members && !args.no_local_reuse,
    };
    match crate::seed::entry::run_seed_command(&options) {
        Ok(report) => {
            let complete = report.complete;
            if !complete {
                let reason = report.reason.unwrap_or("seed was not published");
                eprintln!(
                    "ferun seed: refusing to publish: {reason}; no staging or target state was \
                     created"
                );
            }
            // A seed always reports one JSON object, including a structured
            // zero-admission refusal. `--json` is accepted only so the flag
            // surface stays consistent.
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

#[cfg(not(target_os = "macos"))]
fn run_seed(args: &Args) -> ExitCode {
    // The parser already validated the seed bindings. Touch the seed-only
    // fields here so a non-macOS build keeps the complete CLI surface without
    // dead-code warnings, while this refusal still inspects and writes nothing.
    let _ = (&args.donor, args.reuse_members, args.no_local_reuse);
    // Seed requires one native whole-directory APFS clone. Other platforms
    // have no reviewed directory-clone backend, so refuse before inspecting a
    // destination, running Cargo, creating staging, or writing any path.
    eprintln!(
        "ferun seed: unsupported platform: the whole-target seed requires macOS APFS native \
         directory clone support; this build made no filesystem change"
    );
    ExitCode::from(2)
}

fn run_install(args: &Args) -> ExitCode {
    let Some(inputs) = args.inputs.clone() else {
        eprintln!("ferun install: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    let Some(hook_root) = args.hook_root.clone() else {
        eprintln!("ferun install: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    let Some(cargo) = args.cargo.clone() else {
        eprintln!("ferun install: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    let options = match install_options(
        inputs,
        hook_root,
        cargo,
        args.no_local_reuse || !args.reuse_members,
        args.no_slim_debuginfo,
    ) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("ferun install: {message}");
            return ExitCode::from(2);
        }
    };
    match crate::install::install(&options) {
        Ok(report) => {
            if args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(error) => {
                        eprintln!("ferun install: cannot serialize report: {error}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "ferun install: {} hook, {} profile, {} scheduler entry",
                    if report.changed {
                        "created"
                    } else {
                        "verified"
                    },
                    if report.profile.is_some() {
                        "slim-debuginfo"
                    } else {
                        "unchanged"
                    },
                    if report.scheduler.registered {
                        "hourly"
                    } else {
                        "unregistered"
                    }
                );
                println!("maintenance argv: {}", quote_argv(&report.argv));
                println!("git hook: {}", report.hook.hook_path.display());
                for file in &report.scheduler.files {
                    println!("scheduler definition: {}", file.display());
                }
                if let Some(note) = report.maintenance_note {
                    eprintln!("ferun install: {note}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ferun install: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_uninstall(args: &Args) -> ExitCode {
    let options = match uninstall_options() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("ferun uninstall: {message}");
            return ExitCode::from(2);
        }
    };
    match crate::install::uninstall(&options) {
        Ok(report) => match uninstall_stdout(&report, args.json) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ferun uninstall: cannot serialize report: {error}");
                ExitCode::from(1)
            }
        },
        Err(error) => {
            eprintln!("ferun uninstall: {error}");
            ExitCode::from(1)
        }
    }
}

fn uninstall_stdout(
    report: &crate::install::UninstallReport,
    json: bool,
) -> Result<String, serde_json::Error> {
    if json {
        return serde_json::to_string_pretty(report);
    }
    let mut text = if report.removed {
        "ferun uninstall: removed owned install artifacts".to_owned()
    } else {
        "ferun uninstall: no install receipt; nothing to remove".to_owned()
    };
    if report.removed
        && let Some(hook) = &report.hook_path
    {
        text.push_str(&format!("\ngit hook: {}", hook.display()));
    }
    if !report.launchd_untouched.is_empty() {
        text.push_str("\nlaunchd definitions left untouched:");
        for orphan in &report.launchd_untouched {
            text.push_str(&format!("\n  {}: {}", orphan.path.display(), orphan.status));
        }
    }
    Ok(text)
}

fn run_hook_seed(args: &Args) -> ExitCode {
    let (Some(inputs), Some(worktree)) = (args.inputs.as_deref(), args.worktree.as_deref()) else {
        eprintln!("ferun hook-seed: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    match crate::install::run_hook_seed(
        inputs,
        worktree,
        args.cargo.as_deref(),
        !args.reuse_members,
    ) {
        Ok(report) => {
            if args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(error) => eprintln!("ferun hook-seed: cannot serialize report: {error}"),
                }
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            // The hook is strictly best effort: a helper/input failure never
            // turns a successful Git checkout into a failed one.
            eprintln!("ferun hook-seed: {message}");
            ExitCode::SUCCESS
        }
    }
}

fn run_maintain(args: &Args) -> ExitCode {
    let Some(inputs) = args.inputs.as_deref() else {
        eprintln!("ferun maintain: internal arguments are incomplete");
        return ExitCode::from(2);
    };
    // The scheduled contract has no --json flag. On macOS its ordinary path
    // keeps both streams to one compact summary and publishes the complete
    // report privately. An explicit manual `--json` keeps the complete report
    // on stdout, and Linux keeps its existing full-stdout behavior.
    #[cfg(target_os = "macos")]
    if !args.json {
        return run_maintain_default(inputs);
    }
    // The scheduled contract has no --json flag; maintenance always emits its
    // single versioned JSON object on stdout. --json is accepted for surface
    // consistency and never changes the output.
    match crate::install::run_maintenance(inputs) {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ferun maintain: cannot serialize report: {error}");
                ExitCode::from(1)
            }
        },
        Err(error) => {
            eprintln!("ferun maintain: {error}");
            ExitCode::from(1)
        }
    }
}

/// Default macOS maintain output: one compact summary on stdout, complete report
/// in the private report directory, one failure summary on stderr.
#[cfg(target_os = "macos")]
fn run_maintain_default(inputs: &std::path::Path) -> ExitCode {
    use crate::install::MaintenanceError;
    let home = match home_directory() {
        Ok(home) => home,
        Err(message) => {
            let error = MaintenanceError::Reports { message };
            eprintln!("{}", crate::install::failure_summary_line(&error));
            return ExitCode::from(1);
        }
    };
    match crate::install::run_maintenance_with_report(inputs, &home) {
        Ok(published) => match crate::install::maintenance_summary_line(&published) {
            Ok(summary) => {
                println!("{summary}");
                if published.report.has_refusals() {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(error) => {
                eprintln!("{}", crate::install::failure_summary_line(&error));
                ExitCode::from(1)
            }
        },
        Err(error) => {
            eprintln!("{}", crate::install::failure_summary_line(&error));
            ExitCode::from(1)
        }
    }
}

fn install_options(
    inputs: PathBuf,
    hook_root: PathBuf,
    cargo: PathBuf,
    no_local_reuse: bool,
    no_slim_debuginfo: bool,
) -> Result<crate::install::InstallOptions, String> {
    let home = home_directory()?;
    let cargo_home = cargo_home_directory(&home)?;
    let state_dir = state_directory(&home)?;
    let ferun_executable = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the running ferun executable: {error}"))?;
    let ferun_executable = fs::canonicalize(&ferun_executable)
        .map_err(|error| format!("cannot canonicalize ferun executable: {error}"))?;
    Ok(crate::install::InstallOptions {
        ferun_executable,
        inputs,
        hook_root,
        cargo,
        no_local_reuse,
        no_slim_debuginfo,
        home,
        cargo_home,
        state_dir,
        git_executable: resolve_git()?,
        platform: crate::install::Platform::host(),
        git_config_global: None,
        git_config_no_system: false,
    })
}

fn uninstall_options() -> Result<crate::install::UninstallOptions, String> {
    let home = home_directory()?;
    Ok(crate::install::UninstallOptions {
        home: home.clone(),
        cargo_home: cargo_home_directory(&home)?,
        state_dir: state_directory(&home)?,
        git_executable: resolve_git()?,
        git_config_global: None,
        git_config_no_system: false,
    })
}

fn home_directory() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let value = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let value = std::env::var_os("HOME");
    let path = value.ok_or_else(|| "cannot resolve the user home directory".to_owned())?;
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(format!(
            "user home must be absolute, got {}",
            path.display()
        ));
    }
    Ok(path)
}

fn cargo_home_directory(home: &Path) -> Result<PathBuf, String> {
    let path = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".cargo"));
    if !path.is_absolute() {
        return Err(format!(
            "CARGO_HOME must be absolute, got {}",
            path.display()
        ));
    }
    Ok(path)
}

fn state_directory(home: &Path) -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    let root = home.join("Library").join("Application Support");
    #[cfg(target_os = "linux")]
    let root = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".local").join("state"));
    #[cfg(windows)]
    let root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join("AppData").join("Local"));
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let root = home.join(".local").join("state");
    Ok(root.join("ferun"))
}

fn resolve_git() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join("git");
            if candidate.is_file() {
                return std::path::absolute(&candidate)
                    .map_err(|error| format!("cannot resolve {}: {error}", candidate.display()));
            }
            #[cfg(windows)]
            {
                let candidate = directory.join("git.exe");
                if candidate.is_file() {
                    return std::path::absolute(&candidate).map_err(|error| {
                        format!("cannot resolve {}: {error}", candidate.display())
                    });
                }
            }
        }
    }
    Err("cannot find git on PATH".to_owned())
}

fn quote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|value| {
            if value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "/._-".contains(character))
            {
                value.clone()
            } else {
                format!("'{}'", value.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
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
        CommandKind::Seed => "seed",
        CommandKind::Dedupe => "dedupe",
        CommandKind::Install => "install",
        CommandKind::Uninstall => "uninstall",
        CommandKind::HookSeed => "hook-seed",
        CommandKind::Maintain => "maintain",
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

    #[test]
    fn case_e_uninstall_stdout_is_json_only_or_human_untouched_status() {
        use crate::install::{UNINSTALL_SCHEMA, UninstallReport, UntouchedLaunchdDefinition};

        let report = UninstallReport {
            schema: UNINSTALL_SCHEMA,
            action: "uninstall",
            removed: true,
            recovered_pending: false,
            receipt: "install-receipt.json".into(),
            argv: None,
            hook_path: None,
            hook_sha256: None,
            scheduler: None,
            profile_path: None,
            launchd_untouched: vec![UntouchedLaunchdDefinition {
                path: "other.plist".into(),
                status: "launchctl print exited Some(0)".into(),
            }],
        };
        let json: serde_json::Value =
            serde_json::from_str(&uninstall_stdout(&report, true).unwrap())
                .expect("all stdout must be one JSON value");
        assert_eq!(json["schema"], "ferun.uninstall/v1");
        assert_eq!(
            json["launchd_untouched"],
            serde_json::json!([{"path": "other.plist", "status": "launchctl print exited Some(0)"}]),
        );
        let human = uninstall_stdout(&report, false).unwrap();
        assert_eq!(
            human.lines().skip(1).collect::<Vec<_>>(),
            [
                "launchd definitions left untouched:",
                "  other.plist: launchctl print exited Some(0)",
            ]
        );
    }

    fn parse_args(values: &[&str]) -> Result<ParseOutcome, String> {
        parse(values.iter().map(OsString::from))
    }

    /// An absolute fixture argument native to the test host. The parser only
    /// accepts native paths, so Unix-style literals must not stand in for
    /// Windows fixtures.
    fn native_absolute(name: &str) -> String {
        std::env::temp_dir()
            .join(name)
            .to_str()
            .expect("test fixture path is valid UTF-8")
            .to_owned()
    }

    fn run_args(
        command: CommandKind,
        paths: Vec<PathBuf>,
        config: Option<PathBuf>,
        apply: bool,
        audit: Option<PathBuf>,
    ) -> Args {
        Args {
            command,
            paths,
            json: true,
            config,
            apply,
            audit,
            worktree: None,
            cargo: None,
            donor: None,
            reuse_members: false,
            no_local_reuse: false,
            inputs: None,
            hook_root: None,
            no_slim_debuginfo: false,
        }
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

    #[test]
    fn help_describes_the_ordinary_seed_and_trusted_gc_surface() {
        assert!(USAGE.contains("seed DEST"), "{USAGE}");
        assert!(USAGE.contains("--donor"), "{USAGE}");
        assert!(USAGE.contains("--reuse-members"), "{USAGE}");
        assert!(USAGE.contains("--no-local-reuse"), "{USAGE}");
        assert!(USAGE.contains("--worktree"), "{USAGE}");
        assert!(USAGE.contains("--cargo"), "{USAGE}");
        assert!(USAGE.contains("macOS APFS only"), "{USAGE}");
        for removed in [
            "--trial-root",
            "--trial-worktree",
            "--trial-cargo",
            "FERUN_HOSTED_TRIAL",
            "hosted trial",
        ] {
            assert!(
                !USAGE.contains(removed),
                "help still mentions {removed}:\n{USAGE}"
            );
        }
    }

    #[test]
    fn parses_ordinary_seed_surface() {
        let destination = native_absolute("destination");
        let donor = native_absolute("donor");
        let cargo = native_absolute("cargo");
        let ParseOutcome::Run(args) =
            parse_args(&["seed", &destination, "--donor", &donor, "--cargo", &cargo]).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Seed);
        assert_eq!(args.paths, vec![PathBuf::from(&destination)]);
        assert_eq!(args.donor, Some(PathBuf::from(&donor)));
        assert_eq!(args.cargo, Some(PathBuf::from(&cargo)));
        assert!(!args.reuse_members, "member reuse must default off");
        assert!(!args.no_local_reuse);

        let donor_equals = format!("--donor={donor}");
        let cargo_equals = format!("--cargo={cargo}");
        let ParseOutcome::Run(args) = parse_args(&[
            "seed",
            &destination,
            &donor_equals,
            &cargo_equals,
            "--no-local-reuse",
            "--json",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.paths, vec![PathBuf::from(&destination)]);
        assert_eq!(args.donor, Some(PathBuf::from(&donor)));
        assert_eq!(args.cargo, Some(PathBuf::from(&cargo)));
        assert!(args.no_local_reuse);
        assert!(!args.reuse_members);
        assert!(args.json);

        let ParseOutcome::Run(args) = parse_args(&[
            "seed",
            &destination,
            &donor_equals,
            &cargo_equals,
            "--reuse-members",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert!(args.reuse_members);
        assert!(!args.no_local_reuse);
    }

    #[test]
    fn parses_maintain_surface_and_help() {
        let inputs = native_absolute("inputs.json");
        let positional = native_absolute("path");
        let cargo = native_absolute("cargo");
        let ParseOutcome::Run(args) =
            parse_args(&["maintain", "--inputs", &inputs, "--json"]).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Maintain);
        assert_eq!(args.inputs, Some(PathBuf::from(&inputs)));
        assert!(args.json);

        assert!(parse_args(&["maintain"]).is_err());
        assert!(parse_args(&["maintain", &positional, "--inputs", &inputs]).is_err());
        assert!(parse_args(&["maintain", "--inputs", "relative.json"]).is_err());
        assert!(parse_args(&["maintain", "--inputs", &inputs, "--apply"]).is_err());
        assert!(parse_args(&["maintain", "--inputs", &inputs, "--cargo", &cargo]).is_err());
        assert!(USAGE.contains("ferun maintain --inputs FILE"), "{USAGE}");
        assert!(
            USAGE.contains("maintain Run one explicit GC plus dedupe"),
            "{USAGE}"
        );
    }

    #[test]
    fn parses_gc_trusted_producer_surface() {
        let target = native_absolute("worktree/target");
        let worktree = native_absolute("worktree");
        let cargo = native_absolute("cargo");
        let ParseOutcome::Run(args) = parse_args(&[
            "gc",
            &target,
            "--worktree",
            &worktree,
            "--cargo",
            &cargo,
            "--apply",
            "--audit",
            "a.jsonl",
            "--json",
            "--config",
            "c.toml",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Gc);
        assert_eq!(args.paths, vec![PathBuf::from(&target)]);
        assert_eq!(args.worktree, Some(PathBuf::from(&worktree)));
        assert_eq!(args.cargo, Some(PathBuf::from(&cargo)));
        assert!(args.apply);
        assert_eq!(args.audit, Some(PathBuf::from("a.jsonl")));
        assert_eq!(args.config, Some(PathBuf::from("c.toml")));
    }

    #[test]
    fn rejects_mixed_or_partial_bindings() {
        let seed_missing_donor = parse_args(&["seed", "/dst", "--cargo", "/cargo"]).unwrap_err();
        assert!(
            seed_missing_donor.contains("--donor"),
            "{seed_missing_donor}"
        );
        let seed_missing_cargo = parse_args(&["seed", "/dst", "--donor", "/donor"]).unwrap_err();
        assert!(
            seed_missing_cargo.contains("--cargo"),
            "{seed_missing_cargo}"
        );
        assert!(
            parse_args(&[
                "seed", "/dst", "/other", "--donor", "/donor", "--cargo", "/cargo"
            ])
            .is_err()
        );
        assert!(parse_args(&["seed", "--donor", "/donor", "--cargo", "/cargo"]).is_err());
        assert!(
            parse_args(&[
                "seed", "/dst", "--donor", "/donor", "--cargo", "/cargo", "--apply"
            ])
            .is_err()
        );
        assert!(
            parse_args(&[
                "seed", "/dst", "--donor", "/donor", "--cargo", "/cargo", "--audit", "a.jsonl"
            ])
            .is_err()
        );
        assert!(
            parse_args(&[
                "seed", "/dst", "--donor", "/donor", "--cargo", "/cargo", "--config", "c.toml"
            ])
            .is_err()
        );
        assert!(
            parse_args(&[
                "seed",
                "/dst",
                "--donor",
                "/donor",
                "--cargo",
                "/cargo",
                "--worktree",
                "/wt"
            ])
            .is_err(),
            "seed must not accept a gc worktree binding"
        );
        assert!(
            parse_args(&[
                "seed",
                "/dst",
                "--donor",
                "/donor",
                "--cargo",
                "cargo",
                "--no-local-reuse"
            ])
            .is_err(),
            "--cargo must be absolute"
        );
        assert!(parse_args(&["seed", "/dst", "--no-local-reuse=1"]).is_err());
        let cargo = native_absolute("cargo");
        assert!(
            parse_args(&[
                "seed",
                "/dst",
                "--donor",
                "/donor",
                "--cargo",
                &cargo,
                "--reuse-members"
            ])
            .is_ok(),
            "--reuse-members is the explicit member-reuse opt-in"
        );
        assert!(
            parse_args(&[
                "seed",
                "/dst",
                "--donor",
                "/donor",
                "--cargo",
                &cargo,
                "--reuse-members",
                "--no-local-reuse"
            ])
            .is_err(),
            "the two member-reuse choices conflict"
        );

        assert!(parse_args(&["gc", "target", "--donor", "/donor"]).is_err());
        assert!(parse_args(&["gc", "target", "--no-local-reuse"]).is_err());
        assert!(parse_args(&["gc", "target", "--worktree", "/wt"]).is_err());
        assert!(parse_args(&["gc", "target", "--cargo", "/cargo"]).is_err());
        assert!(
            parse_args(&["gc", "target", "--worktree", "/wt", "--cargo", "/cargo"]).is_err(),
            "the trusted producer binding is apply-only"
        );
        assert!(
            parse_args(&[
                "gc",
                "target",
                "other",
                "--worktree",
                "/wt",
                "--cargo",
                "/cargo",
                "--apply"
            ])
            .is_err(),
            "the trusted producer binding requires exactly one target"
        );
        assert!(
            parse_args(&[
                "gc",
                "target",
                "--worktree",
                "wt",
                "--cargo",
                "/cargo",
                "--apply"
            ])
            .is_err(),
            "--worktree must be absolute"
        );

        assert!(parse_args(&["dedupe", "target", "--worktree", "/wt"]).is_err());
        assert!(parse_args(&["dedupe", "target", "--cargo", "/cargo"]).is_err());
        assert!(parse_args(&["du", "target", "--donor", "/donor"]).is_err());

        for removed in ["--trial-root", "--trial-worktree", "--trial-cargo"] {
            let error = parse_args(&["seed", "/dst", removed, "/x"]).unwrap_err();
            assert!(error.contains("unknown option"), "{removed}: {error}");
        }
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
        let args = run_args(
            CommandKind::Gc,
            Vec::new(),
            Some(config_path.clone()),
            true,
            Some(dir.path().join("audit.jsonl")),
        );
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
        let args = run_args(
            CommandKind::Gc,
            vec![project],
            None,
            true,
            Some(audit.clone()),
        );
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
    fn parses_ordinary_install_and_uninstall_surface() {
        let inputs = native_absolute("state/inputs.json");
        let hook_root = native_absolute("state/hooks");
        let cargo = native_absolute("bin/cargo");
        let ParseOutcome::Run(args) = parse_args(&[
            "install",
            "--inputs",
            &inputs,
            "--hook-root",
            &hook_root,
            "--cargo",
            &cargo,
            "--reuse-members",
            "--no-slim-debuginfo",
            "--json",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Install);
        assert_eq!(args.inputs, Some(PathBuf::from(&inputs)));
        assert_eq!(args.hook_root, Some(PathBuf::from(&hook_root)));
        assert_eq!(args.cargo, Some(PathBuf::from(&cargo)));
        assert!(args.reuse_members);
        assert!(!args.no_local_reuse);
        assert!(args.no_slim_debuginfo);
        assert!(args.json);

        let ParseOutcome::Run(args) = parse_args(&[
            "install",
            "--inputs",
            &inputs,
            "--hook-root",
            &hook_root,
            "--cargo",
            &cargo,
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert!(!args.reuse_members, "install must default member reuse off");
        assert!(!args.no_local_reuse);

        let ParseOutcome::Run(args) = parse_args(&["uninstall", "--json"]).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::Uninstall);
        assert!(args.json);
        assert!(parse_args(&["uninstall", "--cargo", &cargo]).is_err());
        assert!(parse_args(&["uninstall", "target"]).is_err());

        let worktree = native_absolute("repo/wt");
        let ParseOutcome::Run(args) =
            parse_args(&["hook-seed", "--inputs", &inputs, "--worktree", &worktree]).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::HookSeed);
        assert_eq!(args.inputs, Some(PathBuf::from(&inputs)));
        assert_eq!(args.worktree, Some(PathBuf::from(&worktree)));
        assert!(
            !args.reuse_members,
            "an old wrapper without a member flag must stay cold"
        );

        let ParseOutcome::Run(args) = parse_args(&[
            "hook-seed",
            "--inputs",
            &inputs,
            "--worktree",
            &worktree,
            "--reuse-members",
        ])
        .unwrap() else {
            panic!("expected run");
        };
        assert_eq!(args.command, CommandKind::HookSeed);
        assert_eq!(args.inputs, Some(PathBuf::from(&inputs)));
        assert_eq!(args.worktree, Some(PathBuf::from(&worktree)));
        assert!(args.reuse_members);
    }

    #[test]
    fn install_requires_explicit_absolute_inputs_hook_root_and_cargo() {
        for argv in [
            vec!["install", "--cargo", "/bin/cargo", "--hook-root", "/h"],
            vec!["install", "--cargo", "/bin/cargo", "--inputs", "/i"],
            vec!["install", "--inputs", "/i", "--hook-root", "/h"],
            vec![
                "install",
                "--inputs",
                "i",
                "--hook-root",
                "/h",
                "--cargo",
                "/bin/cargo",
            ],
        ] {
            assert!(parse_args(&argv).is_err(), "{argv:?} should be refused");
        }
        for flag in ["--no-slim-debuginfo=false", "--no-slim-debuginfo=1"] {
            assert!(
                parse_args(&[
                    "install",
                    "--inputs",
                    "/i",
                    "--hook-root",
                    "/h",
                    "--cargo",
                    "/bin/cargo",
                    flag,
                ])
                .is_err()
            );
        }
    }

    #[test]
    fn help_describes_install_contract() {
        assert!(USAGE.contains("ferun install --inputs"), "{USAGE}");
        assert!(USAGE.contains("ferun uninstall"), "{USAGE}");
        assert!(USAGE.contains("--hook-root"), "{USAGE}");
        assert!(USAGE.contains("--no-slim-debuginfo"), "{USAGE}");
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
