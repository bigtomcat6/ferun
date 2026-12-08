//! Default Linux user systemd backend.
//!
//! This module is compiled on Linux (and on macOS only for its unit tests). It
//! never guesses a unit path:
//! the exact definition directory must appear in the live manager's `UnitPath`.
//! Service, timer, and the `timers.target.wants` enable link are
//! unique to the receipt nonce and only the exact owned identities are ever
//! activated, stopped, or removed. Any ambiguity fails closed before mutation
//! so the installer retains its pending receipt.

use super::*;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const SYSTEMCTL: &str = "systemctl";

pub(super) fn preflight_environment() -> Result<(), SchedulerError> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid != unsafe { libc::getuid() } {
        return Err(SchedulerError(
            "the validated systemd backend requires a non-elevated user".to_owned(),
        ));
    }
    Ok(())
}

/// Exact receipt-owned unit set derived from the rendered files.
struct UnitSet {
    definition_dir: PathBuf,
    service_name: String,
    timer_name: String,
    service_path: PathBuf,
    timer_path: PathBuf,
    service_contents: Vec<u8>,
    timer_contents: Vec<u8>,
    link_path: PathBuf,
    link_target: PathBuf,
}

impl UnitSet {
    fn from_files(files: &[SchedulerFile]) -> Result<Self, SchedulerError> {
        let [service, timer] = files else {
            return Err(SchedulerError(
                "the validated systemd backend requires exactly one owned service and timer"
                    .to_owned(),
            ));
        };
        let nonce = service.launchd_nonce();
        if nonce.is_empty() || timer.launchd_nonce() != nonce {
            return Err(SchedulerError(
                "systemd service and timer do not share one receipt identity".to_owned(),
            ));
        }
        let (expected_service, expected_timer, link_name) = systemd_unit_names(nonce);
        let service_name = service
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| SchedulerError("systemd service path has no UTF-8 name".to_owned()))?;
        let timer_name = timer
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| SchedulerError("systemd timer path has no UTF-8 name".to_owned()))?;
        if service_name != expected_service || timer_name != expected_timer {
            return Err(SchedulerError(
                "systemd unit names do not match the receipt identity".to_owned(),
            ));
        }
        let definition_dir = service
            .path
            .parent()
            .ok_or_else(|| SchedulerError("systemd service has no parent directory".to_owned()))?
            .to_path_buf();
        if timer.path.parent() != Some(definition_dir.as_path()) {
            return Err(SchedulerError(
                "systemd service and timer must share one definition directory".to_owned(),
            ));
        }
        if !definition_dir.is_absolute() {
            return Err(SchedulerError(
                "the manager-verified systemd unit path must be absolute".to_owned(),
            ));
        }
        for file in files {
            if !file.verify() {
                return Err(SchedulerError(
                    "systemd definition digest does not match the receipt".to_owned(),
                ));
            }
        }
        Ok(Self {
            link_path: definition_dir
                .join(SYSTEMD_WANTS_DIR)
                .join(link_name.clone()),
            link_target: Path::new("..").join(&link_name),
            definition_dir,
            service_name: service_name.to_owned(),
            timer_name: timer_name.to_owned(),
            service_path: service.path.clone(),
            timer_path: timer.path.clone(),
            service_contents: service.contents.clone(),
            timer_contents: timer.contents.clone(),
        })
    }

    fn read_definition(&self, path: &Path, expected: &[u8]) -> Result<(), SchedulerError> {
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            SchedulerError(format!(
                "cannot attest systemd definition {}: {error}",
                path.display()
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SchedulerError(format!(
                "systemd definition {} is not a regular file",
                path.display()
            )));
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(SchedulerError(format!(
                "systemd definition {} is not owned by the invoking user",
                path.display()
            )));
        }
        let bytes = fs::read(path).map_err(|error| {
            SchedulerError(format!(
                "cannot read systemd definition {}: {error}",
                path.display()
            ))
        })?;
        if bytes != expected {
            return Err(SchedulerError(format!(
                "systemd definition {} changed after install",
                path.display()
            )));
        }
        Ok(())
    }

    fn attest_definitions(&self) -> Result<(), SchedulerError> {
        self.read_definition(&self.service_path, &self.service_contents)?;
        self.read_definition(&self.timer_path, &self.timer_contents)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnitShow {
    load_state: String,
    unit_file_state: String,
    fragment_path: Option<PathBuf>,
    drop_in_paths: Vec<PathBuf>,
    need_daemon_reload: Option<bool>,
    active_state: String,
    sub_state: String,
    job: Option<u32>,
}

impl UnitShow {
    fn stopped(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed") && self.job == Some(0)
    }
}

fn run(program: &str, args: &[&str]) -> Result<std::process::Output, SchedulerError> {
    Command::new(program)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|error| {
            SchedulerError(format!("cannot run {program} {}: {error}", args.join(" ")))
        })
}

fn checked(action: &str, output: &std::process::Output) -> Result<(), SchedulerError> {
    if !output.status.success() {
        return Err(SchedulerError(format!(
            "{action} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn show(unit: &str) -> Result<UnitShow, SchedulerError> {
    let output = run(
        SYSTEMCTL,
        &[
            "--user",
            "show",
            unit,
            "--all",
            "--no-pager",
            "-p",
            "LoadState",
            "-p",
            "UnitFileState",
            "-p",
            "FragmentPath",
            "-p",
            "DropInPaths",
            "-p",
            "NeedDaemonReload",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "Job",
        ],
    )?;
    checked(&format!("systemctl --user show {unit}"), &output)?;
    parse_show(&output.stdout)
        .map_err(|message| SchedulerError(format!("cannot parse systemctl show {unit}: {message}")))
}

fn parse_show(bytes: &[u8]) -> Result<UnitShow, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("unexpected line {line:?}"))?;
        if fields.insert(key, value).is_some() {
            return Err(format!("duplicate property {key}"));
        }
    }
    let required = |key: &str| {
        fields
            .get(key)
            .map(|value| (*value).to_owned())
            .ok_or_else(|| {
                format!(
                    "missing property {key}; observed systemctl output:\n{}",
                    text.trim_end()
                )
            })
    };
    let fragment = required("FragmentPath")?;
    let need_daemon_reload = match fields.get("NeedDaemonReload").copied() {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        Some(other) => return Err(format!("invalid NeedDaemonReload {other:?}")),
        None => None,
    };
    Ok(UnitShow {
        load_state: required("LoadState")?,
        unit_file_state: required("UnitFileState")?,
        fragment_path: (!fragment.is_empty()).then(|| PathBuf::from(fragment)),
        drop_in_paths: required("DropInPaths")?
            .split_ascii_whitespace()
            .map(PathBuf::from)
            .collect(),
        need_daemon_reload,
        active_state: required("ActiveState")?,
        sub_state: required("SubState")?,
        job: match fields.get("Job").copied() {
            Some("") => Some(0),
            Some(value) => Some(value.parse::<u32>().map_err(|error| error.to_string())?),
            None => None,
        },
    })
}

fn parse_unit_paths(bytes: &[u8]) -> Result<Vec<PathBuf>, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let text = text.trim();
    let value = text.strip_prefix("UnitPath=").unwrap_or(text);
    if value.is_empty() {
        return Err("manager reported an empty UnitPath".to_owned());
    }
    // systemctl prints a space-separated shell-quoted array. Do not mistake
    // part of a quoted/escaped entry for an exact, separate directory.
    let mut fields = Vec::new();
    let mut start = 0;
    let mut quoted = None;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quoted != Some('\'') {
            escaped = true;
        } else if quoted == Some(ch) {
            quoted = None;
        } else if quoted.is_none() {
            if matches!(ch, '\'' | '"') {
                quoted = Some(ch);
            } else if ch.is_ascii_whitespace() {
                fields.push(&value[start..index]);
                start = index + 1;
            }
        }
    }
    if quoted.is_some() || escaped {
        return Err(format!(
            "manager reported malformed UnitPath quoting; observed value: {value:?}"
        ));
    }
    fields.push(&value[start..]);
    Ok(fields
        .into_iter()
        .filter(|field| field.starts_with('/') && !field.contains(['\\', '\'', '"']))
        .map(PathBuf::from)
        .collect())
}

fn manager_unit_paths() -> Result<Vec<PathBuf>, SchedulerError> {
    // Ask the running user manager, not the client-side systemd-analyze view
    // and not the invoking shell's HOME. The manager's own UnitPath is the
    // authority for whether these bytes can be loaded.
    let output = run(
        SYSTEMCTL,
        &["--user", "show", "--no-pager", "-p", "UnitPath", "--value"],
    )?;
    checked("systemctl --user show -p UnitPath", &output)?;
    parse_unit_paths(&output.stdout)
        .map_err(|message| SchedulerError(format!("cannot parse live systemd UnitPath: {message}")))
}

fn validate_persistent_unit_path(definition_dir: &Path) -> Result<(), SchedulerError> {
    if definition_dir.starts_with("/run/") {
        return Err(SchedulerError(
            "the receipt systemd unit path is runtime-only; a persistent XDG UnitPath is required"
                .to_owned(),
        ));
    }
    let mut existing = definition_dir;
    let metadata = loop {
        match fs::symlink_metadata(existing) {
            Ok(metadata) => break metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                existing = existing.parent().ok_or_else(|| {
                    SchedulerError(format!(
                        "cannot resolve an owner for systemd unit path {}",
                        definition_dir.display()
                    ))
                })?;
            }
            Err(error) => {
                return Err(SchedulerError(format!(
                    "cannot inspect systemd unit path {}: {error}",
                    existing.display()
                )));
            }
        }
    };
    let resolved = crate::install::inputs::trusted_directory(existing).map_err(|error| {
        SchedulerError(format!(
            "systemd unit path {} is not in a persistent owned directory: {error}",
            definition_dir.display()
        ))
    })?;
    if resolved != existing || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(SchedulerError(format!(
            "systemd unit path {} is aliased or not owned by the invoking user",
            definition_dir.display()
        )));
    }
    if existing == definition_dir && !metadata.is_dir() {
        return Err(SchedulerError(format!(
            "systemd unit path {} is not a directory",
            definition_dir.display()
        )));
    }
    Ok(())
}

fn verify_unit_path(definition_dir: &Path) -> Result<(), SchedulerError> {
    let paths = manager_unit_paths()?;
    if !paths.iter().any(|path| path == definition_dir) {
        return Err(SchedulerError(format!(
            "the running systemd user manager did not report the receipt unit path {}; refusing to guess",
            definition_dir.display()
        )));
    }
    validate_persistent_unit_path(definition_dir)
}

fn reject_conflicts(units: &UnitSet) -> Result<(), SchedulerError> {
    for (name, path) in [
        (&units.service_name, &units.service_path),
        (&units.timer_name, &units.timer_path),
    ] {
        let state = show(name)?;
        let unexpected_state = !state.unit_file_state.is_empty()
            && !matches!(state.unit_file_state.as_str(), "not-found");
        if state.load_state != "not-found"
            || unexpected_state
            || state.fragment_path.is_some()
            || !state.drop_in_paths.is_empty()
        {
            return Err(SchedulerError(format!(
                "systemd unit {name} is already present, masked, or has DropInPaths; refusing to \
                 adopt or activate {}",
                path.display()
            )));
        }
    }
    if fs::symlink_metadata(&units.link_path).is_ok() {
        return Err(SchedulerError(format!(
            "systemd enable link {} already exists; refusing to adopt it",
            units.link_path.display()
        )));
    }
    if let Some(parent) = units.link_path.parent()
        && let Ok(metadata) = fs::symlink_metadata(parent)
    {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SchedulerError(format!(
                "systemd wants directory {} is not a real directory",
                parent.display()
            )));
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(SchedulerError(format!(
                "systemd wants directory {} is not owned by the invoking user",
                parent.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn preflight_files(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    let units = UnitSet::from_files(files)?;
    verify_unit_path(&units.definition_dir)?;
    reject_conflicts(&units)
}

fn ensure_wants_dir(path: &Path) -> Result<(), SchedulerError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(SchedulerError(format!(
                    "systemd wants path {} is not a real directory",
                    path.display()
                )));
            }
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
                return Err(SchedulerError(format!(
                    "systemd wants directory {} is not exclusively writable by the invoking user",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|error| {
                SchedulerError(format!(
                    "cannot create systemd wants directory {}: {error}",
                    path.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|error| {
                    SchedulerError(format!(
                        "cannot set systemd wants directory mode {}: {error}",
                        path.display()
                    ))
                })?;
            }
            Ok(())
        }
        Err(error) => Err(SchedulerError(format!(
            "cannot inspect systemd wants directory {}: {error}",
            path.display()
        ))),
    }
}

fn inspect_link(path: &Path, expected_target: &Path) -> Result<SchedulerLink, SchedulerError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        SchedulerError(format!(
            "cannot inspect systemd enable link {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_symlink() {
        return Err(SchedulerError(format!(
            "{} is not the owned systemd enable symlink",
            path.display()
        )));
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(SchedulerError(format!(
            "systemd enable link {} is not owned by the invoking user",
            path.display()
        )));
    }
    let target = fs::read_link(path).map_err(|error| {
        SchedulerError(format!(
            "cannot read systemd enable link {}: {error}",
            path.display()
        ))
    })?;
    if target != expected_target {
        return Err(SchedulerError(format!(
            "systemd enable link {} points at {}, not the receipt-owned target {}",
            path.display(),
            target.display(),
            expected_target.display()
        )));
    }
    Ok(SchedulerLink {
        path: path.to_path_buf(),
        target,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn daemon_reload() -> Result<(), SchedulerError> {
    let output = run(SYSTEMCTL, &["--user", "daemon-reload"])?;
    checked("systemctl --user daemon-reload", &output)
}

fn verify_loaded(units: &UnitSet) -> Result<(), SchedulerError> {
    for (name, path, contents) in [
        (
            &units.service_name,
            &units.service_path,
            &units.service_contents,
        ),
        (&units.timer_name, &units.timer_path, &units.timer_contents),
    ] {
        let state = show(name)?;
        if !state_allows_stop(&state, path, name)? {
            return Err(SchedulerError(format!("systemd unit {name} is not loaded")));
        }
        units.read_definition(path, contents)?;
    }
    Ok(())
}

fn verify_timer_active(units: &UnitSet) -> Result<(), SchedulerError> {
    let state = show(&units.timer_name)?;
    if state.active_state != "active" {
        return Err(SchedulerError(format!(
            "systemd timer {} is not active after registration (state={}, sub={})",
            units.timer_name, state.active_state, state.sub_state
        )));
    }
    Ok(())
}

fn failed_registration(
    units: &UnitSet,
    link: SchedulerLink,
    error: SchedulerError,
) -> (
    Result<Vec<SchedulerLink>, SchedulerError>,
    RegistrationState,
) {
    match unregister_owned(units, &[link], false) {
        Ok(()) => (Err(error), RegistrationState::Cleaned),
        Err(cleanup) => (
            Err(SchedulerError(format!("{error}; {cleanup}"))),
            RegistrationState::Ambiguous,
        ),
    }
}

fn publish_enable_link(units: &UnitSet, wants_dir: &Path) -> Result<SchedulerLink, SchedulerError> {
    // Record the symlink inode before publishing to the contested path. On
    // Linux hard_link links the symlink itself and fails if the name exists.
    let stage = wants_dir.join(format!(".{}.ferun-stage", units.timer_name));
    let result = (|| -> io::Result<SchedulerLink> {
        fs::DirBuilder::new().mode(0o700).create(&stage)?;
        let staged = stage.join("link");
        let publish = (|| {
            std::os::unix::fs::symlink(&units.link_target, &staged)?;
            let mut link = inspect_link(&staged, &units.link_target).map_err(io::Error::other)?;
            link.path = units.link_path.clone();
            fs::hard_link(&staged, &link.path)?;
            Ok(link)
        })();
        remove_if_present(&staged)?;
        fs::remove_dir(&stage)?;
        publish
    })();
    result.map_err(|error| {
        SchedulerError(format!(
            "cannot publish exact systemd enable link {}: {error}",
            units.link_path.display()
        ))
    })
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) fn register(
    files: &[SchedulerFile],
) -> (
    Result<Vec<SchedulerLink>, SchedulerError>,
    RegistrationState,
) {
    let units = match UnitSet::from_files(files) {
        Ok(units) => units,
        Err(error) => return (Err(error), RegistrationState::NotOwned),
    };
    if let Err(error) = verify_unit_path(&units.definition_dir) {
        return (Err(error), RegistrationState::Ambiguous);
    }
    if let Err(error) = units.attest_definitions() {
        return (Err(error), RegistrationState::Ambiguous);
    }
    if fs::symlink_metadata(&units.link_path).is_ok() {
        return (
            Err(SchedulerError(format!(
                "systemd enable link {} appeared before activation; refusing to adopt it",
                units.link_path.display()
            ))),
            RegistrationState::Ambiguous,
        );
    }
    let Some(wants_dir) = units.link_path.parent() else {
        return (
            Err(SchedulerError(
                "systemd enable link has no parent directory".to_owned(),
            )),
            RegistrationState::NotOwned,
        );
    };
    if let Err(error) = ensure_wants_dir(wants_dir) {
        return (Err(error), RegistrationState::Ambiguous);
    }
    let link = match publish_enable_link(&units, wants_dir) {
        Ok(link) => link,
        Err(error) => return (Err(error), RegistrationState::Ambiguous),
    };

    let result = (|| -> Result<(), SchedulerError> {
        daemon_reload()?;
        verify_loaded(&units)?;
        verify_receipt_link(&units, std::slice::from_ref(&link), false)?;
        let output = run(SYSTEMCTL, &["--user", "start", &units.timer_name])?;
        checked(
            &format!("systemctl --user start {}", units.timer_name),
            &output,
        )?;
        verify_timer_active(&units)?;
        verify_receipt_link(&units, std::slice::from_ref(&link), false)?;
        Ok(())
    })();
    match result {
        Ok(()) => (Ok(vec![link]), RegistrationState::Attempted),
        Err(error) => failed_registration(&units, link, error),
    }
}

fn verify_receipt_link(
    units: &UnitSet,
    links: &[SchedulerLink],
    allow_missing: bool,
) -> Result<Option<SchedulerLink>, SchedulerError> {
    let parent = units.link_path.parent().expect("enable link has a parent");
    match fs::symlink_metadata(parent) {
        Ok(metadata)
            if metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound && allow_missing => return Ok(None),
        _ => {
            return Err(SchedulerError(format!(
                "cannot attest owned systemd wants directory {}",
                parent.display()
            )));
        }
    }
    match fs::symlink_metadata(&units.link_path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound && allow_missing => return Ok(None),
        Err(error) => {
            return Err(SchedulerError(format!(
                "cannot attest systemd enable link {}: {error}",
                units.link_path.display()
            )));
        }
    }
    let actual = inspect_link(&units.link_path, &units.link_target)?;
    if links.is_empty() {
        // No receipt-bound link identity exists. A pending receipt cannot
        // distinguish an unowned same-target link or a partially started timer
        // from its own state, so cleanup must stop here instead of guessing.
        return Err(SchedulerError(format!(
            "receipt has no bound systemd enable link identity; refusing to touch {}",
            units.link_path.display()
        )));
    }
    let [expected] = links else {
        return Err(SchedulerError(
            "the receipt does not contain exactly one systemd enable link".to_owned(),
        ));
    };
    if expected != &actual {
        return Err(SchedulerError(format!(
            "systemd enable link {} was replaced after install; refusing to touch it",
            units.link_path.display()
        )));
    }
    Ok(Some(actual))
}

fn state_allows_stop(state: &UnitShow, path: &Path, name: &str) -> Result<bool, SchedulerError> {
    if state.drop_in_paths.is_empty() {
        if state.load_state == "loaded"
            && state.fragment_path.as_deref() == Some(path)
            && state.need_daemon_reload == Some(false)
            && matches!(
                state.unit_file_state.as_str(),
                "enabled" | "disabled" | "static"
            )
        {
            return Ok(true);
        }
        if state.load_state == "not-found"
            && state.fragment_path.is_none()
            && matches!(state.unit_file_state.as_str(), "" | "not-found")
            && state.active_state == "inactive"
            && state.stopped()
        {
            return Ok(false);
        }
    }
    Err(SchedulerError(format!(
        "systemd unit {name} is not the exact receipt-owned unit (state={}, fragment={:?}, \
         file state={}, DropInPaths={:?}, NeedDaemonReload={:?}); refusing to stop or remove it",
        state.load_state,
        state.fragment_path,
        state.unit_file_state,
        state.drop_in_paths,
        state.need_daemon_reload
    )))
}

pub(super) fn unregister(
    files: &[SchedulerFile],
    links: &[SchedulerLink],
) -> Result<(), SchedulerError> {
    let units = UnitSet::from_files(files)?;
    verify_unit_path(&units.definition_dir)?;
    if links.is_empty() {
        verify_receipt_link(&units, links, true)?;
        for (unit, path) in [
            (&units.service_name, &units.service_path),
            (&units.timer_name, &units.timer_path),
        ] {
            if state_allows_stop(&show(unit)?, path, unit)? {
                return Err(SchedulerError(format!(
                    "pending receipt has no bound systemd identity but unit {unit} is loaded; \
                     refusing to assume progress"
                )));
            }
        }
        return Ok(());
    }
    unregister_owned(&units, links, true)
}

fn unregister_owned(
    units: &UnitSet,
    links: &[SchedulerLink],
    allow_missing: bool,
) -> Result<(), SchedulerError> {
    unregister_owned_with(
        units,
        links,
        allow_missing,
        show,
        |name| {
            let output = run(SYSTEMCTL, &["--user", "stop", name])?;
            checked(&format!("systemctl --user stop {name}"), &output)
        },
        daemon_reload,
    )
}

fn unregister_owned_with(
    units: &UnitSet,
    links: &[SchedulerLink],
    allow_missing: bool,
    show: impl Fn(&str) -> Result<UnitShow, SchedulerError>,
    stop: impl Fn(&str) -> Result<(), SchedulerError>,
    reload: impl FnOnce() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    let link = verify_receipt_link(units, links, allow_missing)?;
    let definitions = [
        (&units.timer_name, &units.timer_path, &units.timer_contents),
        (
            &units.service_name,
            &units.service_path,
            &units.service_contents,
        ),
    ];
    // Classify both independently before acting, then recheck immediately
    // before each name-based stop. Never issue stop on an unbound unit.
    let attest = |name: &str, path: &Path, contents: &[u8]| {
        let state = show(name)?;
        let loaded = state_allows_stop(&state, path, name)?;
        if loaded {
            units.read_definition(path, contents)?;
        }
        Ok::<_, SchedulerError>((loaded, state))
    };
    for (name, path, contents) in definitions {
        let (loaded, state) = attest(name, path, contents)?;
        if loaded && link.is_none() && !state.stopped() {
            return Err(SchedulerError(format!(
                "systemd unit {name} is live but its receipt-bound enable link is missing"
            )));
        }
    }
    if link.is_some() {
        for (name, path, contents) in definitions {
            if attest(name, path, contents)?.0 {
                verify_receipt_link(units, links, false)?;
                stop(name)?;
            }
        }
        let link = verify_receipt_link(units, links, false)?.expect("link required");
        fs::remove_file(&link.path).map_err(|error| {
            SchedulerError(format!(
                "cannot remove systemd enable link {}: {error}",
                link.path.display()
            ))
        })?;
    }
    reload()?;
    if verify_receipt_link(units, links, true)?.is_some() {
        return Err(SchedulerError(
            "systemd enable link reappeared during cleanup".to_owned(),
        ));
    }
    for (name, path, contents) in definitions {
        let (_, state) = attest(name, path, contents)?;
        if !state.stopped() {
            return Err(SchedulerError(format!(
                "systemd unit {name} is still {} after stop",
                state.active_state
            )));
        }
    }
    Ok(())
}

fn verify_definitions_absent(units: &UnitSet) -> Result<(), SchedulerError> {
    for (path, _) in [
        (&units.service_path, &units.service_contents),
        (&units.timer_path, &units.timer_contents),
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(SchedulerError(format!(
                    "systemd definition {} is still present after removal",
                    path.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SchedulerError(format!(
                    "cannot prove systemd definition {} is absent: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn verify_live(
    files: &[SchedulerFile],
    links: &[SchedulerLink],
) -> Result<(), SchedulerError> {
    let units = UnitSet::from_files(files)?;
    verify_unit_path(&units.definition_dir)?;
    units.attest_definitions()?;
    verify_receipt_link(&units, links, false)?;
    verify_loaded(&units)?;
    verify_timer_active(&units)
}

pub(super) fn verify_absent(
    files: &[SchedulerFile],
    _links: &[SchedulerLink],
) -> Result<(), SchedulerError> {
    let units = UnitSet::from_files(files)?;
    verify_unit_path(&units.definition_dir)?;
    if fs::symlink_metadata(&units.link_path).is_ok() {
        return Err(SchedulerError(format!(
            "systemd enable link {} reappeared during cleanup",
            units.link_path.display()
        )));
    }
    for unit in [&units.service_name, &units.timer_name] {
        let state = show(unit)?;
        if state.load_state != "not-found"
            || state.fragment_path.is_some()
            || !state.drop_in_paths.is_empty()
        {
            return Err(SchedulerError(format!(
                "systemd unit {unit} is still known to the manager after removal (state={})",
                state.load_state
            )));
        }
    }
    verify_definitions_absent(&units)
}

pub(super) fn reload() -> Result<(), SchedulerError> {
    daemon_reload()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "12345678123456781234567812345678";
    const HOSTED_SHOW: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/ubuntu-26.04/systemctl-user-show.txt"
    ));
    const HOSTED_SHOW_BASIC_TARGET: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/ubuntu-26.04/systemctl-user-show-basic-target.txt"
    ));
    const HOSTED_UNIT_PATH: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/ubuntu-26.04/systemctl-user-unit-path.txt"
    ));

    /// Select the exact bytes between one captured command header and the next
    /// blank line. The fixture stays byte-for-byte as captured; only the
    /// already-separated command section is selected.
    fn hosted_show_section(header: &str) -> &'static str {
        let start = HOSTED_SHOW.find(header).unwrap_or_else(|| {
            panic!("captured systemctl output has no section {header:?}:\n{HOSTED_SHOW}")
        });
        let rest = &HOSTED_SHOW[start + header.len()..];
        let rest = rest.strip_prefix('\n').unwrap_or_else(|| {
            panic!("captured section {header:?} has no newline after its header")
        });
        let end = rest.find("\n\n").unwrap_or(rest.len());
        &rest[..end]
    }

    fn files() -> Vec<SchedulerFile> {
        render_definitions(
            Platform::SystemdUser,
            &[
                "/opt/ferun".to_owned(),
                "maintain".to_owned(),
                "--inputs".to_owned(),
                "/home/me/inputs.json".to_owned(),
            ],
            Path::new("/home/me/.config/systemd/user"),
            NONCE,
            None,
        )
        .unwrap()
    }

    #[test]
    fn unique_units_and_exact_relative_wants_link_are_derived_from_the_receipt() {
        let units = UnitSet::from_files(&files()).unwrap();
        assert_eq!(
            units.service_name,
            format!("ferun-maintenance.{NONCE}.service")
        );
        assert_eq!(units.timer_name, format!("ferun-maintenance.{NONCE}.timer"));
        assert_eq!(
            units.link_path,
            Path::new("/home/me/.config/systemd/user")
                .join(SYSTEMD_WANTS_DIR)
                .join(format!("ferun-maintenance.{NONCE}.timer"))
        );
        assert_eq!(
            units.link_target,
            Path::new("..").join(format!("ferun-maintenance.{NONCE}.timer"))
        );
        assert!(
            String::from_utf8(units.service_contents.clone())
                .unwrap()
                .contains(&format!("TimeoutStartSec={SYSTEMD_START_TIMEOUT}"))
        );
    }

    #[test]
    fn unit_paths_and_show_parsing_are_strict() {
        let state = parse_show(
            b"LoadState=loaded\nUnitFileState=enabled\nFragmentPath=/home/me/.config/systemd/user/ferun-maintenance.12345678123456781234567812345678.timer\nDropInPaths=/home/me/drop.conf /etc/drop.conf\nNeedDaemonReload=no\nActiveState=active\nSubState=waiting\n",
        )
        .unwrap();
        assert_eq!(state.load_state, "loaded");
        assert_eq!(
            state.fragment_path.as_deref(),
            Some(Path::new(
                "/home/me/.config/systemd/user/ferun-maintenance.12345678123456781234567812345678.timer"
            ))
        );
        assert_eq!(state.drop_in_paths.len(), 2);
        assert_eq!(state.need_daemon_reload, Some(false));
        assert!(parse_show(b"LoadState=loaded\nLoadState=loaded\n").is_err());
        assert!(parse_show(b"LoadState=loaded\n").is_err());
    }

    #[test]
    fn show_parser_accepts_actual_hosted_ubuntu_output() {
        let header = "=== systemctl --user show ferun-maintenance.3ec6400d3babd2d7b2f4a95b8f8d5b79.timer ===";
        let section = hosted_show_section(header);
        let state = parse_show(section.as_bytes()).unwrap_or_else(|error| {
            panic!(
                "actual hosted systemctl show output failed to parse: {error}\nobserved section:\n{section}\nfull captured output:\n{HOSTED_SHOW}"
            )
        });
        assert_eq!(state.load_state, "loaded", "observed section:\n{section}");
        assert_eq!(
            state.unit_file_state, "enabled",
            "observed section:\n{section}"
        );
        assert_eq!(
            state.fragment_path.as_deref(),
            Some(Path::new(
                "/home/runner/.config/systemd/user/ferun-maintenance.3ec6400d3babd2d7b2f4a95b8f8d5b79.timer"
            )),
            "observed section:\n{section}"
        );
        assert!(
            state.drop_in_paths.is_empty(),
            "observed section:\n{section}"
        );
        assert_eq!(
            state.need_daemon_reload, None,
            "observed section:\n{section}"
        );
        assert_eq!(state.active_state, "active", "observed section:\n{section}");
        assert_eq!(state.sub_state, "waiting", "observed section:\n{section}");
        assert_eq!(state.job, None, "observed section:\n{section}");

        // The captured service section deliberately omits SubState because the
        // hosted harness did not request it. A required property must still
        // fail closed with the observed section named.
        let service_header = "=== systemctl --user show ferun-maintenance.3ec6400d3babd2d7b2f4a95b8f8d5b79.service ===";
        let service = hosted_show_section(service_header);
        let error = parse_show(service.as_bytes()).expect_err("missing SubState must be refused");
        assert!(error.contains("missing property SubState"), "{error}");
        assert!(error.contains("observed"), "{error}");
    }

    #[test]
    fn show_parser_accepts_actual_hosted_ubuntu_basic_target_output() {
        let section = HOSTED_SHOW_BASIC_TARGET;
        let state = parse_show(section.as_bytes()).unwrap_or_else(|error| {
            panic!(
                "actual hosted systemctl show output failed to parse: {error}\nobserved output:\n{section}"
            )
        });
        assert_eq!(state.load_state, "loaded", "observed output:\n{section}");
        assert_eq!(
            state.unit_file_state, "static",
            "observed output:\n{section}"
        );
        assert_eq!(
            state.fragment_path.as_deref(),
            Some(Path::new("/usr/lib/systemd/user/basic.target")),
            "observed output:\n{section}"
        );
        assert!(
            state.drop_in_paths.is_empty(),
            "observed output:\n{section}"
        );
        assert_eq!(
            state.need_daemon_reload,
            Some(false),
            "observed output:\n{section}"
        );
        assert_eq!(state.active_state, "active", "observed output:\n{section}");
        assert_eq!(state.sub_state, "active", "observed output:\n{section}");
        assert_eq!(state.job, Some(0), "observed output:\n{section}");
    }

    #[test]
    fn unit_path_parser_accepts_actual_hosted_ubuntu_output() {
        let section = HOSTED_UNIT_PATH;
        let paths = parse_unit_paths(section.as_bytes()).unwrap_or_else(|error| {
            panic!(
                "actual hosted systemctl UnitPath output failed to parse: {error}\nobserved output:\n{section}"
            )
        });
        let expected: Vec<PathBuf> = [
            "/home/runner/.config/systemd/user.control",
            "/run/user/1001/systemd/user.control",
            "/run/user/1001/systemd/transient",
            "/run/user/1001/systemd/generator.early",
            "/home/runner/.config/systemd/user",
            "/etc/systemd/user",
            "/run/user/1001/systemd/user",
            "/run/systemd/user",
            "/run/user/1001/systemd/generator",
            "/home/runner/.local/share/systemd/user",
            "/usr/local/share/systemd/user",
            "/usr/share/systemd/user",
            "/usr/local/lib/systemd/user",
            "/usr/lib/systemd/user",
            "/run/user/1001/systemd/generator.late",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(paths, expected, "observed output:\n{section}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn show_parser_accepts_live_hosted_user_manager_output() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted systemd show probe");
            return;
        }
        let component = "ferun-parser-fixture-absent.service";
        let output = match run(
            SYSTEMCTL,
            &[
                "--user",
                "show",
                component,
                "--all",
                "--no-pager",
                "-p",
                "LoadState",
                "-p",
                "UnitFileState",
                "-p",
                "FragmentPath",
                "-p",
                "DropInPaths",
                "-p",
                "NeedDaemonReload",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Job",
            ],
        ) {
            Ok(output) => output,
            Err(error) => {
                eprintln!("skipping: hosted systemctl show could not spawn: {error}");
                return;
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            eprintln!(
                "skipping: hosted user manager unavailable ({}): {}\nstdout:\n{stdout}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let state = parse_show(&output.stdout).unwrap_or_else(|error| {
            panic!("live hosted systemctl show output failed to parse: {error}\nobserved output:\n{stdout}")
        });
        assert_eq!(state.load_state, "not-found", "observed output:\n{stdout}");
        assert_eq!(state.active_state, "inactive", "observed output:\n{stdout}");
        assert_eq!(state.job, Some(0), "observed output:\n{stdout}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unit_path_parser_accepts_live_hosted_manager_output() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted systemd UnitPath probe");
            return;
        }
        let output = match run(
            SYSTEMCTL,
            &["--user", "show", "--no-pager", "-p", "UnitPath", "--value"],
        ) {
            Ok(output) => output,
            Err(error) => {
                eprintln!("skipping: hosted systemctl UnitPath could not spawn: {error}");
                return;
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            eprintln!(
                "skipping: hosted user manager unavailable ({}): {}\nstdout:\n{stdout}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let paths = parse_unit_paths(&output.stdout).unwrap_or_else(|error| {
            panic!("live hosted systemctl UnitPath output failed to parse: {error}\nobserved output:\n{stdout}")
        });
        let home = std::env::var_os("HOME").expect("hosted Linux HOME is set");
        let expected = PathBuf::from(home).join(".config/systemd/user");
        assert!(
            paths.iter().any(|path| path == &expected),
            "observed UnitPath output:\n{stdout}\nexpected {expected:?} in {paths:?}"
        );
    }

    #[test]
    fn unit_paths_are_read_from_the_live_manager_property() {
        assert_eq!(
            parse_unit_paths(b"UnitPath=/home/me/.config/systemd/user /etc/systemd/user\n")
                .unwrap(),
            vec![
                PathBuf::from("/home/me/.config/systemd/user"),
                PathBuf::from("/etc/systemd/user")
            ]
        );
        assert_eq!(
            parse_unit_paths(b"/run/user/1001/systemd/user /home/me/.config/systemd/user\n")
                .unwrap(),
            vec![
                PathBuf::from("/run/user/1001/systemd/user"),
                PathBuf::from("/home/me/.config/systemd/user")
            ]
        );
        assert_eq!(
            parse_unit_paths(b"'/other /home/me/.config/systemd/user /path' /etc/systemd/user\n")
                .unwrap(),
            vec![PathBuf::from("/etc/systemd/user")]
        );
        assert!(parse_unit_paths(b"UnitPath=\n").is_err());
    }

    #[test]
    fn loaded_units_without_exact_fragment_or_current_manager_bytes_cannot_be_stopped() {
        let path = Path::new("/home/me/unit.timer");
        let mut state = parse_show(b"LoadState=loaded\nUnitFileState=enabled\nFragmentPath=\nDropInPaths=\nNeedDaemonReload=no\nActiveState=active\nSubState=waiting\n").unwrap();
        assert!(state_allows_stop(&state, path, "unit.timer").is_err());
        state.fragment_path = Some(path.to_path_buf());
        state.need_daemon_reload = Some(true);
        assert!(state_allows_stop(&state, path, "unit.timer").is_err());
    }

    #[test]
    fn owned_cleanup_never_mutates_the_manager_or_link_on_ambiguous_evidence() {
        use std::cell::RefCell;

        for drift in ["fragment", "override", "bytes", "same-target link", "none"] {
            let root = tempfile::tempdir().unwrap();
            let mut defs = files();
            for file in &mut defs {
                file.path = root.path().join(file.path.file_name().unwrap());
                fs::write(&file.path, &file.contents).unwrap();
            }
            let units = UnitSet::from_files(&defs).unwrap();
            let wants = units.link_path.parent().unwrap();
            ensure_wants_dir(wants).unwrap();
            let link = publish_enable_link(&units, wants).unwrap();
            assert_eq!(inspect_link(&link.path, &link.target).unwrap(), link);
            if drift == "same-target link" {
                fs::rename(&link.path, wants.join("original")).unwrap();
                std::os::unix::fs::symlink(&link.target, &link.path).unwrap();
            }
            if drift == "bytes" {
                fs::write(&units.service_path, b"changed").unwrap();
            }
            let stops = RefCell::new(Vec::new());
            let result = unregister_owned_with(
                &units,
                std::slice::from_ref(&link),
                false,
                |name| {
                    let timer = name == units.timer_name;
                    let path = if timer {
                        &units.timer_path
                    } else {
                        &units.service_path
                    };
                    let mut state = UnitShow {
                        load_state: "loaded".into(),
                        unit_file_state: if timer { "enabled" } else { "static" }.into(),
                        fragment_path: Some(path.clone()),
                        drop_in_paths: Vec::new(),
                        need_daemon_reload: Some(false),
                        active_state: if stops.borrow().iter().any(|unit| unit == name) {
                            "inactive"
                        } else {
                            "active"
                        }
                        .into(),
                        sub_state: "".into(),
                        job: Some(0),
                    };
                    if timer && drift == "fragment" {
                        state.fragment_path = Some(root.path().join("foreign.timer"));
                    }
                    if !timer && drift == "override" {
                        state.drop_in_paths.push(root.path().join("foreign.conf"));
                    }
                    Ok(state)
                },
                |name| {
                    stops.borrow_mut().push(name.to_owned());
                    Ok(())
                },
                || {
                    assert_eq!(drift, "none", "ambiguous cleanup must not reload");
                    Ok(())
                },
            );
            if drift == "none" {
                result.unwrap();
                assert_eq!(*stops.borrow(), [units.timer_name, units.service_name]);
                assert_eq!(
                    fs::symlink_metadata(&link.path).unwrap_err().kind(),
                    io::ErrorKind::NotFound
                );
            } else {
                assert!(result.is_err(), "accepted {drift}");
                assert!(stops.borrow().is_empty(), "issued stop despite {drift}");
                assert_eq!(fs::read_link(&link.path).unwrap(), link.target);
            }
        }
    }

    #[test]
    fn mismatched_or_reordered_units_are_refused() {
        let mut reordered = files();
        reordered.reverse();
        assert!(UnitSet::from_files(&reordered).is_err());
        let mut wrong = files();
        wrong[0].path = wrong[0]
            .path
            .with_file_name("ferun-maintenance.other.service");
        assert!(UnitSet::from_files(&wrong).is_err());
    }
}
