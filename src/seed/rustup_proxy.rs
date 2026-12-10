//! Resolve a rustup proxy `--cargo` to the concrete toolchain Cargo.
//!
//! A `$CARGO_HOME/bin/cargo` rustup proxy is the same program as `rustup`: it
//! is either a symlink to the real `rustup` executable or a hard link to it
//! (the default on Unix). When the seed receives that proxy, the real Cargo and
//! its rustc/rustdoc are chosen by rustup from
//! `rust-toolchain`/`rust-toolchain.toml`, the directory override database, or
//! the default toolchain. Selecting the proxy's sibling `rustc` would silently
//! bypass a worktree toolchain pin, so the proxy is resolved once with
//! `rustup which` in the donor worktree, using the same environment the seed
//! probes replay.
//!
//! Only a link whose resolved target is the installed `rustup` program is
//! recognised. Everything else keeps the existing absolute-real-Cargo
//! requirement, and `RUSTUP_TOOLCHAIN`/`RUSTUP_HOME` remain refused by the
//! caller's observation contract.

use crate::cargo_scope::{EnvironmentSnapshot, FileStamp};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const RUSTUP_PROGRAMS: [&str; 2] = ["rustup", "rustup-init"];
const MAX_RUSTUP_OUTPUT_BYTES: usize = 8 * 1024;

/// One rustup-resolved concrete toolchain program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedTool {
    /// Lexically absolute, normalized path printed by `rustup which`.
    pub path: PathBuf,
    /// Identity of the printed path captured immediately after resolution.
    pub stamp: FileStamp,
}

/// The concrete toolchain selected by one rustup proxy in the donor worktree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selection {
    pub cargo: ResolvedTool,
    pub rustc: ResolvedTool,
    pub rustdoc: Option<ResolvedTool>,
}

/// Resolve `proxy` when it is a rustup proxy; `None` means the caller must keep
/// the existing absolute-real-Cargo path unchanged.
pub(crate) fn resolve_selection(
    proxy: &Path,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<Option<Selection>, String> {
    let Some(rustup) = rustup_proxy(proxy)? else {
        return Ok(None);
    };
    if proxy.file_name() != Some(OsStr::new("cargo")) {
        return Err(format!(
            "rustup proxy Cargo {} must be named `cargo` so rustup dispatches to Cargo",
            proxy.display()
        ));
    }
    Ok(Some(Selection {
        cargo: resolve_tool(&rustup, "cargo", cwd, environment)?,
        rustc: resolve_tool(&rustup, "rustc", cwd, environment)?,
        rustdoc: resolve_rustdoc(&rustup, cwd, environment)?,
    }))
}

fn resolve_rustdoc(
    rustup: &Path,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<Option<ResolvedTool>, String> {
    match resolve_tool(rustup, "rustdoc", cwd, environment) {
        Ok(tool) => Ok(Some(tool)),
        // A toolchain without the rustc component has no rustdoc. Keep the
        // existing optional-rustdoc behavior; every other rustup failure is
        // fatal.
        Err(error) if error.contains("is not installed for the toolchain") => Ok(None),
        Err(error) => Err(error),
    }
}

fn resolve_tool(
    rustup: &Path,
    tool: &str,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<ResolvedTool, String> {
    let mut command = Command::new(rustup);
    command
        .current_dir(cwd)
        .arg("which")
        .arg(tool)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in environment.iter() {
        command.env(key, value);
    }
    // Resolution must never install a toolchain behind the caller's back.
    command.env("RUSTUP_AUTO_INSTALL", "0");
    let output = command.output().map_err(|error| {
        format!(
            "cannot run rustup {} which {tool}: {error}",
            rustup.display()
        )
    })?;
    if !output.status.success() {
        return Err(format!(
            "rustup which {tool} in {} failed ({}) using {}; observable stdout: {:?}; observable \
             stderr: {:?}",
            cwd.display(),
            output.status,
            rustup.display(),
            truncate_output(&output.stdout),
            truncate_output(&output.stderr)
        ));
    }
    let path = parse_which_path(&output.stdout, tool, cwd, rustup, &output.stderr)?;
    let canonical = fs::canonicalize(&path).map_err(|error| {
        format!(
            "cannot resolve rustup-selected {tool} {}: {error}",
            path.display()
        )
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect rustup-selected {tool} {}: {error}",
            canonical.display()
        )
    })?;
    let path = canonical;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "rustup-selected {tool} {} is not a regular resolved file",
            path.display()
        ));
    }
    if metadata.mode() & 0o111 == 0 {
        return Err(format!(
            "rustup-selected {tool} {} is not executable",
            path.display()
        ));
    }
    let stamp = FileStamp::of_file(&path).map_err(|error| {
        format!(
            "cannot stamp rustup-selected {tool} {}: {error}",
            path.display()
        )
    })?;
    Ok(ResolvedTool { path, stamp })
}

/// Parse the single absolute path `rustup which` prints, then require it to be
/// lexically absolute, normalized, and named for the requested tool.
fn parse_which_path(
    stdout: &[u8],
    tool: &str,
    cwd: &Path,
    rustup: &Path,
    stderr: &[u8],
) -> Result<PathBuf, String> {
    let text = std::str::from_utf8(stdout).map_err(|error| {
        format!(
            "rustup which {tool} output is not UTF-8 ({error}); observed bytes: {:?}",
            truncate_output(stdout)
        )
    })?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let Some(line) = lines.next() else {
        return Err(format!(
            "rustup which {tool} printed no path; observable stderr: {:?}",
            truncate_output(stderr)
        ));
    };
    let path = PathBuf::from(line);
    let rejected = !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || path.file_name() != Some(OsStr::new(tool))
        || path.parent() == Some(cwd);
    if rejected || lines.next().is_some() {
        return Err(format!(
            "rustup which {tool} printed an unusable path {:?} via {} in {}; expected exactly \
             one normalized absolute toolchain path",
            line,
            rustup.display(),
            cwd.display()
        ));
    }
    Ok(path)
}

fn truncate_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_RUSTUP_OUTPUT_BYTES)]).into_owned()
}

/// Resolve `proxy` to the installed `rustup` spelling. The path is deliberately
/// not canonicalized: GitHub's Homebrew rustup installs the real executable as
/// `rustup-init` and exposes it through a symlink named `rustup`. Rustup selects
/// its CLI versus installer behaviour from argv[0], so the resolver must execute
/// the `rustup`-named spelling; canonicalizing would invoke the installer.
fn rustup_proxy(proxy: &Path) -> Result<Option<PathBuf>, String> {
    let Some(parent) = proxy.parent() else {
        return Ok(None);
    };
    let sibling = parent.join("rustup");
    if sibling.is_file() {
        let proxy_metadata = fs::metadata(proxy)
            .map_err(|error| format!("cannot inspect rustup proxy {}: {error}", proxy.display()))?;
        let sibling_metadata = fs::metadata(&sibling).map_err(|error| {
            format!(
                "cannot inspect rustup sibling {}: {error}",
                sibling.display()
            )
        })?;
        if proxy_metadata.dev() == sibling_metadata.dev()
            && proxy_metadata.ino() == sibling_metadata.ino()
        {
            validate_rustup_spelling(proxy, &sibling)?;
            return Ok(Some(sibling));
        }
    }
    // A proxy linked directly at a rustup-named file in another directory has
    // no sibling. Any other resolved name (notably `rustup-init`) is rejected
    // because it would not dispatch the rustup CLI.
    let resolved = fs::canonicalize(proxy)
        .map_err(|error| format!("cannot resolve rustup proxy {}: {error}", proxy.display()))?;
    if resolved.file_name() == Some(OsStr::new("rustup")) && resolved.is_file() {
        validate_rustup_spelling(proxy, &resolved)?;
        return Ok(Some(resolved));
    }
    Ok(None)
}

/// Accept only a `rustup`-named executable target. The final symlink may remain
/// (argv[0] is what matters), but it must resolve to a real executable file.
fn validate_rustup_spelling(proxy: &Path, rustup: &Path) -> Result<(), String> {
    if rustup.file_name() != Some(OsStr::new("rustup")) {
        return Err(format!(
            "rustup proxy {} resolves to {}, which is not named rustup",
            proxy.display(),
            rustup.display()
        ));
    }
    let target = fs::canonicalize(rustup).map_err(|error| {
        format!(
            "cannot resolve rustup {} selected by proxy {}: {error}",
            rustup.display(),
            proxy.display()
        )
    })?;
    let metadata = fs::metadata(&target).map_err(|error| {
        format!(
            "cannot inspect rustup {} selected by proxy {}: {error}",
            target.display(),
            proxy.display()
        )
    })?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(format!(
            "rustup {} selected by proxy {} is not an executable file",
            target.display(),
            proxy.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const HOSTED_RUSTUP_WHICH_CARGO: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/rustup-which-cargo.txt"
    ));

    #[test]
    fn which_parser_accepts_actual_hosted_rustup_output() {
        let parsed = parse_which_path(
            HOSTED_RUSTUP_WHICH_CARGO,
            "cargo",
            Path::new("/Users/runner/work/ferun/apfs/leptos/wt-0"),
            Path::new("/Users/runner/.cargo/bin/cargo"),
            b"",
        )
        .unwrap_or_else(|error| {
            panic!(
                "actual hosted rustup which output failed to parse: {error}\nobserved bytes:\n{}",
                String::from_utf8_lossy(HOSTED_RUSTUP_WHICH_CARGO)
            )
        });
        assert_eq!(
            parsed,
            Path::new("/Users/runner/.rustup/toolchains/1.100.1-x86_64-apple-darwin/bin/cargo"),
            "expected the captured rustup path; observed output:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTUP_WHICH_CARGO)
        );
    }

    fn executable(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn which_output_parser_accepts_the_documented_single_path() {
        let parsed = parse_which_path(
            b"/Users/runner/.rustup/toolchains/1.100.1-x86_64-apple-darwin/bin/cargo\n",
            "cargo",
            Path::new("/fixture/donor"),
            Path::new("/fixture/cargo-home/bin/cargo"),
            b"",
        )
        .expect("documented rustup which output is one normalized absolute path");
        assert_eq!(
            parsed,
            Path::new("/Users/runner/.rustup/toolchains/1.100.1-x86_64-apple-darwin/bin/cargo")
        );
    }

    #[test]
    fn which_output_parser_rejects_empty_relative_and_multi_line_output() {
        let cwd = Path::new("/fixture/donor");
        let proxy = Path::new("/fixture/cargo-home/bin/cargo");
        for (stdout, expected) in [
            (&b""[..], "printed no path"),
            (&b"toolchains/1.100.1/bin/cargo\n"[..], "unusable path"),
            (&b"/a/../cargo\n"[..], "unusable path"),
            (&b"/fixture/donor/cargo\n"[..], "unusable path"),
            (&b"/a/cargo\n/b/cargo\n"[..], "unusable path"),
            (&b"/a/rustc\n"[..], "unusable path"),
        ] {
            let error =
                parse_which_path(stdout, "cargo", cwd, proxy, b"observed stderr").unwrap_err();
            assert!(
                error.contains(expected),
                "expected {expected:?}, got observed error: {error}"
            );
        }
    }

    #[test]
    fn which_stderr_is_reported_with_the_observed_bytes() {
        let error = parse_which_path(
            b"",
            "rustc",
            Path::new("/d"),
            Path::new("/p"),
            b"error: boom\n",
        )
        .unwrap_err();
        assert!(
            error.contains("observable stderr: \"error: boom\\n\""),
            "expected the observed stderr, got: {error}"
        );
    }

    #[test]
    fn only_rustup_symlinks_and_hardlinks_count_as_proxies() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let other = root.join("cargo");
        executable(&other, "#!/bin/sh\nexit 0\n");
        assert_eq!(rustup_proxy(&other).unwrap(), None);

        // The installed rustup proxy shape: `$CARGO_HOME/bin/cargo` linked to
        // the `rustup` executable in the same directory.
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let rustup = bin.join("rustup");
        executable(&rustup, "#!/bin/sh\nexit 0\n");
        let hard_cargo = bin.join("cargo");
        fs::hard_link(&rustup, &hard_cargo).unwrap();
        assert_eq!(rustup_proxy(&hard_cargo).unwrap(), Some(rustup.clone()));
        let symlink_rustc = bin.join("rustc");
        std::os::unix::fs::symlink(&rustup, &symlink_rustc).unwrap();
        assert_eq!(rustup_proxy(&symlink_rustc).unwrap(), Some(rustup.clone()));

        // A hard link without the sibling `rustup` name is indistinguishable
        // from a standalone Cargo binary and keeps the old path.
        let lonely = root.join("lonely");
        fs::create_dir(&lonely).unwrap();
        let lonely_cargo = lonely.join("cargo");
        fs::hard_link(&rustup, &lonely_cargo).unwrap();
        assert_eq!(rustup_proxy(&lonely_cargo).unwrap(), None);
    }

    #[test]
    fn symlink_and_hardlink_proxies_resolve_the_selected_concrete_tools() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let donor = root.join("donor");
        fs::create_dir(&donor).unwrap();
        let concrete = root.join("concrete/bin");
        fs::create_dir_all(&concrete).unwrap();
        let cargo = concrete.join("cargo");
        let rustc = concrete.join("rustc");
        let rustdoc = concrete.join("rustdoc");
        for path in [&cargo, &rustc, &rustdoc] {
            executable(path, "#!/bin/sh\nexit 0\n");
        }
        let rustup = root.join("tools/rustup");
        fs::create_dir_all(rustup.parent().unwrap()).unwrap();
        executable(
            &rustup,
            "#!/bin/sh\n\
             case \"$1:$2\" in\n\
             which:cargo) printf '%s\\n' \"$FAKE_CARGO\";;\n\
             which:rustc) printf '%s\\n' \"$FAKE_RUSTC\";;\n\
             which:rustdoc) printf '%s\\n' \"$FAKE_RUSTDOC\";;\n\
             *) exit 9;;\n\
             esac\n",
        );
        let environment = EnvironmentSnapshot::from_pairs([
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            (
                "HOME".to_owned(),
                root.join("home").to_string_lossy().into_owned(),
            ),
            (
                "FAKE_CARGO".to_owned(),
                cargo.to_string_lossy().into_owned(),
            ),
            (
                "FAKE_RUSTC".to_owned(),
                rustc.to_string_lossy().into_owned(),
            ),
            (
                "FAKE_RUSTDOC".to_owned(),
                rustdoc.to_string_lossy().into_owned(),
            ),
        ])
        .unwrap();

        let symlink_bin = root.join("symlink-bin");
        fs::create_dir(&symlink_bin).unwrap();
        std::os::unix::fs::symlink(&rustup, symlink_bin.join("rustup")).unwrap();
        std::os::unix::fs::symlink(&rustup, symlink_bin.join("cargo")).unwrap();
        let selection = resolve_selection(&symlink_bin.join("cargo"), &donor, &environment)
            .expect("symlink proxy resolution")
            .expect("a symlink proxy is selected");
        assert_eq!(selection.cargo.path, cargo);
        assert_eq!(selection.rustc.path, rustc);
        assert_eq!(
            selection.rustdoc.as_ref().map(|tool| tool.path.clone()),
            Some(rustdoc)
        );

        let hardlink_bin = root.join("hardlink-bin");
        fs::create_dir(&hardlink_bin).unwrap();
        fs::hard_link(&rustup, hardlink_bin.join("rustup")).unwrap();
        fs::hard_link(&rustup, hardlink_bin.join("cargo")).unwrap();
        let selection = resolve_selection(&hardlink_bin.join("cargo"), &donor, &environment)
            .expect("hardlink proxy resolution")
            .expect("a hardlink proxy is selected");
        assert_eq!(selection.cargo.path, cargo);
        assert_eq!(selection.rustc.path, rustc);

        assert!(
            resolve_selection(&cargo, &donor, &environment)
                .unwrap()
                .is_none(),
            "a concrete Cargo keeps the existing path"
        );
    }
}
