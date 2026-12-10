//! Resolve a rustup proxy `--cargo` to the concrete toolchain Cargo.
//!
//! A `$CARGO_HOME/bin/cargo` rustup proxy is the same program as `rustup`: it
//! is either a symlink to the real `rustup` executable or a hard link to it
//! (the default on Unix). When the seed receives that proxy, the real Cargo and
//! its rustc/rustdoc are chosen by rustup from
//! `rust-toolchain`/`rust-toolchain.toml`, the directory override database, or
//! the default toolchain. Selecting the proxy's sibling `rustc` would silently
//! bypass a worktree toolchain pin, so the proxy is resolved once with
//! `rustup which` in each worktree, using the same environment the seed probes
//! replay.
//!
//! Resolution is deliberately fail-closed:
//! * the selected tools must come from one installed toolchain directory under
//!   the effective default rustup home (`$HOME/.rustup/toolchains/<name>`);
//!   a `rust-toolchain` `path` pin outside that directory is refused before its
//!   binaries run;
//! * the rustup executable is checked against the existing owner/mode/ACL trust
//!   rules and stamped before it is invoked, and the stamp is rechecked after
//!   resolution;
//! * resolver children receive a private, empty `CARGO_HOME`, because rustup
//!   1.29 startup cleanup can remove `$CARGO_HOME/bin/rustup-init`. The
//!   observed `CARGO_HOME` is only read, never passed to rustup;
//! * `RUSTUP_AUTO_INSTALL=0` prevents network installation.
//!
//! `RUSTUP_TOOLCHAIN` and `RUSTUP_HOME` remain refused by the caller's
//! observation contract.

use crate::cargo_scope::{EnvironmentSnapshot, FileStamp};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_RUSTUP_OUTPUT_BYTES: usize = 8 * 1024;

/// One rustup-resolved concrete toolchain program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedTool {
    /// Canonical path to the concrete tool.
    pub path: PathBuf,
    /// Identity of the concrete tool captured immediately after resolution.
    pub stamp: FileStamp,
}

/// The concrete toolchain selected by one rustup proxy in one worktree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selection {
    /// Canonical rustup executable used for resolution.
    pub rustup: ResolvedTool,
    pub cargo: ResolvedTool,
    pub rustc: ResolvedTool,
    pub rustdoc: Option<ResolvedTool>,
}

/// The installed `rustup` spelling and its verified canonical target.
#[derive(Clone, Debug)]
struct BoundRustup {
    /// `.../bin/rustup` spelling; rustup dispatches CLI mode from argv[0].
    spelling: PathBuf,
    /// Verified regular target behind the spelling.
    target: PathBuf,
    stamp: FileStamp,
}

/// Resolve `proxy` when it is a rustup proxy; `None` means the caller must keep
/// the existing absolute-real-Cargo path unchanged.
///
/// `resolution_cargo_home` is a private empty directory used only for the
/// resolver children. It is never the observed user `CARGO_HOME`.
pub(crate) fn resolve_selection(
    proxy: &Path,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
    resolution_cargo_home: &Path,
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
    let rustup_home = effective_rustup_home(environment)?;
    let (cargo, cargo_root) = resolve_tool(
        &rustup,
        "cargo",
        cwd,
        environment,
        resolution_cargo_home,
        &rustup_home,
    )?;
    let (rustc, rustc_root) = resolve_tool(
        &rustup,
        "rustc",
        cwd,
        environment,
        resolution_cargo_home,
        &rustup_home,
    )?;
    if cargo_root != rustc_root {
        return Err(format!(
            "rustup selected Cargo from {} and rustc from {}; one installed toolchain is required",
            cargo_root.display(),
            rustc_root.display()
        ));
    }
    let rustdoc = match resolve_tool(
        &rustup,
        "rustdoc",
        cwd,
        environment,
        resolution_cargo_home,
        &rustup_home,
    ) {
        Ok((tool, root)) if root == cargo_root => Some(tool),
        // A toolchain without the rustc component has no rustdoc. Keep the
        // existing optional-rustdoc behavior; every other rustup failure is
        // fatal.
        Err(error) if error.contains("is not installed for the toolchain") => None,
        Ok((_tool, root)) => {
            return Err(format!(
                "rustup selected rustdoc from {}, not the Cargo/rustc toolchain {}",
                root.display(),
                cargo_root.display()
            ));
        }
        Err(error) => return Err(error),
    };
    let rustup_stamp = FileStamp::of_file(&rustup.target).map_err(|error| {
        format!(
            "cannot restamp rustup {} after resolution: {error}",
            rustup.target.display()
        )
    })?;
    if rustup_stamp != rustup.stamp {
        return Err(format!(
            "rustup executable {} changed while it resolved the toolchain",
            rustup.target.display()
        ));
    }
    Ok(Some(Selection {
        rustup: ResolvedTool {
            path: rustup.target,
            stamp: rustup.stamp,
        },
        cargo,
        rustc,
        rustdoc,
    }))
}

fn resolve_tool(
    rustup: &BoundRustup,
    tool: &str,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
    resolution_cargo_home: &Path,
    rustup_home: &Path,
) -> Result<(ResolvedTool, PathBuf), String> {
    // Recheck the exact `rustup` spelling and target immediately before each
    // invocation. This catches a retargeted proxy spelling or replaced target.
    let canonical = fs::canonicalize(&rustup.spelling).map_err(|error| {
        format!(
            "cannot resolve pinned rustup {}: {error}",
            rustup.spelling.display()
        )
    })?;
    if canonical != rustup.target {
        return Err(format!(
            "pinned rustup {} changed target from {} to {}",
            rustup.spelling.display(),
            rustup.target.display(),
            canonical.display()
        ));
    }
    let current_stamp = FileStamp::of_file(&canonical).map_err(|error| {
        format!(
            "cannot stamp pinned rustup {}: {error}",
            canonical.display()
        )
    })?;
    if current_stamp != rustup.stamp {
        return Err(format!(
            "pinned rustup executable {} changed before invocation",
            canonical.display()
        ));
    }
    let mut command = Command::new(&rustup.spelling);
    command
        .current_dir(cwd)
        // Quiet mode suppresses the release-hint state write after `which`.
        .arg("--quiet")
        .arg("which")
        .arg(tool)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in environment.iter() {
        command.env(key, value);
    }
    // rustup 1.29 startup cleanup removes `$CARGO_HOME/bin/rustup-init`; never
    // point it at the observed Cargo home. The private scratch also absorbs
    // any other resolver bookkeeping.
    command.env("CARGO_HOME", resolution_cargo_home);
    command.env("CARGO_NET_OFFLINE", "true");
    command.env("RUSTUP_AUTO_INSTALL", "0");
    let output = command.output().map_err(|error| {
        format!(
            "cannot run rustup {} which {tool}: {error}",
            rustup.spelling.display()
        )
    })?;
    if !output.status.success() {
        return Err(format!(
            "rustup which {tool} in {} failed ({}) using {}; observable stdout: {:?}; observable \
             stderr: {:?}",
            cwd.display(),
            output.status,
            rustup.spelling.display(),
            truncate_output(&output.stdout),
            truncate_output(&output.stderr)
        ));
    }
    let path = parse_which_path(&output.stdout, tool, cwd, &rustup.spelling, &output.stderr)?;
    anchor_tool(&path, tool, rustup_home)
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
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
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

/// Anchor the selected tool to exactly one installed toolchain entry below the
/// effective rustup home's `toolchains` directory.
fn anchor_tool(
    path: &Path,
    tool: &str,
    rustup_home: &Path,
) -> Result<(ResolvedTool, PathBuf), String> {
    let toolchains = rustup_home.join("toolchains");
    let relative = path.strip_prefix(&toolchains).map_err(|_| {
        format!(
            "rustup selected {tool} {} outside the effective rustup home toolchains directory \
             {}; `rust-toolchain` path toolchains are not trusted",
            path.display(),
            toolchains.display()
        )
    })?;
    let components: Vec<_> = relative.components().collect();
    let [
        Component::Normal(name),
        Component::Normal(bin),
        Component::Normal(leaf),
    ] = components.as_slice()
    else {
        return Err(format!(
            "rustup selected {tool} {} is not one toolchain entry under {}",
            path.display(),
            toolchains.display()
        ));
    };
    if *bin != OsStr::new("bin") || *leaf != OsStr::new(tool) {
        return Err(format!(
            "rustup selected {tool} {} is not a <toolchain>/bin/{tool} path",
            path.display()
        ));
    }
    let entry = toolchains.join(name);
    let root = fs::canonicalize(&entry).map_err(|error| {
        format!(
            "cannot resolve selected rustup toolchain {}: {error}",
            entry.display()
        )
    })?;
    let root_metadata = fs::metadata(&root).map_err(|error| {
        format!(
            "cannot inspect selected rustup toolchain {}: {error}",
            root.display()
        )
    })?;
    if !root_metadata.is_dir() {
        return Err(format!(
            "selected rustup toolchain {} is not a directory",
            root.display()
        ));
    }
    let canonical = fs::canonicalize(path).map_err(|error| {
        format!(
            "cannot resolve rustup-selected {tool} {}: {error}",
            path.display()
        )
    })?;
    let expected = root.join("bin").join(tool);
    if canonical != expected {
        return Err(format!(
            "rustup-selected {tool} {} does not resolve to {}",
            path.display(),
            expected.display()
        ));
    }
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect rustup-selected {tool} {}: {error}",
            canonical.display()
        )
    })?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(format!(
            "rustup-selected {tool} {} is not an executable regular file",
            canonical.display()
        ));
    }
    let stamp = FileStamp::of_file(&canonical).map_err(|error| {
        format!(
            "cannot stamp rustup-selected {tool} {}: {error}",
            canonical.display()
        )
    })?;
    Ok((
        ResolvedTool {
            path: canonical,
            stamp,
        },
        root,
    ))
}

/// Derive the effective default rustup home without `RUSTUP_HOME` (which the
/// caller refuses). The home and its `toolchains` directory must be real,
/// owner-controlled directories.
fn effective_rustup_home(environment: &EnvironmentSnapshot) -> Result<PathBuf, String> {
    let home = environment
        .get("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "cannot resolve a rustup proxy without HOME".to_owned())?;
    let home = Path::new(home);
    if !home.is_absolute() || has_relative_components(home) {
        return Err(format!(
            "HOME must be an absolute normalized directory to resolve a rustup proxy, got {}",
            home.display()
        ));
    }
    let rustup_home = home.join(".rustup");
    check_trusted_dir_chain("effective rustup home", &rustup_home)?;
    let toolchains = rustup_home.join("toolchains");
    check_trusted_dir_chain("effective rustup toolchains", &toolchains)?;
    Ok(rustup_home)
}

fn check_trusted_dir_chain(role: &str, path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        check_trusted_directory(role, ancestor)?;
    }
    Ok(())
}

fn check_trusted_directory(role: &str, path: &Path) -> Result<(), String> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(format!(
            "{role} {} must be an absolute normalized path",
            path.display()
        ));
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {role} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{role} {} is not a real directory", path.display()));
    }
    if metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0 {
        return Err(format!(
            "{role} {} is not owned by the effective user or root",
            path.display()
        ));
    }
    // Package-manager prefixes such as Homebrew's `/usr/local/Cellar` are
    // group-writable to the host admin group. A rustup executable is still
    // trusted when no unprivileged "other" can replace it and every component
    // is owned by the effective user or root. User/wrapper trust keeps its
    // stricter group-write refusal.
    if metadata.mode() & 0o002 != 0 {
        return Err(format!("{role} {} is writable by others", path.display()));
    }
    crate::install::check_acl(path).map_err(|error| {
        format!(
            "{role} {} has an untrusted extended ACL: {error}",
            path.display()
        )
    })?;
    Ok(())
}

/// Resolve `proxy` to its installed `rustup` spelling and verify the target.
///
/// The path is deliberately not canonicalized for execution: Homebrew exposes
/// the real executable as `rustup-init` and rustup selects CLI versus installer
/// behavior from argv[0]. The spelling is validated against its canonical
/// target, which is trust-checked and stamped.
fn rustup_proxy(proxy: &Path) -> Result<Option<BoundRustup>, String> {
    let Some(parent) = proxy.parent() else {
        return Ok(None);
    };
    let sibling = parent.join("rustup");
    let spelling = if sibling.is_file() && same_file(proxy, &sibling)? {
        sibling
    } else {
        let Ok(resolved) = fs::canonicalize(proxy) else {
            return Ok(None);
        };
        if resolved.file_name() != Some(OsStr::new("rustup")) || !resolved.is_file() {
            return Ok(None);
        }
        resolved
    };
    if spelling.file_name() != Some(OsStr::new("rustup")) {
        return Err(format!(
            "rustup proxy {} must resolve to a rustup-named executable",
            proxy.display()
        ));
    }
    check_trusted_spelling_parents(proxy, &spelling)?;
    let target = fs::canonicalize(&spelling)
        .map_err(|error| format!("cannot resolve rustup {}: {error}", spelling.display()))?;
    let target_metadata = fs::symlink_metadata(&target)
        .map_err(|error| format!("cannot inspect rustup target {}: {error}", target.display()))?;
    if target_metadata.file_type().is_symlink() || !target_metadata.is_file() {
        return Err(format!(
            "rustup target {} is not a regular resolved file",
            target.display()
        ));
    }
    if let Some(parent) = target.parent() {
        check_trusted_dir_chain("rustup target ancestor", parent)?;
    }
    check_trusted_executable("rustup target", &target)?;
    let stamp = FileStamp::of_file(&target)
        .map_err(|error| format!("cannot stamp rustup target {}: {error}", target.display()))?;
    Ok(Some(BoundRustup {
        spelling,
        target,
        stamp,
    }))
}

fn check_trusted_spelling_parents(proxy: &Path, spelling: &Path) -> Result<(), String> {
    let Some(parent) = spelling.parent() else {
        return Err(format!(
            "rustup proxy {} has no parent directory",
            proxy.display()
        ));
    };
    check_trusted_dir_chain("rustup proxy spelling ancestor", parent)
}

fn check_trusted_executable(role: &str, path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {role} {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(format!(
            "{role} {} is not an executable regular file",
            path.display()
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0 {
        return Err(format!(
            "{role} {} is not owned by the effective user or root",
            path.display()
        ));
    }
    // Package-manager prefixes such as Homebrew's `/usr/local/Cellar` are
    // group-writable to the host admin group. A rustup executable is still
    // trusted when no unprivileged "other" can replace it and every component
    // is owned by the effective user or root. User/wrapper trust keeps its
    // stricter group-write refusal.
    if metadata.mode() & 0o002 != 0 {
        return Err(format!("{role} {} is writable by others", path.display()));
    }
    crate::install::check_acl(path).map_err(|error| {
        format!(
            "{role} {} has an untrusted extended ACL: {error}",
            path.display()
        )
    })?;
    Ok(())
}

fn same_file(left: &Path, right: &Path) -> Result<bool, String> {
    let left_meta = fs::metadata(left)
        .map_err(|error| format!("cannot inspect {}: {error}", left.display()))?;
    let right_meta = fs::metadata(right)
        .map_err(|error| format!("cannot inspect {}: {error}", right.display()))?;
    Ok(left_meta.dev() == right_meta.dev() && left_meta.ino() == right_meta.ino())
}

fn truncate_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_RUSTUP_OUTPUT_BYTES)]).into_owned()
}

fn has_relative_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const HOSTED_RUSTUP_WHICH_CARGO: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/rustup-which-cargo.txt"
    ));

    fn executable(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn fake_layout(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let home = root.join("home");
        let toolchain = home.join(".rustup/toolchains/fake-tc");
        let cargo = toolchain.join("bin/cargo");
        let rustc = toolchain.join("bin/rustc");
        let rustdoc = toolchain.join("bin/rustdoc");
        for path in [&cargo, &rustc, &rustdoc] {
            executable(path, "#!/bin/sh\nexit 0\n");
        }
        fs::write(home.join(".rustup/settings.toml"), "version = \"12\"\n").unwrap();
        let rustup = root.join("tools/rustup");
        executable(
            &rustup,
            &format!(
                "#!/bin/sh\n\
                 if [ \"${{1-}}\" = \"--quiet\" ]; then shift; fi\n\
                 case \"$1:$2\" in\n\
                 which:cargo) printf '%s\\n' '{}';;\n\
                 which:rustc) printf '%s\\n' '{}';;\n\
                 which:rustdoc) printf '%s\\n' '{}';;\n\
                 *) exit 9;;\n\
                 esac\n",
                cargo.display(),
                rustc.display(),
                rustdoc.display()
            ),
        );
        (home, rustup, cargo, rustc)
    }

    fn environment(home: &Path, cargo_home: &Path) -> EnvironmentSnapshot {
        EnvironmentSnapshot::from_pairs([
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("HOME".to_owned(), home.to_string_lossy().into_owned()),
            (
                "CARGO_HOME".to_owned(),
                cargo_home.to_string_lossy().into_owned(),
            ),
        ])
        .unwrap()
    }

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

    #[test]
    fn which_parser_rejects_empty_relative_and_multi_line_output() {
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
    fn symlink_and_hardlink_proxies_resolve_the_selected_concrete_tools() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let donor = root.join("donor");
        fs::create_dir(&donor).unwrap();
        let scratch = root.join("resolution-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let (home, rustup, cargo, rustc) = fake_layout(&root);
        let environment = environment(&home, &scratch);

        let symlink_bin = root.join("symlink-bin");
        fs::create_dir(&symlink_bin).unwrap();
        std::os::unix::fs::symlink(&rustup, symlink_bin.join("rustup")).unwrap();
        std::os::unix::fs::symlink(&rustup, symlink_bin.join("cargo")).unwrap();
        let selection =
            resolve_selection(&symlink_bin.join("cargo"), &donor, &environment, &scratch)
                .expect("symlink proxy resolution")
                .expect("a symlink proxy is selected");
        assert_eq!(selection.cargo.path, cargo);
        assert_eq!(selection.rustc.path, rustc);
        assert_eq!(
            selection.rustdoc.as_ref().map(|tool| tool.path.clone()),
            Some(root.join("home/.rustup/toolchains/fake-tc/bin/rustdoc"))
        );

        let hardlink_bin = root.join("hardlink-bin");
        fs::create_dir(&hardlink_bin).unwrap();
        fs::hard_link(&rustup, hardlink_bin.join("rustup")).unwrap();
        fs::hard_link(&rustup, hardlink_bin.join("cargo")).unwrap();
        let selection =
            resolve_selection(&hardlink_bin.join("cargo"), &donor, &environment, &scratch)
                .expect("hardlink proxy resolution")
                .expect("a hardlink proxy is selected");
        assert_eq!(selection.cargo.path, cargo);
        assert_eq!(selection.rustc.path, rustc);

        assert!(
            resolve_selection(&cargo, &donor, &environment, &scratch)
                .unwrap()
                .is_none(),
            "a concrete Cargo keeps the existing path"
        );
    }

    #[test]
    fn a_changed_rustup_target_changes_the_selection_stamp() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let donor = root.join("donor");
        fs::create_dir(&donor).unwrap();
        let scratch = root.join("resolution-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let (home, rustup, _cargo, _rustc) = fake_layout(&root);
        let environment = environment(&home, &scratch);
        let bin = root.join("proxy-bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("rustup")).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("cargo")).unwrap();
        let first = resolve_selection(&bin.join("cargo"), &donor, &environment, &scratch)
            .expect("first resolution")
            .expect("proxy selected");
        let mut script = fs::read(&rustup).expect("read fake rustup");
        script.extend_from_slice(b"\n# replaced\n");
        fs::write(&rustup, script).expect("replace fake rustup target");
        let second = resolve_selection(&bin.join("cargo"), &donor, &environment, &scratch)
            .expect("second resolution")
            .expect("proxy selected");
        assert_ne!(
            first.rustup.stamp, second.rustup.stamp,
            "publication revalidation must observe a replaced rustup executable"
        );
        assert_ne!(
            first, second,
            "selection equality carries the original rustup stamp"
        );
    }

    #[test]
    fn path_toolchain_outside_the_rustup_home_is_refused_before_any_tool_runs() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let donor = root.join("donor");
        fs::create_dir(&donor).unwrap();
        let scratch = root.join("resolution-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let (home, _rustup, _cargo, _rustc) = fake_layout(&root);
        let outside = root.join("repo-local-toolchain/bin");
        let marker = root.join("outside-ran");
        executable(
            &outside.join("cargo"),
            &format!("#!/bin/sh\ntouch {}\nexit 0\n", marker.display()),
        );
        let rustup = root.join("tools/rustup");
        executable(
            &rustup,
            &format!(
                "#!/bin/sh\n\
                 if [ \"${{1-}}\" = \"--quiet\" ]; then shift; fi\n\
                 case \"$1:$2\" in\n\
                 which:cargo) printf '%s\\n' '{}';;\n\
                 *) exit 9;;\n\
                 esac\n",
                outside.join("cargo").display()
            ),
        );
        let bin = root.join("symlink-bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("rustup")).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("cargo")).unwrap();
        let environment = environment(&home, &scratch);
        let error = resolve_selection(&bin.join("cargo"), &donor, &environment, &scratch)
            .expect_err("outside path toolchain must be refused");
        assert!(
            error.contains("outside the effective rustup home toolchains directory"),
            "expected a path-toolchain refusal, got: {error}"
        );
        assert!(
            !marker.exists(),
            "resolver must not execute a path toolchain"
        );
    }

    #[test]
    fn a_group_writable_rustup_target_is_refused() {
        let root = tempfile::TempDir::new().unwrap();
        let root = root.path().canonicalize().unwrap();
        let donor = root.join("donor");
        fs::create_dir(&donor).unwrap();
        let scratch = root.join("resolution-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let (home, _rustup, _cargo, _rustc) = fake_layout(&root);
        let writable = root.join("writable");
        fs::create_dir(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o775)).unwrap();
        let rustup = writable.join("rustup");
        executable(&rustup, "#!/bin/sh\nexit 0\n");
        let bin = root.join("symlink-bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("rustup")).unwrap();
        std::os::unix::fs::symlink(&rustup, bin.join("cargo")).unwrap();
        let environment = environment(&home, &scratch);
        let error = resolve_selection(&bin.join("cargo"), &donor, &environment, &scratch)
            .expect_err("a group-writable rustup target must be refused");
        assert!(
            error.contains("writable by group or others"),
            "expected a trust refusal, got: {error}"
        );
    }

    #[test]
    fn selected_tool_paths_require_real_directories_and_trusted_modes() {
        let temp = tempfile::TempDir::new().unwrap();
        let home = temp.path().canonicalize().unwrap().join(".rustup");
        let root = home.join("toolchains/fixture");
        let bin = root.join("bin");
        let cargo = bin.join("cargo");
        executable(&cargo, "#!/bin/sh\nexit 0\n");
        assert!(anchor_tool(&cargo, "cargo", &home).is_ok());
        for path in [&root, &bin, &cargo] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o775)).unwrap();
            assert!(
                anchor_tool(&cargo, "cargo", &home).is_err(),
                "{}",
                path.display()
            );
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for path in [&cargo, &bin, &root] {
            let moved = temp.path().join("moved");
            fs::rename(path, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, path).unwrap();
            assert!(
                anchor_tool(&cargo, "cargo", &home).is_err(),
                "{}",
                path.display()
            );
            fs::remove_file(path).unwrap();
            fs::rename(&moved, path).unwrap();
        }
    }

    #[test]
    fn a_selected_executable_with_an_allow_acl_is_refused() {
        let temp = tempfile::TempDir::new().unwrap();
        let home = temp.path().canonicalize().unwrap().join(".rustup");
        let cargo = home.join("toolchains/fixture/bin/cargo");
        executable(&cargo, "#!/bin/sh\nexit 0\n");
        let output = Command::new("/bin/chmod")
            .args(["+a", "everyone allow write"])
            .arg(&cargo)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let error = anchor_tool(&cargo, "cargo", &home).unwrap_err();
        assert!(error.contains("untrusted extended ACL"), "{error}");
    }

    // Real archived rustup binaries are copied as rustup, never run as installers.
    // This only resolves paths; the inert tool fixtures are not executed.
    fn with_hosted_resolver(
        version: &str,
        check: impl FnOnce(&Path, &Path, &Path, &EnvironmentSnapshot),
    ) {
        let variable = format!("FERUN_FIXTURE_RUSTUP_{version}");
        let Some(source) = std::env::var_os(&variable) else {
            assert!(
                std::env::var_os("FERUN_REQUIRE_ARCHIVED_RUSTUP").is_none(),
                "missing {variable}"
            );
            return;
        };
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let (home, rustup, cargo, _) = fake_layout(&root);
        fs::copy(source, &rustup).unwrap();
        fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).unwrap();
        let proxy = rustup.with_file_name("cargo");
        fs::hard_link(&rustup, &proxy).unwrap();
        let scratch = root.join("scratch-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let settings = home.join(".rustup/settings.toml");
        fs::write(
            &settings,
            "version = \"12\"\ndefault_toolchain = \"fake-tc\"\n",
        )
        .unwrap();
        let environment = environment(&home, &scratch);
        check(&proxy, &cargo, &settings, &environment);
    }

    #[test]
    fn hosted_rustup_129_preserves_disposable_settings() {
        with_hosted_resolver("129", |proxy, cargo, settings, environment| {
            let root = proxy.parent().unwrap().parent().unwrap();
            let scratch = root.join("scratch-cargo-home");
            let before = fs::read(settings).unwrap();
            let stamp = FileStamp::of_file(settings).unwrap();
            let selected = resolve_selection(proxy, root, environment, &scratch)
                .unwrap()
                .unwrap();
            assert_eq!(selected.cargo.path, cargo);
            assert_eq!(fs::read(settings).unwrap(), before);
            assert_eq!(FileStamp::of_file(settings).unwrap(), stamp);

            fs::remove_file(settings).unwrap();
            let result = resolve_selection(proxy, root, environment, &scratch);
            assert!(
                !settings.exists(),
                "missing settings must not be initialized: {result:?}"
            );
            assert!(result.unwrap_err().contains("settings.toml"));

            fs::write(settings, &before).unwrap();
            fs::set_permissions(settings, fs::Permissions::from_mode(0o664)).unwrap();
            let result = resolve_selection(proxy, root, environment, &scratch);
            assert!(result.unwrap_err().contains("writable by group or others"));
            assert_eq!(fs::read(settings).unwrap(), before);
        });
    }

    #[test]
    fn hosted_rustup_128_allows_an_explicit_rustc_without_implicit_rustc() {
        check_hosted_override("rustc", "RUSTC");
    }

    #[test]
    fn hosted_rustup_128_allows_an_explicit_rustdoc_without_implicit_rustdoc() {
        check_hosted_override("rustdoc", "RUSTDOC");
    }

    fn check_hosted_override(tool: &str, key: &str) {
        with_hosted_resolver("128", |proxy, cargo, _, environment| {
            let root = proxy.parent().unwrap().parent().unwrap();
            let scratch = root.join("scratch-cargo-home");
            fs::remove_file(cargo.with_file_name(tool)).unwrap();
            let error = resolve_selection(proxy, root, environment, &scratch).unwrap_err();
            assert!(error.contains(&format!("which {tool}")), "{error}");

            let environment = environment.clone().with(key, OsStr::new("/usr/bin/true"));
            let selected = resolve_selection(proxy, root, &environment, &scratch)
                .unwrap()
                .unwrap();
            assert_eq!(selected.cargo.path, cargo);
        });
    }
}
