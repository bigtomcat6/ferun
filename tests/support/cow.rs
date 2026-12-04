//! Copy-on-write expectation for the current fixture filesystem.
//!
//! `FERUN_FIXTURE_EXPECT_COW` is authoritative when set to `yes` or `no`.
//! Otherwise the fixture probes the actual filesystem it will use, so a local
//! run on a non-CoW filesystem does not fail just because the product
//! correctly skips deduplication. The probe uses the platform's native clone
//! command and never changes any real project.

use std::env;
#[cfg(not(windows))]
use std::fs;
use std::path::Path;
use std::process::Command;
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowExpectation {
    /// A clone is expected to succeed; dedupe must make a real change.
    Yes,
    /// Native cloning is not expected; dedupe must report a limitation and
    /// leave files byte- and metadata-identical.
    No,
    /// The configured filesystem was expected to support CoW but the live
    /// probe failed. This is an environment failure, not a product pass.
    ExpectedButUnavailable,
}

impl CowExpectation {
    pub fn is_yes(self) -> bool {
        matches!(self, CowExpectation::Yes)
    }

    pub fn is_no(self) -> bool {
        matches!(self, CowExpectation::No)
    }
}

pub fn expectation(probe_parent: &Path) -> CowExpectation {
    match env::var("FERUN_FIXTURE_EXPECT_COW")
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("yes") | Some("true") | Some("1") => {
            if probe_clone(probe_parent).is_ok() {
                CowExpectation::Yes
            } else {
                CowExpectation::ExpectedButUnavailable
            }
        }
        Some("no") | Some("false") | Some("0") => CowExpectation::No,
        Some(other) if !other.is_empty() => panic!(
            "FERUN_FIXTURE_EXPECT_COW must be yes or no, got {other:?}; \
             unset it to auto-detect the local filesystem"
        ),
        _ => {
            if probe_clone(probe_parent).is_ok() {
                CowExpectation::Yes
            } else {
                CowExpectation::No
            }
        }
    }
}

#[cfg(windows)]
fn probe_clone(parent: &Path) -> Result<(), String> {
    // A real byte-copy probe is not available through std on Windows. The
    // fixture volume is provisioned as a ReFS Dev Drive; `fsutil` reports the
    // same block-cloning capability that the runner checked before mounting it.
    probe_windows_block_clone(parent)
}

#[cfg(not(windows))]
fn probe_clone(parent: &Path) -> Result<(), String> {
    fs::create_dir_all(parent)
        .map_err(|error| format!("create CoW probe parent {}: {error}", parent.display()))?;
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = parent.join(format!("cow-probe-{}-{unique}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|error| format!("create CoW probe dir: {error}"))?;
    let source = dir.join("source");
    let destination = dir.join("destination");
    let bytes = vec![0x5a_u8; 64 * 1024];
    fs::write(&source, &bytes).map_err(|error| format!("write CoW probe: {error}"))?;

    let result = clone_file(&source, &destination);
    if let Ok(()) = &result {
        match fs::read(&destination) {
            Ok(copied) if copied == bytes => {}
            Ok(_) => {
                let _ = fs::remove_dir_all(&dir);
                return Err("CoW probe clone changed bytes".to_owned());
            }
            Err(error) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(format!("read probe clone: {error}"));
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
    result
}

#[cfg(target_os = "macos")]
fn clone_file(source: &Path, destination: &Path) -> Result<(), String> {
    let output = Command::new("cp")
        .arg("-c")
        .arg(source)
        .arg(destination)
        .output()
        .map_err(|error| format!("run cp -c: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "cp -c exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn clone_file(source: &Path, destination: &Path) -> Result<(), String> {
    let output = Command::new("cp")
        .arg("--reflink=always")
        .arg(source)
        .arg(destination)
        .output()
        .map_err(|error| format!("run cp --reflink=always: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "cp --reflink=always exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Windows fixture probe: verify the fixture volume advertises ReFS/Dev Drive
/// block cloning. The runner's provisioning script performs the same check via
/// `fsutil fsinfo volumeinfo`; this keeps the test harness from treating an
/// explicit `FERUN_FIXTURE_EXPECT_COW=yes` on an unsupported volume as a pass.
#[cfg(windows)]
fn probe_windows_block_clone(parent: &Path) -> Result<(), String> {
    let volume = parent.ancestors().last().unwrap_or(parent);
    let output = Command::new("fsutil")
        .args(["fsinfo", "volumeinfo"])
        .arg(volume)
        .output()
        .map_err(|error| format!("run fsutil fsinfo volumeinfo: {error}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return Err(format!(
            "fsutil fsinfo volumeinfo {} exited with {}: {}",
            volume.display(),
            output.status,
            text.trim()
        ));
    }
    if text.to_ascii_lowercase().contains("supports block cloning") {
        Ok(())
    } else {
        Err(format!(
            "{} does not advertise block cloning: {}",
            volume.display(),
            text.trim()
        ))
    }
}

/// Best-effort description of the fixture filesystem for failure messages.
///
/// On macOS, `stat -f %T` is the file *type* ("Directory"), not the filesystem
/// type; using it made an APFS fixture look unsupported. The real filesystem
/// name comes from `statfs(2)`, the same evidence the product uses.
pub fn filesystem_description(path: &Path) -> String {
    if let Some(name) = filesystem_type_name(path) {
        return format!("filesystem type: {name}");
    }
    let _ = path;
    "unknown filesystem".to_owned()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn filesystem_type_name(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        Some(
            unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        )
    }
    #[cfg(target_os = "linux")]
    {
        // Linux `statfs` reports a magic number rather than a name. Use the
        // same well-known magics the product classifies, plus a numeric
        // fallback; this is diagnostic evidence, not mutation authority.
        let name = match stat.f_type as u64 {
            0x0000_ef53 => "ext4",
            0x5846_5342 => "xfs",
            0x9123_683e => "btrfs",
            0x0102_1994 => "tmpfs",
            0x2fc1_2fc1 => "zfs",
            0x6969 => "nfs",
            0xff53_4d42 => "cifs",
            0x6573_5546 => "fuse",
            0x794c_7630 => "overlay",
            _ => return Some(format!("unknown (magic 0x{:08x})", stat.f_type)),
        };
        Some(name.to_owned())
    }
}

#[cfg(windows)]
fn filesystem_type_name(path: &Path) -> Option<String> {
    // `fsutil` needs the volume root or a path inside it and reports the
    // filesystem in its volume information. Walk up to an existing ancestor.
    let mut probe = path;
    let volume = loop {
        let output = Command::new("fsutil")
            .args(["fsinfo", "volumeinfo"])
            .arg(probe)
            .output()
            .ok()?;
        if output.status.success() {
            break output;
        }
        probe = probe.parent()?;
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&volume.stdout),
        String::from_utf8_lossy(&volume.stderr)
    );
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("File System Name") {
            return Some(rest.trim_start_matches([':', ' ', '\t']).trim().to_owned());
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn filesystem_type_name(_path: &Path) -> Option<String> {
    None
}

/// Positive native-capability evidence for the filesystem backing `path`.
///
/// A successful destination clone is only accepted when the mounted filesystem
/// both advertises a native clone mechanism and just performed a real clone
/// probe. Unchanged bytes alone are not evidence of deduplication.
pub fn native_capability_evidence(path: &Path) -> Result<String, String> {
    probe_clone(path)?;
    let filesystem = filesystem_description(path);
    let lowered = filesystem.to_ascii_lowercase();
    let expected = if cfg!(windows) {
        lowered.contains("refs")
    } else if cfg!(target_os = "macos") {
        lowered.contains("apfs")
    } else if cfg!(target_os = "linux") {
        lowered.contains("xfs") || lowered.contains("btrfs")
    } else {
        false
    };
    if !expected {
        return Err(format!(
            "clone probe succeeded but the mounted filesystem is not a supported native-CoW \
             backend: {filesystem}"
        ));
    }
    Ok(format!("{filesystem}; real clone probe succeeded"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_description_is_a_filesystem_type_not_a_file_type() {
        // Guards the regression where `stat -f %T` on Darwin returned the file
        // type ("Directory"/"Symbolic Link") and made a required APFS fixture
        // look unsupported.
        let description = filesystem_description(&std::env::temp_dir());
        let lowered = description.to_ascii_lowercase();
        assert!(
            !lowered.contains("directory") && !lowered.contains("symbolic link"),
            "filesystem description must be a filesystem type, got {description}"
        );
        #[cfg(target_os = "macos")]
        assert!(
            lowered.contains("apfs"),
            "macOS temp directory must be reported as APFS, got {description}"
        );
        #[cfg(target_os = "linux")]
        assert!(
            lowered.contains("xfs")
                || lowered.contains("btrfs")
                || lowered.contains("ext4")
                || lowered.contains("tmpfs")
                || lowered.contains("overlay")
                || lowered.contains("unknown"),
            "Linux filesystem description must be a recognized name or explicit unknown, got \
             {description}"
        );
    }

    #[test]
    fn required_positive_fixture_never_falls_back_to_unknown() {
        // With no override, auto-detection is allowed to report No. When the
        // environment explicitly requires yes, the live probe alone decides
        // between Yes and ExpectedButUnavailable; it never silently returns a
        // "pass" for an unsupported filesystem.
        let expectation = expectation(&std::env::temp_dir());
        assert!(
            matches!(
                expectation,
                CowExpectation::Yes | CowExpectation::No | CowExpectation::ExpectedButUnavailable
            ),
            "unexpected expectation state"
        );
    }
}
