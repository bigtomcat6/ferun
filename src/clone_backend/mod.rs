//! Verified native clone-backend dispatch.
//!
//! Platform implementations live in `linux.rs`, `macos.rs`, and `windows.rs`
//! and expose the fixed `pub(super)` surface below. They are compiled only
//! when the `platform-backend` feature is enabled (the default). The feature
//! exists so embedders can build a read-only core without platform backends;
//! without it every platform reports `Unsupported` and dedupe never mutates.
//!
//! `support(path)` succeeds only when the filesystem/path pair supports a
//! verified native clone. `local(path)` succeeds only when the path is on a
//! local filesystem.
//!
//! The backend contract is platform-specific but common in effect:
//! * macOS stages a verified clone beside the destination and atomically
//!   renames it into place;
//! * Linux deduplicates extents in place; a later range error can leave some
//!   chunks shared but must leave destination bytes and metadata unchanged, so
//!   the core reports the operation as failed, never as fully shared;
//! * Windows uses validated block cloning where available.
//!
//! A successful return must preserve destination bytes and metadata and must
//! not leave a hard link. Callers never fall back to a physical byte copy.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(target_os = "linux", feature = "platform-backend"))]
mod linux;
#[cfg(all(target_os = "macos", feature = "platform-backend"))]
mod macos;
#[cfg(all(target_os = "windows", feature = "platform-backend"))]
pub(super) mod windows;

/// Clone `source` over `destination` using a verified native mechanism.
///
/// Implementations must return [`io::ErrorKind::Unsupported`] when the
/// filesystem cannot provide a native clone; callers never fall back to a
/// physical byte copy because that does not reclaim space.
pub(super) fn clone_pair(
    source: &Path,
    destination: &Path,
    excludes: &[PathBuf],
) -> io::Result<()> {
    #[cfg(all(target_os = "macos", feature = "platform-backend"))]
    {
        macos::clone_pair(source, destination, excludes)
    }
    #[cfg(not(all(target_os = "macos", feature = "platform-backend")))]
    {
        let _ = excludes;
        platform_clone(source, destination)
    }
}

/// Whether `path` supports a verified native clone.
pub(super) fn support(path: &Path) -> io::Result<()> {
    platform_support(path)
}

/// Whether `path` is on a local filesystem.
///
/// Network and unknown filesystems are rejected conservatively. Dedupe must
/// never clone across volumes, so callers additionally require equal volume
/// identity before grouping.
pub(super) fn local(path: &Path) -> io::Result<()> {
    platform_local(path)
}

#[derive(Default)]
pub(super) struct CleanupOutcome {
    pub(super) removed: Vec<PathBuf>,
    pub(super) errors: Vec<io::Error>,
}

/// Remove only permitted, Ferun-owned interrupted staging in `dir`.
///
/// The caller must hold the Cargo lock covering `dir`. Platforms without a
/// staging design return an empty outcome. After a removal, errors must never
/// hide paths that were already removed.
pub(super) fn cleanup(dir: &Path, excludes: &[PathBuf]) -> CleanupOutcome {
    #[cfg(all(target_os = "macos", feature = "platform-backend"))]
    {
        macos::cleanup(dir, excludes).unwrap_or_else(|error| CleanupOutcome {
            removed: Vec::new(),
            errors: vec![error],
        })
    }
    #[cfg(not(all(target_os = "macos", feature = "platform-backend")))]
    {
        let _ = (dir, excludes);
        CleanupOutcome::default()
    }
}

#[cfg(all(target_os = "linux", feature = "platform-backend"))]
fn platform_clone(source: &Path, destination: &Path) -> io::Result<()> {
    linux::clone_pair(source, destination)
}
#[cfg(all(target_os = "windows", feature = "platform-backend"))]
fn platform_clone(source: &Path, destination: &Path) -> io::Result<()> {
    windows::clone_pair(source, destination)
}
#[cfg(not(any(
    all(target_os = "linux", feature = "platform-backend"),
    all(target_os = "macos", feature = "platform-backend"),
    all(target_os = "windows", feature = "platform-backend")
)))]
fn platform_clone(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native clone backend is not integrated on this build",
    ))
}

#[cfg(all(target_os = "linux", feature = "platform-backend"))]
fn platform_support(path: &Path) -> io::Result<()> {
    linux::support(path)
}
#[cfg(all(target_os = "macos", feature = "platform-backend"))]
fn platform_support(path: &Path) -> io::Result<()> {
    macos::support(path)
}
#[cfg(all(target_os = "windows", feature = "platform-backend"))]
fn platform_support(path: &Path) -> io::Result<()> {
    windows::support(path)
}
#[cfg(not(any(
    all(target_os = "linux", feature = "platform-backend"),
    all(target_os = "macos", feature = "platform-backend"),
    all(target_os = "windows", feature = "platform-backend")
)))]
fn platform_support(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native clone backend is not integrated on this build",
    ))
}

#[cfg(all(target_os = "linux", feature = "platform-backend"))]
fn platform_local(path: &Path) -> io::Result<()> {
    linux::local(path)
}
#[cfg(all(target_os = "macos", feature = "platform-backend"))]
fn platform_local(path: &Path) -> io::Result<()> {
    macos::local(path)
}
#[cfg(all(target_os = "windows", feature = "platform-backend"))]
fn platform_local(path: &Path) -> io::Result<()> {
    windows::local(path)
}
#[cfg(not(any(
    all(target_os = "linux", feature = "platform-backend"),
    all(target_os = "macos", feature = "platform-backend"),
    all(target_os = "windows", feature = "platform-backend")
)))]
fn platform_local(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local-filesystem detection is not integrated on this build",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_platform_never_clones() {
        // With the backend feature off, both APIs report unsupported and
        // clone_pair refuses. With it on, platform tests exercise the real
        // clone.
        #[cfg(not(feature = "platform-backend"))]
        {
            assert_eq!(
                clone_pair(
                    Path::new("/nonexistent/a"),
                    Path::new("/nonexistent/b"),
                    &[]
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported
            );
            assert_eq!(
                support(Path::new("/nonexistent/a")).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        #[cfg(not(feature = "platform-backend"))]
        let _ = PathBuf::new();
        #[cfg(feature = "platform-backend")]
        let _ = PathBuf::new();
    }
}
