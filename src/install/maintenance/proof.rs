//! Zero-change proof for a typed pre-mutation refusal.
//!
//! The maintenance layer snapshots the protected target/build tree immediately
//! before an operation and again after it returned a typed refusal. A refusal is
//! accepted as `refused-no-change` only when both snapshots are equal across the
//! anchored metadata surface:
//!
//! * every relative path and path type (file, directory, symlink, other);
//! * `st_dev`, `st_ino`, `st_nlink`, `st_size` and nanosecond mtime and ctime;
//! * directory entries, including names added or removed during the run;
//! * raw symlink targets (never the link destination).
//!
//! This is a **metadata proof**: regular-file payload bytes are never read. A
//! same-size rewrite that also restores mtime is still detected because the
//! write changes ctime, and ctime cannot be set from user space; an inode
//! replacement is caught by `st_ino`/`st_ctime`. The aggregate digest is named
//! [`ALGORITHM`] so it can never be mistaken for a payload digest.
//!
//! Traversal is anchored to one opened protected root and every descendant is
//! reached with `openat`/`fstatat` relative to an already-held directory handle.
//! No child is re-opened through a full path, so a swapped ancestor cannot
//! redirect a later read. Symlinks are never followed. Unreadable, replaced, or
//! unstable paths fail closed: a failed snapshot is a genuine maintenance error,
//! not proof that nothing changed. Known Cargo lock files are counted so the
//! proof explicitly covers the root and lock surface.

use crate::gc::G4Mutation;
use serde::Serialize;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Aggregate metadata-digest algorithm name.
///
/// The digest covers only the anchored metadata record (paths, types, device/
/// inode/link/size identity, nanosecond mtime and ctime, directory entries, and
/// raw link endpoints). It is deliberately not called `blake3`: the unchanged
/// name must identify that regular-file payload bytes are not part of it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub const ALGORITHM: &str = "blake3-anchored-metadata-v1";

/// Strong digest and count summary for one snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeDigest {
    pub algorithm: &'static str,
    pub digest: String,
    pub entries: u64,
    pub files: u64,
    pub directories: u64,
    pub links: u64,
    pub bytes: u64,
    pub locks: u64,
}

/// Equality proof carried by a `refused-no-change` maintenance outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZeroChangeProof {
    pub operation: String,
    pub target: PathBuf,
    pub scope: Vec<PathBuf>,
    pub includes_roots_and_locks: bool,
    pub before: TreeDigest,
    pub after: TreeDigest,
    pub equal: bool,
}

/// A full snapshot. Entries remain in memory so equality is checked on every
/// recorded field, not only on the aggregate digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    roots: Vec<PathBuf>,
    entries: Vec<Entry>,
    digest: TreeDigest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    relative: PathBuf,
    version: Identity,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    content: Content,
    dir_entries: Vec<Vec<u8>>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Directory,
    Symlink,
    Other,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    None,
    /// Raw link endpoint. Never the link destination.
    Link(Vec<u8>),
}

impl Snapshot {
    /// Capture the given existing root without following links.
    #[cfg_attr(
        not(all(test, any(target_os = "linux", target_os = "macos"))),
        allow(dead_code)
    )]
    pub fn capture(roots: &[PathBuf]) -> Result<Self, String> {
        capture_impl(roots, None)
    }

    /// Capture a snapshot that must resolve to the exact expected root inode.
    /// This binds a discovery candidate's pre-mutation baseline to the identity
    /// observed before it was admitted instead of accepting a replacement as a
    /// fresh baseline.
    pub fn capture_expecting(
        roots: &[PathBuf],
        expected: Option<(u64, u64)>,
    ) -> Result<Self, String> {
        capture_impl(roots, expected)
    }

    /// Compare against a projection of the original tree, not against the
    /// planner's intended deletions or a blanket quarantine/path exemption.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn verify_g4(&self, after: &Self, effects: &G4Mutation) -> Result<(), String> {
        let same_scope = self.roots == after.roots;
        let [root] = self.roots.as_slice() else {
            return Err("G4 proof needs one exact target".into());
        };
        if !same_scope {
            return Err("G4 proof target changed".into());
        }
        let full = |entry: &Entry| root.join(&entry.relative);
        let mut expected = self.entries.clone();
        for path in effects.removed.iter().chain(&effects.created_bases) {
            let parent = path.parent().ok_or("G4 effect has no parent")?;
            let entry = expected
                .iter_mut()
                .find(|entry| full(entry) == parent)
                .ok_or_else(|| format!("G4 parent missing: {}", parent.display()))?;
            let name = path_bytes(Path::new(
                path.file_name().ok_or("G4 effect has no basename")?,
            ))
            .to_vec();
            if effects.removed.contains(path) {
                let index = entry.dir_entries.binary_search(&name).map_err(|_| {
                    format!("removed G4 unit was not in baseline: {}", path.display())
                })?;
                entry.dir_entries.remove(index);
            } else {
                let Err(index) = entry.dir_entries.binary_search(&name) else {
                    return Err(format!(
                        "new G4 base was already present: {}",
                        path.display()
                    ));
                };
                entry.dir_entries.insert(index, name);
            }
        }
        let mut removed_links = BTreeMap::<_, u64>::new();
        expected.retain(|entry| {
            let removed = full(entry)
                .ancestors()
                .any(|path| effects.removed.contains(path));
            if removed && entry.version.kind == Kind::File && entry.version.nlink > 1 {
                *removed_links
                    .entry((entry.version.dev, entry.version.ino))
                    .or_default() += 1;
            }
            !removed
        });
        for entry in &mut expected {
            let key = (entry.version.dev, entry.version.ino);
            let Some(count) = removed_links.get(&key) else {
                continue;
            };
            let Some(version) = effects.linked_files.get(&key).map(Identity::from_meta) else {
                return Err(format!(
                    "G4 unlink of a surviving inode was not recorded: {}",
                    full(entry).display()
                ));
            };
            let mut expected_version = entry.version;
            expected_version.nlink = expected_version
                .nlink
                .checked_sub(*count)
                .ok_or("G4 removed more inode links than observed")?;
            expected_version.ctime_ns = version.ctime_ns;
            if version != expected_version {
                return Err(format!(
                    "G4 surviving hard link metadata changed unexpectedly: {}",
                    full(entry).display()
                ));
            }
            entry.version = version;
        }
        for (path, metadata) in &effects.directories {
            let version = Identity::from_meta(metadata);
            if version.kind != Kind::Directory {
                return Err(format!("G4 changed a non-directory: {}", path.display()));
            }
            if effects.created_bases.contains(path) {
                expected.push(Entry {
                    relative: path
                        .strip_prefix(root)
                        .map_err(|_| "G4 base outside proof target")?
                        .to_owned(),
                    version,
                    content: Content::None,
                    dir_entries: Vec::new(),
                });
            } else {
                let entry = expected
                    .iter_mut()
                    .find(|entry| full(entry) == *path)
                    .ok_or_else(|| format!("recorded G4 directory missing: {}", path.display()))?;
                // The recorded post-action metadata may only explain the
                // changes a child removal can cause. Identity, permission,
                // and ownership must still equal the pre-G4 baseline; they
                // are never rebaselined to whatever the ordinary action left
                // behind.
                if (
                    entry.version.kind,
                    entry.version.dev,
                    entry.version.ino,
                    entry.version.mode,
                    entry.version.uid,
                    entry.version.gid,
                ) != (
                    version.kind,
                    version.dev,
                    version.ino,
                    version.mode,
                    version.uid,
                    version.gid,
                ) {
                    return Err(format!(
                        "G4 changed durable directory metadata for {}: {:?}",
                        path.display(),
                        version
                    ));
                }
                let mut attributed = entry.version;
                attributed.nlink = version.nlink;
                attributed.mtime_ns = version.mtime_ns;
                attributed.ctime_ns = version.ctime_ns;
                attributed.size = version.size;
                entry.version = attributed;
            }
        }
        expected.sort_by(|a, b| a.relative.cmp(&b.relative));
        if expected != after.entries {
            return Err("protected tree differs from the exact recorded G4 changes".into());
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn verify_g4(&self, _after: &Self, _effects: &G4Mutation) -> Result<(), String> {
        Err("G4 proof is unavailable on this platform".into())
    }

    /// Build a proof only when both snapshots cover the same roots and are
    /// exactly equal. Any difference is an error, never an `equal: false`
    /// success.
    pub fn prove_equal(
        operation: &str,
        target: &Path,
        before: &Self,
        after: &Self,
    ) -> Result<ZeroChangeProof, String> {
        if before.roots != after.roots {
            return Err(format!(
                "{operation} proof scope changed: before {:?}, after {:?}",
                before.roots, after.roots
            ));
        }
        if !before.roots.iter().any(|root| root == target) {
            return Err(format!(
                "{operation} proof scope {:?} does not contain the target {}",
                before.roots,
                target.display()
            ));
        }
        if before.digest != after.digest || before.entries != after.entries {
            return Err(format!(
                "{operation} changed the protected target/build tree at {}: before {} ({} \
                 entries), after {} ({} entries)",
                target.display(),
                before.digest.digest,
                before.digest.entries,
                after.digest.digest,
                after.digest.entries
            ));
        }
        Ok(ZeroChangeProof {
            operation: operation.to_owned(),
            target: target.to_path_buf(),
            scope: before.roots.clone(),
            includes_roots_and_locks: true,
            before: before.digest.clone(),
            after: after.digest.clone(),
            equal: true,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn capture_impl(roots: &[PathBuf], expected_root: Option<(u64, u64)>) -> Result<Snapshot, String> {
    capture_with_post_walk(roots, expected_root, || {})
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn capture_with_post_walk(
    roots: &[PathBuf],
    expected_root: Option<(u64, u64)>,
    post_walk: impl FnOnce(),
) -> Result<Snapshot, String> {
    use std::os::fd::AsRawFd;

    if roots.len() != 1 {
        return Err(format!(
            "zero-change proof requires exactly one root, got {}",
            roots.len()
        ));
    }
    let canonical = std::fs::canonicalize(&roots[0]).map_err(|error| {
        format!(
            "cannot canonicalize proof root {}: {error}",
            roots[0].display()
        )
    })?;
    let expected = std::fs::symlink_metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect proof root {} without following links: {error}",
            canonical.display()
        )
    })?;
    let expected_identity = Identity::from_meta(&expected);
    if expected_identity.kind != Kind::Directory {
        return Err(format!(
            "proof root {} is not a directory",
            canonical.display()
        ));
    }
    let root = open_dir_path(&canonical)?;
    let opened =
        fstat_fd(root.as_raw_fd()).map_err(|error| format!("cannot fstat proof root: {error}"))?;
    if opened != expected_identity {
        return Err(format!(
            "proof root {} changed between inspection and opening",
            canonical.display()
        ));
    }
    if let Some((dev, ino)) = expected_root
        && (opened.dev != dev || opened.ino != ino)
    {
        return Err(format!(
            "proof root {} does not match the expected target identity",
            canonical.display()
        ));
    }

    let mut entries = Vec::new();
    capture_directory(root.as_raw_fd(), Path::new(""), &mut entries)?;
    post_walk();
    // Recheck exactly the recorded paths from the same root, without listing
    // directories or reading contents again. Per-file checks during hashing
    // alone miss an earlier file changing while later entries are scanned.
    recheck_entries(
        root.as_raw_fd(),
        &entries[0],
        &mut entries[1..].iter().peekable(),
    )?;

    let final_fd = fstat_fd(root.as_raw_fd())
        .map_err(|error| format!("cannot re-fstat proof root: {error}"))?;
    if final_fd != expected_identity {
        return Err(format!(
            "proof root {} changed while it was scanned",
            canonical.display()
        ));
    }
    let final_path = std::fs::symlink_metadata(&canonical).map_err(|error| {
        format!(
            "cannot re-inspect proof root {}: {error}",
            canonical.display()
        )
    })?;
    if Identity::from_meta(&final_path) != expected_identity {
        return Err(format!(
            "proof root {} was replaced while it was scanned",
            canonical.display()
        ));
    }
    drop(root);

    entries.sort_by(|left, right| left.relative.cmp(&right.relative));

    let mut hasher = blake3::Hasher::new();
    let mut digest = TreeDigest {
        algorithm: ALGORITHM,
        digest: String::new(),
        entries: 0,
        files: 0,
        directories: 0,
        links: 0,
        bytes: 0,
        locks: 0,
    };
    for entry in &entries {
        let Identity {
            kind,
            dev,
            ino,
            nlink,
            mtime_ns,
            ctime_ns,
            size,
            ..
        } = entry.version;
        feed_str(&mut hasher, "entry");
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            feed_u64(&mut hasher, u64::from(entry.version.mode));
            feed_u64(&mut hasher, u64::from(entry.version.uid));
            feed_u64(&mut hasher, u64::from(entry.version.gid));
        }
        feed_bytes(&mut hasher, path_bytes(&entry.relative));
        feed_u8(&mut hasher, kind_byte(kind));
        feed_u64(&mut hasher, dev);
        feed_u64(&mut hasher, ino);
        feed_u64(&mut hasher, nlink);
        feed_i128(&mut hasher, mtime_ns);
        feed_i128(&mut hasher, ctime_ns);
        feed_u64(&mut hasher, size);
        match &entry.content {
            Content::None => {
                feed_u8(&mut hasher, 0);
            }
            Content::Link(target) => {
                feed_u8(&mut hasher, 2);
                feed_bytes(&mut hasher, target);
            }
        }
        feed_u64(&mut hasher, entry.dir_entries.len() as u64);
        for name in &entry.dir_entries {
            feed_bytes(&mut hasher, name);
        }
        digest.entries += 1;
        match kind {
            Kind::File => {
                digest.files += 1;
                digest.bytes = digest.bytes.saturating_add(size);
            }
            Kind::Directory => digest.directories += 1,
            Kind::Symlink => {
                digest.links += 1;
                digest.bytes = digest.bytes.saturating_add(size);
            }
            Kind::Other => {}
        }
        if let Some(name) = entry.relative.file_name().and_then(|name| name.to_str())
            && is_lock_name(name)
        {
            digest.locks += 1;
        }
    }
    digest.digest = hasher.finalize().to_hex().to_string();
    Ok(Snapshot {
        roots: vec![canonical],
        entries,
        digest,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn capture_directory(
    dir_fd: std::os::fd::RawFd,
    relative: &Path,
    entries: &mut Vec<Entry>,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let identity = fstat_fd(dir_fd)
        .map_err(|error| format!("cannot fstat directory {}: {error}", relative.display()))?;
    if identity.kind != Kind::Directory {
        return Err(format!(
            "directory {} changed type while it was scanned",
            relative.display()
        ));
    }
    let names = read_directory_entries(dir_fd)
        .map_err(|error| format!("cannot read directory {}: {error}", relative.display()))?;
    let dir_entries: Vec<Vec<u8>> = names.iter().map(|name| name.as_bytes().to_vec()).collect();

    entries.push(Entry {
        relative: relative.to_path_buf(),
        version: identity,
        content: Content::None,
        dir_entries: dir_entries.clone(),
    });

    for name in &names {
        let metadata = fstatat_no_follow(dir_fd, name).map_err(|error| {
            format!(
                "cannot inspect {} under {}: {error}",
                name.to_string_lossy(),
                relative.display()
            )
        })?;
        let child_identity = Identity::from_stat(&metadata);
        let child_relative = relative.join(name);
        match child_identity.kind {
            Kind::Directory => {
                let child = openat_dir(dir_fd, name).map_err(|error| {
                    format!(
                        "cannot open directory {} without following links: {error}",
                        child_relative.display()
                    )
                })?;
                let opened = fstat_fd(child.as_raw_fd()).map_err(|error| {
                    format!(
                        "cannot fstat directory {}: {error}",
                        child_relative.display()
                    )
                })?;
                if opened != child_identity {
                    return Err(format!(
                        "directory {} was replaced before it was scanned",
                        child_relative.display()
                    ));
                }
                capture_directory(child.as_raw_fd(), &child_relative, entries)?;
                let after = fstatat_no_follow(dir_fd, name).map_err(|error| {
                    format!(
                        "cannot re-inspect directory {}: {error}",
                        child_relative.display()
                    )
                })?;
                if Identity::from_stat(&after) != child_identity {
                    return Err(format!(
                        "directory {} changed while it was scanned",
                        child_relative.display()
                    ));
                }
            }
            Kind::File => {
                let opened = verify_file_at(dir_fd, name, &child_identity).map_err(|error| {
                    format!("cannot verify {}: {error}", child_relative.display())
                })?;
                if opened != child_identity {
                    return Err(format!(
                        "file {} was replaced before it was verified",
                        child_relative.display()
                    ));
                }
                let after = fstatat_no_follow(dir_fd, name).map_err(|error| {
                    format!(
                        "cannot re-inspect file {}: {error}",
                        child_relative.display()
                    )
                })?;
                if Identity::from_stat(&after) != child_identity {
                    return Err(format!(
                        "file {} changed while it was verified",
                        child_relative.display()
                    ));
                }
                entries.push(Entry {
                    relative: child_relative,
                    version: child_identity,
                    content: Content::None,
                    dir_entries: Vec::new(),
                });
            }
            Kind::Symlink => {
                let target = read_link_at(dir_fd, name).map_err(|error| {
                    format!(
                        "cannot read raw link target {}: {error}",
                        child_relative.display()
                    )
                })?;
                let after = fstatat_no_follow(dir_fd, name).map_err(|error| {
                    format!(
                        "cannot re-inspect link {}: {error}",
                        child_relative.display()
                    )
                })?;
                if Identity::from_stat(&after) != child_identity {
                    return Err(format!(
                        "link {} changed while it was read",
                        child_relative.display()
                    ));
                }
                entries.push(Entry {
                    relative: child_relative,
                    version: child_identity,
                    content: Content::Link(target),
                    dir_entries: Vec::new(),
                });
            }
            Kind::Other => {
                entries.push(Entry {
                    relative: child_relative,
                    version: child_identity,
                    content: Content::None,
                    dir_entries: Vec::new(),
                });
            }
        }
    }

    let after_identity = fstat_fd(dir_fd)
        .map_err(|error| format!("cannot re-fstat directory {}: {error}", relative.display()))?;
    if after_identity != identity {
        return Err(format!(
            "directory {} changed while it was scanned",
            relative.display()
        ));
    }
    let after_names = read_directory_entries(dir_fd)
        .map_err(|error| format!("cannot re-read directory {}: {error}", relative.display()))?;
    if after_names
        .iter()
        .map(|name| name.as_bytes().to_vec())
        .ne(dir_entries)
    {
        return Err(format!(
            "directory {} entries changed while it was scanned",
            relative.display()
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn recheck_entries(
    dir_fd: std::os::fd::RawFd,
    directory: &Entry,
    remaining: &mut std::iter::Peekable<std::slice::Iter<'_, Entry>>,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let inspect_dir = || {
        fstat_fd(dir_fd).map_err(|error| {
            format!(
                "cannot recheck directory {}: {error}",
                directory.relative.display()
            )
        })
    };
    if inspect_dir()? != directory.version {
        return Err(format!(
            "directory {} changed after the content walk",
            directory.relative.display()
        ));
    }
    // capture_directory records entries in preorder, before the digest sort.
    while let Some(entry) =
        remaining.next_if(|entry| entry.relative.parent() == Some(&directory.relative))
    {
        let name = entry.relative.file_name().expect("recorded child name");
        let metadata = fstatat_no_follow(dir_fd, name).map_err(|error| {
            format!("cannot recheck entry {}: {error}", entry.relative.display())
        })?;
        if Identity::from_stat(&metadata) != entry.version {
            return Err(format!(
                "entry {} changed after the content walk",
                entry.relative.display()
            ));
        }
        if entry.version.kind == Kind::Directory {
            let child = openat_dir(dir_fd, name).map_err(|error| {
                format!(
                    "cannot reopen directory {}: {error}",
                    entry.relative.display()
                )
            })?;
            recheck_entries(child.as_raw_fd(), entry, remaining)?;
        }
    }
    if inspect_dir()? != directory.version {
        return Err(format!(
            "directory {} changed during the final recheck",
            directory.relative.display()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    dev: u64,
    ino: u64,
    nlink: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    size: u64,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kind: Kind,
    /// Durable permission and ownership fields. G4 may only change directory
    /// timestamps, link counts, and size through its own child removals; a
    /// mode/uid/gid change is never attributable to a unit eviction.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mode: u32,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    uid: u32,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    gid: u32,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Identity {
    // libc field widths differ across Unix targets; `From` is identity on the
    // wider ones and a widening conversion on the narrower ones.
    #[allow(clippy::useless_conversion)]
    fn from_stat(stat: &libc::stat) -> Self {
        Self {
            dev: {
                #[cfg(target_os = "macos")]
                {
                    stat.st_dev as u64
                }
                #[cfg(not(target_os = "macos"))]
                {
                    stat.st_dev
                }
            },
            ino: u64::from(stat.st_ino),
            nlink: u64::from(stat.st_nlink),
            mtime_ns: i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec),
            ctime_ns: i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec),
            size: if stat.st_size < 0 {
                0
            } else {
                stat.st_size as u64
            },
            kind: Kind::from_mode(stat.st_mode),
            #[cfg(target_os = "macos")]
            mode: stat.st_mode as u32,
            #[cfg(not(target_os = "macos"))]
            mode: stat.st_mode,
            uid: stat.st_uid,
            gid: stat.st_gid,
        }
    }

    fn from_meta(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            size: meta.size(),
            kind: Kind::from_file_type(meta.file_type()),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }
}

pub(super) fn audit_version(path: &Path) -> std::io::Result<Option<Identity>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(Identity::from_meta(&meta))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Kind {
    fn from_mode(mode: libc::mode_t) -> Self {
        match u64::from(mode) & u64::from(libc::S_IFMT) {
            value if value == u64::from(libc::S_IFREG) => Self::File,
            value if value == u64::from(libc::S_IFDIR) => Self::Directory,
            value if value == u64::from(libc::S_IFLNK) => Self::Symlink,
            _ => Self::Other,
        }
    }

    fn from_file_type(file_type: std::fs::FileType) -> Self {
        if file_type.is_symlink() {
            Self::Symlink
        } else if file_type.is_dir() {
            Self::Directory
        } else if file_type.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn read_directory_entries(
    dir_fd: std::os::fd::RawFd,
) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let mut names = read_directory_entries_with(dir_fd, |bytes, _| {
        std::ffi::OsString::from_vec(bytes.to_vec())
    })?;
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn read_directory_entries_with<T>(
    dir_fd: std::os::fd::RawFd,
    mut entry_value: impl FnMut(&[u8], libc::ino_t) -> T,
) -> std::io::Result<Vec<T>> {
    use std::ffi::CStr;

    let dot = std::ffi::CString::new(".").expect("dot has no NUL");
    let fd = unsafe {
        libc::openat(
            dir_fd,
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let mut entries = Vec::new();
    let mut result = Ok(());
    loop {
        unsafe { *errno_location() = 0 };
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let errno = unsafe { *errno_location() };
            if errno != 0 {
                result = Err(std::io::Error::from_raw_os_error(errno));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entries.push(entry_value(bytes, unsafe { (*entry).d_ino }));
    }
    unsafe { libc::closedir(dir) };
    result.map(|()| entries)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_path(path: &Path) -> Result<std::os::fd::OwnedFd, String> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("proof root {} contains a NUL", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open proof root {} without following links: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn openat_dir(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
) -> Result<std::os::fd::OwnedFd, std::io::Error> {
    use std::os::fd::FromRawFd;

    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn openat_file(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
) -> Result<std::os::fd::OwnedFd, std::io::Error> {
    use std::os::fd::FromRawFd;

    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fstat_fd(fd: std::os::fd::RawFd) -> std::io::Result<Identity> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok(Identity::from_stat(&stat))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fstatat_no_follow(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
) -> std::io::Result<libc::stat> {
    let c_name = cstring(name)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_file_at(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
    expected: &Identity,
) -> Result<Identity, String> {
    use std::os::fd::AsRawFd;

    let file = openat_file(dir_fd, name)
        .map_err(|error| format!("cannot open without following links: {error}"))?;
    let opened = fstat_fd(file.as_raw_fd())
        .map_err(|error| format!("cannot fstat after opening: {error}"))?;
    if opened != *expected || opened.kind != Kind::File {
        return Err("path changed type or identity before it was verified".to_owned());
    }
    // No payload read happens here. The opened handle is only used to bind the
    // name to the recorded identity; ctime/size/inode changes remain visible on
    // the post-walk and in-between snapshot checks.
    let after = fstat_fd(file.as_raw_fd())
        .map_err(|error| format!("cannot fstat after verify: {error}"))?;
    if after != opened {
        return Err("file changed while it was being verified".to_owned());
    }
    Ok(opened)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_link_at(dir_fd: std::os::fd::RawFd, name: &std::ffi::OsStr) -> std::io::Result<Vec<u8>> {
    let c_name = cstring(name)?;
    let mut buffer = vec![0_u8; 256];
    loop {
        let read = unsafe {
            libc::readlinkat(
                dir_fd,
                c_name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if read < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let read = read as usize;
        if read < buffer.len() {
            buffer.truncate(read);
            return Ok(buffer);
        }
        if buffer.len() >= 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "link target is larger than 1 MiB",
            ));
        }
        buffer.resize(buffer.len() * 2, 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cstring(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path name contains NUL")
    })
}

#[cfg(target_os = "linux")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn capture_impl(_roots: &[PathBuf], _expected: Option<(u64, u64)>) -> Result<Snapshot, String> {
    Err(
        "zero-change proof requires anchored Unix directory-handle traversal; refusing to infer \
         equality on this platform"
            .to_owned(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn kind_byte(kind: Kind) -> u8 {
    match kind {
        Kind::File => 1,
        Kind::Directory => 2,
        Kind::Symlink => 3,
        Kind::Other => 4,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_lock_name(name: &str) -> bool {
    matches!(
        name,
        ".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock" | ".cargo-target-lock"
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn path_bytes(path: &Path) -> &[u8] {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn feed_str(hasher: &mut blake3::Hasher, value: &str) {
    feed_bytes(hasher, value.as_bytes());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn feed_bytes(hasher: &mut blake3::Hasher, value: &[u8]) {
    feed_u64(hasher, value.len() as u64);
    hasher.update(value);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn feed_u8(hasher: &mut blake3::Hasher, value: u8) {
    hasher.update(&[value]);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn feed_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn feed_i128(hasher: &mut blake3::Hasher, value: i128) {
    hasher.update(&value.to_le_bytes());
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn canonical(dir: &tempfile::TempDir) -> PathBuf {
        std::fs::canonicalize(dir.path()).unwrap()
    }

    fn snapshot(root: &Path) -> Snapshot {
        Snapshot::capture(&[root.to_path_buf()]).unwrap()
    }

    #[test]
    fn identical_tree_proves_zero_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::write(dir.path().join("file"), b"same").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::os::unix::fs::symlink("file", dir.path().join("link")).unwrap();
        let before = snapshot(&root);
        let after = snapshot(&root);
        let proof = Snapshot::prove_equal("dedupe", &root, &before, &after).expect("equal proof");
        assert!(proof.equal);
        assert!(proof.includes_roots_and_locks);
        assert_eq!(proof.before.algorithm, ALGORITHM);
        assert_eq!(proof.before.algorithm, "blake3-anchored-metadata-v1");
        assert_eq!(proof.before.files, 1);
        assert_eq!(proof.before.directories, 2);
        assert_eq!(proof.before.links, 1);
    }

    /// A same-size rewrite that restores mtime is caught between captures: the
    /// metadata proof relies on ctime, which a user-space write cannot roll back.
    #[test]
    fn same_size_rewrite_with_restored_mtime_is_detected_between_captures() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let file = dir.path().join("file");
        std::fs::write(&file, b"AAAA").unwrap();
        let before = snapshot(&root);
        let mut handle = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
        let mtime = handle.metadata().unwrap().modified().unwrap();
        use std::io::{Seek, SeekFrom, Write as _};
        handle.seek(SeekFrom::Start(0)).unwrap();
        handle.write_all(b"BBBB").unwrap();
        handle
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        assert_eq!(handle.metadata().unwrap().modified().unwrap(), mtime);
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 4);
        let after = snapshot(&root);
        let error = Snapshot::prove_equal("dedupe", &root, &before, &after).unwrap_err();
        assert!(
            error.contains("changed the protected target/build tree"),
            "{error}"
        );
    }

    /// An inode replacement with identical size and restored mtime is caught by
    /// the recorded device/inode identity.
    #[test]
    fn same_size_replace_with_restored_mtime_is_detected_between_captures() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let file = dir.path().join("file");
        std::fs::write(&file, b"AAAA").unwrap();
        let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
        let before = snapshot(&root);
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"BBBB").unwrap();
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .open(&replacement)
            .unwrap();
        opened
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        drop(opened);
        std::fs::rename(&replacement, &file).unwrap();
        let after = snapshot(&root);
        assert!(Snapshot::prove_equal("dedupe", &root, &before, &after).is_err());
    }

    /// The same-size rewrite with restored mtime that lands *during* one capture
    /// (between the content walk and the post-walk recheck) is also rejected.
    #[test]
    fn same_size_rewrite_with_restored_mtime_is_detected_during_capture() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::create_dir(root.join("a")).unwrap();
        let path = root.join("a/first");
        std::fs::write(&path, b"AAAA").unwrap();
        std::fs::write(root.join("z-last"), b"later").unwrap();
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mtime = file.metadata().unwrap().modified().unwrap();
        let result = capture_with_post_walk(&[root], None, || {
            use std::io::{Seek, SeekFrom, Write as _};
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(b"BBBB").unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
            assert_eq!(file.metadata().unwrap().modified().unwrap(), mtime);
        });
        assert!(result.unwrap_err().contains("a/first"));
    }

    /// The metadata proof never reads payload bytes; the scratch benchmark branch
    /// asserts that against the former content-hashing implementation.
    #[test]
    fn metadata_proof_snapshot_is_stable_without_payload_reads() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::write(dir.path().join("file"), vec![0x41_u8; 4096]).unwrap();
        let before = snapshot(&root);
        let after = snapshot(&root);
        assert_eq!(before.digest, after.digest);
        assert_eq!(before.digest.algorithm, ALGORITHM);
    }

    #[test]
    fn changed_file_bytes_fail_the_proof() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let file = dir.path().join("file");
        std::fs::write(&file, b"before").unwrap();
        let before = snapshot(&root);
        std::fs::write(&file, b"after!").unwrap();
        let after = snapshot(&root);
        let error = Snapshot::prove_equal("dedupe", &root, &before, &after).unwrap_err();
        assert!(
            error.contains("changed the protected target/build tree"),
            "{error}"
        );
    }

    #[test]
    fn changed_link_target_fails_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::write(dir.path().join("one"), b"1").unwrap();
        std::fs::write(dir.path().join("two"), b"2").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("one", &link).unwrap();
        let before = snapshot(&root);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("two", &link).unwrap();
        let after = snapshot(&root);
        assert!(Snapshot::prove_equal("dedupe", &root, &before, &after).is_err());
    }

    #[test]
    fn changed_mtime_fails_the_proof_even_with_identical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let file = dir.path().join("file");
        std::fs::write(&file, b"same").unwrap();
        let before = snapshot(&root);
        let opened = std::fs::OpenOptions::new().read(true).open(&file).unwrap();
        opened
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(SystemTime::now() - std::time::Duration::from_secs(60)),
            )
            .unwrap();
        let after = snapshot(&root);
        assert!(Snapshot::prove_equal("dedupe", &root, &before, &after).is_err());
    }

    #[test]
    fn review_regression_snapshot_rechecks_early_file_with_restored_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::create_dir(root.join("a")).unwrap();
        let path = root.join("a/first");
        std::fs::write(&path, b"old").unwrap();
        std::fs::write(root.join("z-last"), b"later").unwrap();
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mtime = file.metadata().unwrap().modified().unwrap();
        let result = capture_with_post_walk(&[root], None, || {
            use std::io::Write as _;
            file.write_all(b"new").unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
            assert_eq!(file.metadata().unwrap().modified().unwrap(), mtime);
        });
        assert!(result.unwrap_err().contains("a/first"));
    }

    #[test]
    fn added_directory_entry_fails_the_proof() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        std::fs::write(dir.path().join("file"), b"same").unwrap();
        let before = snapshot(&root);
        std::fs::write(dir.path().join("new"), b"new").unwrap();
        let after = snapshot(&root);
        assert!(Snapshot::prove_equal("gc", &root, &before, &after).is_err());
    }

    #[test]
    fn empty_scope_is_rejected() {
        let error = Snapshot::capture(&[]).unwrap_err();
        assert!(error.contains("exactly one root"), "{error}");
    }

    #[test]
    fn g4_never_rebaselines_an_unrelated_directory_mode_change() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let profile = root.join("profile");
        std::fs::create_dir(&profile).unwrap();
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o755)).unwrap();
        let before = snapshot(&root);
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o700)).unwrap();
        let recorded = std::fs::symlink_metadata(&profile).unwrap();
        let after = snapshot(&root);
        let mut effects = G4Mutation::default();
        effects.directories.insert(profile.clone(), recorded);
        let error = before.verify_g4(&after, &effects).unwrap_err();
        assert!(
            error.contains("durable directory metadata") && error.contains("profile"),
            "an unrelated permission change must never be accepted as an expected G4 directory              change: {error}"
        );
    }

    #[cfg(unix)]
    fn set_tree_mtime(path: &Path, time: SystemTime) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        if meta.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                set_tree_mtime(&entry.unwrap().path(), time);
            }
        }
        std::fs::OpenOptions::new()
            .read(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(time))
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn real_g4_eviction_still_proves_exactly_with_durable_directory_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let worktree = canonical(&dir);
        let target = worktree.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let add_unit = |profile: &Path, hash: &str, token: u64, time: SystemTime| {
            let unit = profile.join("build/probe").join(hash);
            std::fs::create_dir_all(unit.join("out")).unwrap();
            std::fs::create_dir_all(unit.join("fingerprint")).unwrap();
            std::fs::write(unit.join("fingerprint/lib-probe"), hash.as_bytes()).unwrap();
            std::fs::write(
                unit.join("fingerprint/lib-probe.json"),
                format!(r#"{{"rustc":{token},"deps":[]}}"#),
            )
            .unwrap();
            std::fs::write(unit.join("out/libprobe.rlib"), b"rlib").unwrap();
            set_tree_mtime(&unit, time);
            unit
        };
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
        let current = SystemTime::now();
        for profile in ["debug", "release"] {
            let profile = target.join(profile);
            std::fs::create_dir(&profile).unwrap();
            for lock in crate::lock::LOCK_NAMES {
                std::fs::write(profile.join(lock), b"").unwrap();
            }
            let old_unit = add_unit(&profile, "aaaaaaaaaaaaaaaa", 1001, old);
            assert!(old_unit.is_dir());
        }
        let release = target.join("release");
        let new_unit = add_unit(&release, "bbbbbbbbbbbbbbbb", 2002, current);
        let before = snapshot(&target);
        let audit = worktree.join("g4-audit.jsonl");
        let resolved = crate::roots::resolve_for_apply(std::slice::from_ref(&target)).unwrap();
        let (report, effects) = crate::gc::run_g4_only(
            &resolved,
            &crate::config::Config::default(),
            &crate::gc::GcOptions {
                apply: true,
                audit: Some(audit),
            },
            &target,
            &worktree,
        )
        .unwrap();
        assert_eq!(
            report.status,
            crate::report::RunStatus::Applied,
            "{report:#?}"
        );
        assert_eq!(report.totals.evicted.items, 2, "{report:#?}");
        assert!(new_unit.is_dir());
        let after = snapshot(&target);
        before
            .verify_g4(&after, &effects)
            .expect("a real G4 eviction must still prove its own directory effects exactly");
    }

    #[test]
    fn g4_accepts_only_the_directory_fields_its_own_removal_changed() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(&dir);
        let profile = root.join("profile");
        let unit = profile.join("unit");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::write(unit.join("artifact"), b"rlib").unwrap();
        let before = snapshot(&root);
        std::fs::remove_dir_all(&unit).unwrap();
        let recorded = std::fs::symlink_metadata(&profile).unwrap();
        let after = snapshot(&root);
        let mut effects = G4Mutation::default();
        effects.removed.insert(unit.clone());
        effects.directories.insert(profile.clone(), recorded);
        before
            .verify_g4(&after, &effects)
            .expect("an attributable child removal must still prove exactly");
    }
}
