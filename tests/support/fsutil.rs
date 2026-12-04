//! Filesystem helpers shared by the integration tests.
//!
//! The tests deliberately compare real bytes and real metadata rather than
//! trusting a summary produced by the tool under test.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub len: u64,
    pub mode: u32,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub nlink: u64,
    pub inode: u64,
    pub blocks: u64,
    pub digest: u128,
}

impl FileMeta {
    pub fn mtime(&self) -> (i64, i64) {
        (self.mtime_secs, self.mtime_nanos)
    }
}

pub fn digest_file(path: &Path) -> std::io::Result<u128> {
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0_u8; 128 * 1024];
    let mut first = 0xcbf2_9ce4_8422_2325_u64;
    let mut second = 0x9e37_79b9_7f4a_7c15_u64;
    let mut index: usize = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        for byte in buffer[..read].iter().copied() {
            first ^= u64::from(byte);
            first = first.wrapping_mul(0x0000_0100_0000_01b3);
            second ^= u64::from(byte) ^ (index as u64).rotate_left(17);
            second = second.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            second = second.rotate_left(7);
            index += 1;
        }
    }
    Ok((u128::from(first) << 64) | u128::from(second))
}

pub fn file_meta(path: &Path) -> std::io::Result<FileMeta> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let digest = digest_file(path)?;

    #[cfg(unix)]
    {
        Ok(FileMeta {
            len: metadata.len(),
            mode: metadata.mode(),
            mtime_secs: metadata.mtime(),
            mtime_nanos: metadata.mtime_nsec(),
            nlink: metadata.nlink(),
            inode: metadata.ino(),
            blocks: metadata.blocks(),
            digest,
        })
    }

    #[cfg(not(unix))]
    {
        let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let duration = modified
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Ok(FileMeta {
            len: metadata.len(),
            mode: 0,
            mtime_secs: duration.as_secs() as i64,
            mtime_nanos: i64::from(duration.subsec_nanos()),
            nlink: 1,
            inode: 0,
            blocks: 0,
            digest,
        })
    }
}

pub fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_into(root, &mut files);
    files.sort();
    files
}

/// Every regular file and directory below `root`, including transaction
/// directories. Symlink entries are listed but never followed.
#[cfg(target_os = "macos")]
pub fn walk_entries(root: &Path) -> Vec<PathBuf> {
    let mut entries = Vec::new();
    walk_entries_into(root, &mut entries);
    entries.sort();
    entries
}

#[cfg(target_os = "macos")]
fn walk_entries_into(root: &Path, entries: &mut Vec<PathBuf>) {
    let entries_iter = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries_iter.flatten() {
        let path = entry.path();
        entries.push(path.clone());
        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            walk_entries_into(&path, entries);
        }
    }
}

fn walk_into(root: &Path, files: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        if file_type.is_dir() {
            walk_into(&path, files);
        } else if file_type.is_file() {
            files.push(path);
        }
    }
}

pub fn snapshot_many(roots: &[PathBuf]) -> BTreeMap<PathBuf, FileMeta> {
    let mut result = BTreeMap::new();
    for root in roots {
        for path in walk_files(root) {
            if let Ok(meta) = file_meta(&path) {
                result.insert(path.clone(), meta);
            }
        }
    }
    result
}

pub fn removed_paths(
    before: &BTreeMap<PathBuf, FileMeta>,
    after: &BTreeMap<PathBuf, FileMeta>,
) -> Vec<PathBuf> {
    let mut removed = before
        .keys()
        .filter(|path| !after.contains_key(*path))
        .cloned()
        .collect::<Vec<_>>();
    removed.sort();
    removed
}

pub fn bytes_equal(left: &Path, right: &Path) -> bool {
    let left_bytes = match fs::read(left) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let right_bytes = match fs::read(right) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    left_bytes == right_bytes
}

/// Real shared-extent evidence for a Linux reflink/dedupe result.
///
/// `filefrag -v` reports the filesystem's FIEMAP flags; a deduplicated
/// destination carries `shared` extents. Returns `None` when the tool is
/// unavailable or cannot inspect the file, so callers can record an explicit
/// limitation instead of treating ordinary unchanged bytes as proof.
#[cfg(target_os = "linux")]
pub fn shared_extent_evidence(path: &Path) -> Option<bool> {
    let output = std::process::Command::new("filefrag")
        .arg("-v")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // FIEMAP prints `shared` in the flags column for extents whose refcount is
    // above one. Ignore the header, which never carries that flag.
    Some(
        text.lines()
            .skip_while(|line| !line.trim_start().starts_with("ext:"))
            .any(|line| line.to_ascii_lowercase().contains("shared")),
    )
}

#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    pub len: u64,
    pub paths: Vec<PathBuf>,
}

impl DuplicateGroup {
    /// Prefer a pair in different worktrees, then a pair within one worktree.
    pub fn representative_pair(&self) -> (PathBuf, PathBuf) {
        let first = self.paths[0].clone();
        let second = self
            .paths
            .iter()
            .skip(1)
            .find(|path| root_of(path) != root_of(&first))
            .cloned()
            .unwrap_or_else(|| self.paths[1].clone());
        (first, second)
    }
}

fn root_of(path: &Path) -> Option<PathBuf> {
    let target = path
        .components()
        .position(|component| component.as_os_str() == "target")?;
    let mut root = PathBuf::new();
    for component in path.components().take(target) {
        root.push(component);
    }
    Some(root)
}

/// Find byte-identical files that are plausibly Cargo build artifacts.
///
/// Source files are deliberately excluded: Ferun's space manager must never
/// rewrite them. The fixture adds deterministic build-script output so every
/// successful three-worktree build produces at least one real cross-worktree
/// duplicate without relying on network dependencies.
pub fn duplicate_artifact_groups(roots: &[PathBuf]) -> Vec<DuplicateGroup> {
    let mut by_digest: HashMap<u128, Vec<(PathBuf, u64)>> = HashMap::new();
    for root in roots {
        for path in walk_files(root) {
            if !is_artifact_candidate(&path) {
                continue;
            }
            let meta = match file_meta(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.len == 0 {
                continue;
            }
            by_digest
                .entry(meta.digest)
                .or_default()
                .push((path, meta.len));
        }
    }

    let mut groups = Vec::new();
    for (_digest, candidates) in by_digest {
        if candidates.len() < 2 {
            continue;
        }
        let first = candidates[0].0.clone();
        let mut paths = vec![first.clone()];
        for (candidate, _) in candidates.into_iter().skip(1) {
            if bytes_equal(&first, &candidate) {
                paths.push(candidate);
            }
        }
        if paths.len() >= 2 {
            paths.sort();
            let len = file_meta(&paths[0]).map(|meta| meta.len).unwrap_or(0);
            groups.push(DuplicateGroup { len, paths });
        }
    }
    groups.sort_by(|left, right| {
        let left_build = left
            .paths
            .iter()
            .any(|path| path.to_string_lossy().contains("/build/"));
        let right_build = right
            .paths
            .iter()
            .any(|path| path.to_string_lossy().contains("/build/"));
        right_build
            .cmp(&left_build)
            .then_with(|| right.len.cmp(&left.len))
            .then_with(|| left.paths[0].cmp(&right.paths[0]))
    });
    groups
}

pub fn is_artifact_candidate(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('\\', "/");
    if !text.contains("/target/") {
        return false;
    }
    if text.contains("/.fingerprint/")
        || text.contains("/incremental/")
        || text.contains("/doc/")
        || text.contains("/package/")
        || text.contains("/.cargo-lock")
        || text.ends_with("CACHEDIR.TAG")
        || text.ends_with(".dSYM")
    {
        return false;
    }

    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "rlib" | "rmeta" | "o" | "obj" | "a" | "dylib" | "so" | "dll" | "lib" | "exe" | "pdb"
        | "wasm" => true,
        "d" => text.contains("/deps/"),
        "txt" | "rs" | "json" | "bin" => {
            // Generated build-script output is a real Cargo artifact category.
            (text.contains("/build/") && text.contains("/out/"))
                || (text.contains("/deps/") && text.contains("/build/"))
        }
        _ => false,
    }
}

pub fn set_mtime_secs_ago(path: &Path, seconds: u64) -> std::io::Result<()> {
    let target = SystemTime::now()
        .checked_sub(Duration::from_secs(seconds))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_dir() {
        for entry in fs::read_dir(path)? {
            set_mtime_secs_ago(&entry?.path(), seconds)?;
        }
        #[cfg(windows)]
        {
            // Opening a directory as a File is not supported on Windows. The
            // child files inside the incremental directory are what Cargo's
            // idle accounting observes; the directory mtime is not portable.
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let file = fs::OpenOptions::new().read(true).open(path)?;
            return file.set_times(fs::FileTimes::new().set_modified(target));
        }
    }
    let file = fs::OpenOptions::new().read(true).open(path)?;
    file.set_times(fs::FileTimes::new().set_modified(target))
}

/// Restore an exact modification time. Used after a CoW isolation probe so a
/// test does not leave a metadata difference that Cargo could observe.
pub fn set_mtime_exact(path: &Path, seconds: i64, nanos: i64) -> std::io::Result<()> {
    if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid mtime {seconds}.{nanos:09}"),
        ));
    }
    let target = SystemTime::UNIX_EPOCH + Duration::new(seconds as u64, nanos as u32);
    let file = fs::OpenOptions::new().read(true).open(path)?;
    file.set_times(fs::FileTimes::new().set_modified(target))
}

pub fn copy_tree(source: &Path, destination: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_dir() {
        fs::create_dir_all(destination)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == "target-tests" {
                continue;
            }
            copy_tree(&entry.path(), &destination.join(name))?;
        }
        fs::set_permissions(destination, metadata.permissions())?;
    } else if metadata.file_type().is_file() {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, destination)?;
        fs::set_permissions(destination, metadata.permissions())?;
    }
    Ok(())
}

/// Compare a possibly relative audit path with a real path. Audit files may
/// contain paths relative to their worktree, so a suffix match is accepted.
pub fn same_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    let left_text = normalize_path_text(left);
    let right_text = normalize_path_text(right);
    if left_text == right_text {
        return true;
    }
    left_text.ends_with(&format!("/{right_text}")) || right_text.ends_with(&format!("/{left_text}"))
}

pub fn normalize_path_text(path: &Path) -> String {
    let mut text = path.to_string_lossy().replace('\\', "/");
    while text.contains("//") {
        text = text.replace("//", "/");
    }
    text.trim_end_matches('/').to_owned()
}
