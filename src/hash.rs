//! Snapshot identities and an in-process BLAKE3 cache.
//!
//! Cache keys are exactly the filesystem snapshot identity required by the
//! build-space design: volume, file ID, size, and modification time. A changed
//! snapshot therefore misses and is re-hashed; a cached byte digest is never
//! reused for a file whose identity fields moved. Nothing here writes to disk.

use blake3::Hasher;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

/// Snapshot identity for a regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub volume: u64,
    pub file_id: u128,
    pub size: u64,
    pub mtime_ns: i128,
}

/// Metadata captured for a path without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub key: FileKey,
    pub allocated_bytes: u64,
    pub hard_links: u64,
    pub is_file: bool,
    pub is_symlink: bool,
}

impl FileStamp {
    #[must_use]
    pub fn regular(&self) -> bool {
        self.is_file && !self.is_symlink
    }
}

/// BLAKE3 digest of one file.
pub type Digest = [u8; 32];

/// BLAKE3 cache statistics for reports/tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub hashed_bytes: u64,
}

/// A file changed while it was being inspected or hashed.
#[derive(Debug)]
pub enum HashError {
    Io(io::Error),
    NotRegular,
    Changed,
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::NotRegular => write!(f, "not a regular file"),
            Self::Changed => write!(f, "file changed during hashing; refusing stale reuse"),
        }
    }
}

impl From<io::Error> for HashError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// In-process cache keyed by [`FileKey`].
#[derive(Debug, Default)]
pub struct HashCache {
    digests: HashMap<FileKey, Digest>,
    stats: CacheStats,
}

impl HashCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Hash a path, reusing a cached digest only when the complete snapshot key
    /// still matches.
    pub fn hash(&mut self, path: &Path) -> Result<(Digest, FileStamp), HashError> {
        let before = stamp(path)?;
        if !before.regular() {
            return Err(HashError::NotRegular);
        }
        if let Some(digest) = self.digests.get(&before.key) {
            // Re-check immediately before returning so a path swap is caught.
            let now = stamp(path)?;
            if now.key == before.key {
                self.stats.hits += 1;
                return Ok((*digest, before));
            }
        }
        self.stats.misses += 1;
        let (digest, after) = hash_stable(path)?;
        if after.key != before.key {
            return Err(HashError::Changed);
        }
        self.digests.insert(after.key, digest);
        self.stats.hashed_bytes = self.stats.hashed_bytes.saturating_add(after.key.size);
        Ok((digest, after))
    }

    /// Revalidate and hash a path that must still have `expected` identity.
    pub fn hash_if_unchanged(
        &mut self,
        path: &Path,
        expected: FileKey,
    ) -> Result<Digest, HashError> {
        let before = stamp(path)?;
        if !before.regular() || before.key != expected {
            return Err(HashError::Changed);
        }
        if let Some(digest) = self.digests.get(&before.key) {
            let now = stamp(path)?;
            if now.key == before.key {
                self.stats.hits += 1;
                return Ok(*digest);
            }
            return Err(HashError::Changed);
        }
        self.stats.misses += 1;
        let (digest, after) = hash_stable(path)?;
        if after.key != expected {
            return Err(HashError::Changed);
        }
        self.digests.insert(after.key, digest);
        self.stats.hashed_bytes = self.stats.hashed_bytes.saturating_add(after.key.size);
        Ok(digest)
    }

    /// Drop a cached identity, for example a dedupe destination whose metadata
    /// was replaced by a clone.
    pub fn forget(&mut self, key: FileKey) {
        self.digests.remove(&key);
    }
}

/// Hash a file without consulting the cache.
pub fn hash_stable(path: &Path) -> Result<(Digest, FileStamp), HashError> {
    let before = stamp(path)?;
    if !before.regular() {
        return Err(HashError::NotRegular);
    }
    let mut file = open_no_follow(path)?;
    let opened = stamp_file(&file)?;
    if opened.key != before.key || !opened.regular() {
        return Err(HashError::Changed);
    }
    let mut hasher = Hasher::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let after = stamp_file(&file)?;
    if after.key != before.key {
        return Err(HashError::Changed);
    }
    Ok((*hasher.finalize().as_bytes(), after))
}

fn open_no_follow(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path)
}

/// Capture a path's current snapshot identity without following symlinks.
pub fn stamp(path: &Path) -> io::Result<FileStamp> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file_type = meta.file_type();
        Ok(FileStamp {
            key: FileKey {
                volume: meta.dev(),
                file_id: u128::from(meta.ino()),
                size: meta.size(),
                mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            },
            allocated_bytes: meta.blocks().saturating_mul(512),
            hard_links: meta.nlink(),
            is_file: file_type.is_file(),
            is_symlink: file_type.is_symlink(),
        })
    }
    #[cfg(windows)]
    {
        let file = File::open(path)?;
        let (volume, file_id, hard_links) = crate::clone_backend::windows::identity(&file)?;
        use std::os::windows::fs::MetadataExt;
        let size = meta.file_size();
        Ok(FileStamp {
            key: FileKey {
                volume,
                file_id,
                size,
                mtime_ns: i128::from(meta.last_write_time()),
            },
            allocated_bytes: size,
            hard_links,
            is_file: meta.is_file(),
            is_symlink: file_type_is_symlink(&meta),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        compile_error!("Ferun currently requires Unix or Windows snapshot identity support");
    }
}

#[cfg(unix)]
fn stamp_file(file: &File) -> io::Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    let file_type = meta.file_type();
    Ok(FileStamp {
        key: FileKey {
            volume: meta.dev(),
            file_id: u128::from(meta.ino()),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        },
        allocated_bytes: meta.blocks().saturating_mul(512),
        hard_links: meta.nlink(),
        is_file: file_type.is_file(),
        is_symlink: file_type.is_symlink(),
    })
}

#[cfg(windows)]
fn stamp_file(file: &File) -> io::Result<FileStamp> {
    let (volume, file_id, hard_links) = crate::clone_backend::windows::identity(file)?;
    use std::os::windows::fs::MetadataExt;
    let meta = file.metadata()?;
    let size = meta.file_size();
    Ok(FileStamp {
        key: FileKey {
            volume,
            file_id,
            size,
            mtime_ns: i128::from(meta.last_write_time()),
        },
        allocated_bytes: size,
        hard_links,
        is_file: meta.is_file(),
        is_symlink: file_type_is_symlink(&meta),
    })
}

#[cfg(windows)]
fn file_type_is_symlink(meta: &fs::Metadata) -> bool {
    // `FileType::is_symlink` is available on all platforms; this helper keeps
    // the Windows identity fields readable next to the size/hash fixes.
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn hashes_and_reuses_unchanged_snapshot() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, b"ferun").unwrap();
        let mut cache = HashCache::new();
        let (first, stamp) = cache.hash(&path).unwrap();
        let (second, _) = cache.hash(&path).unwrap();
        assert_eq!(first, second);
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);

        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"!").unwrap();
        file.flush().unwrap();
        let (third, changed) = cache.hash(&path).unwrap();
        assert_ne!(first, third);
        assert_ne!(stamp.key, changed.key);
        assert_eq!(cache.stats().misses, 2);
    }

    #[test]
    fn rejects_symlink_and_detects_mismatch() {
        let dir = TempDir::new().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, b"data").unwrap();
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&source, &link).unwrap();
            assert!(!stamp(&link).unwrap().regular());
            assert!(matches!(hash_stable(&link), Err(HashError::NotRegular)));
        }
        let (_, stamp) = hash_stable(&source).unwrap();
        let mut cache = HashCache::new();
        fs::write(&source, b"changed-size").unwrap();
        assert!(matches!(
            cache.hash_if_unchanged(&source, stamp.key),
            Err(HashError::Changed)
        ));
    }

    #[test]
    fn identical_content_hash_matches_across_files() {
        let dir = TempDir::new().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, vec![7_u8; 4096]).unwrap();
        fs::write(&b, vec![7_u8; 4096]).unwrap();
        let (ha, _) = hash_stable(&a).unwrap();
        let (hb, _) = hash_stable(&b).unwrap();
        assert_eq!(ha, hb);
    }
}
