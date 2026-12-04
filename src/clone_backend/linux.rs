//! Linux clone backend.
//!
//! Deduplication is performed in place with the kernel `FIDEDUPERANGE` ioctl:
//! the kernel compares the requested source and destination ranges byte by
//! byte and only shares storage when every byte in the range matches. The
//! files keep their identity, size, permissions, timestamps and inode numbers.
//!
//! Only XFS with `reflink=1` and btrfs are supported. The kernel exposes the
//! same operation on those two filesystems; ext4, overlayfs, tmpfs and every
//! other filesystem are reported as [`std::io::ErrorKind::Unsupported`].
//! Network filesystems are additionally rejected by [`local`] because they
//! cannot be positively identified as local storage.
//!
//! # Caller contract
//!
//! The caller must already hold the Cargo lock(s) covering both paths. This
//! module performs no locking of its own and must only run after the core has
//! double-checked the full file identity by pathname. The backend revalidates
//! the opened descriptors and the pathname snapshots again, but those checks
//! are a last line of defence, not a replacement for the caller's locking.
//!
//! A successful return means the kernel accepted every byte of the aligned
//! ranges it was asked about. It does **not** prove how many bytes of physical
//! storage were reclaimed: extents may already have been shared, and
//! filesystems may refuse to share a partial final block. Callers must not
//! report `file_len()` (or any other logical size) as physically saved bytes.

use std::io;
use std::path::Path;

/// Upper bound for one `FIDEDUPERANGE` request.
///
/// btrfs silently limits a single request to 16 MiB; XFS and the generic VFS
/// layer also impose limits. Staying at the smallest common limit keeps one
/// request from being silently truncated by the filesystem.
const MAX_DEDUPE_LEN: u64 = 16 * 1024 * 1024;

// Linux `statfs` magic values. They are defined here instead of using libc so
// that the pure classification logic can be tested on non-Linux hosts.
const EXT4_SUPER_MAGIC: u32 = 0x0000_ef53; // also ext2 and ext3
const XFS_SUPER_MAGIC: u32 = 0x5846_5342;
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;
const TMPFS_MAGIC: u32 = 0x0102_1994;
const F2FS_SUPER_MAGIC: u32 = 0xf2f5_2010;
const RAMFS_MAGIC: u32 = 0x8584_58f6;
const ZFS_SUPER_MAGIC: u32 = 0x2fc1_2fc1;

const FILE_DEDUPE_RANGE_SAME: i32 = 0;
const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

fn unsupported(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message.into())
}

fn is_supported_filesystem(magic: u32) -> bool {
    matches!(magic, XFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC)
}

fn is_known_local_filesystem(magic: u32) -> bool {
    // Deliberately conservative: anything not positively known to be local
    // (NFS, CIFS/SMB, FUSE, overlayfs, 9p, ...) is rejected. Read-only mounts
    // are still local; callers report read-only failures separately.
    matches!(
        magic,
        EXT4_SUPER_MAGIC
            | XFS_SUPER_MAGIC
            | BTRFS_SUPER_MAGIC
            | TMPFS_MAGIC
            | F2FS_SUPER_MAGIC
            | RAMFS_MAGIC
            | ZFS_SUPER_MAGIC
    )
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DedupeOutcome {
    /// The kernel accepted the whole requested range and reported this many
    /// deduplicated bytes.
    Deduped(u64),
    /// The ranges are not byte-identical. Nothing in that request was shared.
    Differs,
    /// A negative errno from `file_dedupe_range_info.status`.
    Failed(i32),
}

fn classify_dedupe_status(status: i32, bytes_deduped: u64) -> DedupeOutcome {
    match status {
        FILE_DEDUPE_RANGE_SAME => DedupeOutcome::Deduped(bytes_deduped),
        FILE_DEDUPE_RANGE_DIFFERS => DedupeOutcome::Differs,
        other => DedupeOutcome::Failed(other),
    }
}

/// Returns the next source range to deduplicate.
///
/// The returned offset is always filesystem-block aligned. Non-final ranges
/// are also block aligned; the final range is allowed to end at EOF with a
/// partial block because the kernel permits that for a full-file comparison.
/// Every range is at most [`MAX_DEDUPE_LEN`].
fn checked_next_range_len(total: u64, offset: u64, block_size: u64) -> io::Result<Option<u64>> {
    if block_size == 0 || block_size > MAX_DEDUPE_LEN {
        return Err(unsupported(format!(
            "filesystem block size {block_size} is not usable for dedupe (must be between 1 and {MAX_DEDUPE_LEN})"
        )));
    }
    if offset > total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("dedupe offset {offset} is beyond file length {total}"),
        ));
    }
    if offset == total {
        return Ok(None);
    }

    let remaining = total - offset;
    let mut len = remaining.min(MAX_DEDUPE_LEN);
    if len < remaining {
        // A non-final request must not end in the middle of a filesystem
        // block, otherwise XFS and btrfs reject it with EINVAL.
        len -= len % block_size;
        debug_assert!(len > 0, "validated block size guarantees progress");
    }
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot construct a non-empty dedupe range at offset {offset}"),
        ));
    }
    Ok(Some(len))
}

/// Identity snapshot used to detect pathname replacement between the core's
/// check, the `O_NOFOLLOW` open and the `fstat` of the opened descriptor.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FileSnapshot {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileSnapshot {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mode: metadata.mode(),
            nlink: metadata.nlink(),
            size: metadata.size(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

fn snapshot_path(path: &Path) -> io::Result<FileSnapshot> {
    Ok(FileSnapshot::from_metadata(&std::fs::symlink_metadata(
        path,
    )?))
}

fn validate_open_matches_snapshot(
    path: &Path,
    expected: FileSnapshot,
    actual: &std::fs::Metadata,
) -> io::Result<()> {
    let actual = FileSnapshot::from_metadata(actual);
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: file changed between pathname snapshot and O_NOFOLLOW open; refusing to deduplicate",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn validate_pair(
    source: &Path,
    destination: &Path,
    source_meta: &std::fs::Metadata,
    destination_meta: &std::fs::Metadata,
) -> io::Result<()> {
    if !source_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: source is not a regular file", source.display()),
        ));
    }
    if !destination_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: destination is not a regular file",
                destination.display()
            ),
        ));
    }

    let source_snapshot = FileSnapshot::from_metadata(source_meta);
    let destination_snapshot = FileSnapshot::from_metadata(destination_meta);

    if source_snapshot.nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: source has {} hard links; refusing to deduplicate",
                source.display(),
                source_snapshot.nlink
            ),
        ));
    }
    if destination_snapshot.nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: destination has {} hard links; refusing to deduplicate",
                destination.display(),
                destination_snapshot.nlink
            ),
        ));
    }
    if source_snapshot.dev != destination_snapshot.dev {
        return Err(io::Error::new(
            io::ErrorKind::CrossesDevices,
            format!(
                "{} and {} are on different volumes/devices",
                source.display(),
                destination.display()
            ),
        ));
    }
    if source_snapshot.ino == destination_snapshot.ino {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} and {} refer to the same inode",
                source.display(),
                destination.display()
            ),
        ));
    }
    if source_snapshot.size != destination_snapshot.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} and {} have different sizes ({} vs {})",
                source.display(),
                destination.display(),
                source_snapshot.size,
                destination_snapshot.size
            ),
        ));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    // `struct file_dedupe_range` from <linux/fs.h>. The flexible `info[]`
    // member is represented separately so that the ioctl number is encoded
    // with the 24-byte header size, exactly like the C declaration.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct DedupeRangeHeader {
        src_offset: u64,
        src_length: u64,
        dest_count: u16,
        reserved1: u16,
        reserved2: u32,
    }

    // `struct file_dedupe_range_info` from <linux/fs.h>.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct DedupeRangeInfo {
        dest_fd: i64,
        dest_offset: u64,
        bytes_deduped: u64,
        status: i32,
        reserved: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct DedupeRequest {
        header: DedupeRangeHeader,
        info: DedupeRangeInfo,
    }

    const _: () = {
        assert!(core::mem::size_of::<DedupeRangeHeader>() == 24);
        assert!(core::mem::size_of::<DedupeRangeInfo>() == 32);
        assert!(core::mem::size_of::<DedupeRequest>() == 56);
        assert!(core::mem::offset_of!(DedupeRequest, info) == 24);
    };

    const FIDEDUPERANGE: libc::Ioctl = libc::_IOWR::<DedupeRangeHeader>(0x94, 54);

    // `struct xfs_fsop_geom_v4` and XFS_IOC_FSGEOMETRY_V4. The V4 geometry
    // ioctl is a read-only query, so `support()` can distinguish XFS
    // reflink=1 from XFS formats that predate reflink without creating files.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct XfsFsopGeomV4 {
        blocksize: u32,
        rtextsize: u32,
        agblocks: u32,
        agcount: u32,
        logblocks: u32,
        sectsize: u32,
        inodesize: u32,
        imaxpct: u32,
        datablocks: u64,
        rtblocks: u64,
        rtextents: u64,
        logstart: u64,
        uuid: [u8; 16],
        sunit: u32,
        swidth: u32,
        version: i32,
        flags: u32,
        logsectsize: u32,
        rtsectsize: u32,
        dirblocksize: u32,
        logsunit: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<XfsFsopGeomV4>() == 112);
        assert!(core::mem::offset_of!(XfsFsopGeomV4, flags) == 92);
    };

    const XFS_FSOP_GEOM_FLAGS_REFLINK: u32 = 1 << 20;
    const XFS_IOC_FSGEOMETRY_V4: libc::Ioctl = libc::_IOR::<XfsFsopGeomV4>(b'X' as u32, 124);

    fn raw_statfs(file: &File) -> io::Result<libc::statfs> {
        let mut statfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut statfs) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(statfs)
    }

    fn filesystem_magic(file: &File) -> io::Result<u32> {
        Ok(raw_statfs(file)?.f_type as u32)
    }

    fn backing_fs(file: &File) -> io::Result<(u32, u64)> {
        let statfs = raw_statfs(file)?;
        let magic = statfs.f_type as u32;
        let block_size = u64::try_from(statfs.f_bsize).map_err(|_| {
            unsupported(format!(
                "filesystem type 0x{magic:08x} reported a negative block size"
            ))
        })?;
        if block_size == 0 || block_size > MAX_DEDUPE_LEN {
            return Err(unsupported(format!(
                "filesystem type 0x{magic:08x} reported unusable block size {block_size}"
            )));
        }
        Ok((magic, block_size))
    }

    fn xfs_reflink_enabled(file: &File) -> io::Result<bool> {
        let mut geometry = XfsFsopGeomV4::default();
        if unsafe { libc::ioctl(file.as_raw_fd(), XFS_IOC_FSGEOMETRY_V4, &mut geometry) } == -1 {
            let error = io::Error::last_os_error();
            let cannot_verify = matches!(
                error.raw_os_error(),
                Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)
            );
            if cannot_verify {
                return Err(unsupported(format!(
                    "cannot verify XFS reflink support: {error}"
                )));
            }
            return Err(io::Error::new(
                error.kind(),
                format!("XFS geometry query failed: {error}"),
            ));
        }
        Ok(geometry.flags & XFS_FSOP_GEOM_FLAGS_REFLINK != 0)
    }

    fn ensure_supported(file: &File, magic: u32) -> io::Result<()> {
        if !is_supported_filesystem(magic) {
            return Err(unsupported(format!(
                "filesystem type 0x{magic:08x} does not support FIDEDUPERANGE dedupe (only XFS reflink=1 and btrfs do)"
            )));
        }
        match magic {
            BTRFS_SUPER_MAGIC => Ok(()),
            XFS_SUPER_MAGIC => {
                if xfs_reflink_enabled(file)? {
                    Ok(())
                } else {
                    Err(unsupported(
                        "XFS filesystem was not formatted with reflink=1",
                    ))
                }
            }
            _ => unreachable!("is_supported_filesystem accepted an unknown magic"),
        }
    }

    fn open_classification(path: &Path) -> io::Result<File> {
        // Classification may follow symlinks; only the mutating clone path
        // insists on O_NOFOLLOW.
        OpenOptions::new().read(true).open(path)
    }

    fn open_source(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    fn open_destination(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    fn dedupe_errno_error(
        error: io::Error,
        offset: u64,
        length: u64,
        bytes_deduped: u64,
    ) -> io::Error {
        let kind = match error.raw_os_error() {
            Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::ENOSYS) => io::ErrorKind::Unsupported,
            Some(libc::EXDEV) => io::ErrorKind::CrossesDevices,
            Some(libc::EROFS) => io::ErrorKind::ReadOnlyFilesystem,
            Some(libc::EINVAL) => io::ErrorKind::InvalidInput,
            _ => error.kind(),
        };
        io::Error::new(
            kind,
            format!(
                "FIDEDUPERANGE offset={offset} length={length} after {bytes_deduped} bytes deduplicated: {error}"
            ),
        )
    }

    fn dedupe_once(
        source: &File,
        destination: &File,
        offset: u64,
        length: u64,
    ) -> io::Result<DedupeOutcome> {
        let mut request = DedupeRequest {
            header: DedupeRangeHeader {
                src_offset: offset,
                src_length: length,
                dest_count: 1,
                reserved1: 0,
                reserved2: 0,
            },
            info: DedupeRangeInfo {
                dest_fd: i64::from(destination.as_raw_fd()),
                dest_offset: offset,
                bytes_deduped: 0,
                status: 0,
                reserved: 0,
            },
        };

        if unsafe { libc::ioctl(source.as_raw_fd(), FIDEDUPERANGE, &mut request) } == -1 {
            return Err(io::Error::last_os_error());
        }

        Ok(classify_dedupe_status(
            request.info.status,
            request.info.bytes_deduped,
        ))
    }

    pub fn clone_pair(source: &Path, destination: &Path) -> io::Result<()> {
        // Snapshot before opening so a replacement between the core's check
        // and the O_NOFOLLOW open is detected by the descriptor fstat.
        let source_snapshot = snapshot_path(source)?;
        let destination_snapshot = snapshot_path(destination)?;

        let source_file = open_source(source)?;
        let destination_file = open_destination(destination)?;

        let source_meta = source_file.metadata()?;
        let destination_meta = destination_file.metadata()?;

        validate_open_matches_snapshot(source, source_snapshot, &source_meta)?;
        validate_open_matches_snapshot(destination, destination_snapshot, &destination_meta)?;
        validate_pair(source, destination, &source_meta, &destination_meta)?;

        let (source_magic, source_block_size) = backing_fs(&source_file)?;
        let (destination_magic, destination_block_size) = backing_fs(&destination_file)?;
        if source_magic != destination_magic || source_block_size != destination_block_size {
            return Err(io::Error::new(
                io::ErrorKind::CrossesDevices,
                format!(
                    "{} and {} use different filesystems (0x{source_magic:08x}/{source_block_size} vs 0x{destination_magic:08x}/{destination_block_size})",
                    source.display(),
                    destination.display()
                ),
            ));
        }
        ensure_supported(&source_file, source_magic)?;

        let file_len = source_meta.len();
        let mut offset = 0_u64;
        let mut bytes_deduped = 0_u64;

        while let Some(length) = checked_next_range_len(file_len, offset, source_block_size)? {
            let outcome = dedupe_once(&source_file, &destination_file, offset, length)
                .map_err(|error| dedupe_errno_error(error, offset, length, bytes_deduped))?;

            match outcome {
                DedupeOutcome::Deduped(bytes) => {
                    if bytes == 0 {
                        return Err(io::Error::other(format!(
                            "FIDEDUPERANGE reported success but deduplicated 0 bytes at offset {offset} (length {length})"
                        )));
                    }
                    if bytes > length {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "FIDEDUPERANGE reported {bytes} deduplicated bytes for a {length}-byte request at offset {offset}"
                            ),
                        ));
                    }
                    bytes_deduped = bytes_deduped.saturating_add(bytes);
                    offset += bytes;

                    if bytes < length
                        && offset < file_len
                        && !offset.is_multiple_of(source_block_size)
                    {
                        return Err(io::Error::other(format!(
                            "FIDEDUPERANGE ended a partial extent at unaligned offset {offset} after {bytes_deduped} bytes"
                        )));
                    }
                }
                DedupeOutcome::Differs => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "source and destination bytes differ at offset {offset} (after {bytes_deduped} bytes deduplicated); no savings are reported"
                        ),
                    ));
                }
                DedupeOutcome::Failed(status) => {
                    if status >= 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "FIDEDUPERANGE returned unexpected status {status} at offset {offset}"
                            ),
                        ));
                    }
                    let errno = status.checked_neg().unwrap_or(libc::EIO);
                    return Err(dedupe_errno_error(
                        io::Error::from_raw_os_error(errno),
                        offset,
                        length,
                        bytes_deduped,
                    ));
                }
            }
        }

        if offset != file_len || bytes_deduped != file_len {
            return Err(io::Error::other(format!(
                "dedupe covered {bytes_deduped} of {file_len} bytes; not reporting success"
            )));
        }

        Ok(())
    }

    pub fn support(path: &Path) -> io::Result<()> {
        let file = open_classification(path)?;
        let magic = filesystem_magic(&file)?;
        ensure_supported(&file, magic)
    }

    pub fn local(path: &Path) -> io::Result<()> {
        let file = open_classification(path)?;
        let magic = filesystem_magic(&file)?;
        if is_known_local_filesystem(magic) {
            Ok(())
        } else {
            Err(unsupported(format!(
                "filesystem type 0x{magic:08x} is not positively known to be local storage"
            )))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        ))]
        #[test]
        fn ioctl_numbers_match_asm_generic_abi() {
            // Values verified against the C definitions in <linux/fs.h> and
            // <xfs/libxfs/xfs_fs.h> for asm-generic ioctl encoding.
            assert_eq!(FIDEDUPERANGE as u32, 0xc018_9436);
            assert_eq!(XFS_IOC_FSGEOMETRY_V4 as u32, 0x8070_587c);
        }

        /// Proven native FIDEDUPERANGE test, not a mock: two real files on the
        /// candidate filesystem are byte-identical, the backend's own
        /// `clone_pair` is called, and the kernel must report shared
        /// bytes. In-place identity, bytes, mode and mtime are verified, plus
        /// copy-on-write isolation.
        ///
        /// On a filesystem the backend correctly classifies as unsupported
        /// (for example an overlayfs container root), the test prints an
        /// explicit limitation and returns. When the environment declares a
        /// required positive fixture (`FERUN_FIXTURE_EXPECT_COW=yes`), the
        /// same unsupported result is a hard failure: an explicitly required
        /// native fixture never passes silently.
        #[test]
        fn native_fideduperange_shares_extents_in_place() {
            use std::fs;
            use std::time::Duration;

            let parent = std::env::var_os("FERUN_FIXTURE_ROOT")
                .filter(|value| !value.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_nanos();
            let dir = parent.join(format!(
                "ferun-linux-native-dedupe-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create native dedupe test dir");

            let source = dir.join("source.rlib");
            let destination = dir.join("destination.rlib");
            let bytes = vec![0x5a_u8; 96 * 1024];
            fs::write(&source, &bytes).expect("write source");
            fs::write(&destination, &bytes).expect("write destination");

            let required = std::env::var("FERUN_FIXTURE_EXPECT_COW")
                .map(|value| value.trim().eq_ignore_ascii_case("yes"))
                .unwrap_or(false);
            if let Err(error) = support(&dir) {
                let _ = fs::remove_dir_all(&dir);
                if required {
                    panic!(
                        "FERUN_FIXTURE_EXPECT_COW=yes requires a native dedupe fixture, but \
                         support() refused {}: {error}",
                        dir.display()
                    );
                }
                eprintln!(
                    "LIMITATION: native FIDEDUPERANGE test skipped on an unsupported \
                     filesystem ({}): {error}",
                    dir.display()
                );
                return;
            }

            let before = fs::symlink_metadata(&destination).expect("stat destination");
            let result = clone_pair(&source, &destination);
            let after = fs::symlink_metadata(&destination).expect("stat destination after");
            let cleanup = || {
                let _ = fs::remove_dir_all(&dir);
            };
            if let Err(error) = result {
                cleanup();
                panic!("native FIDEDUPERANGE must share the fixture extents, got: {error}");
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(
                    before.ino(),
                    after.ino(),
                    "FIDEDUPERANGE shares extents in place and must preserve the inode"
                );
                assert_eq!(
                    before.mode(),
                    after.mode(),
                    "in-place dedupe must preserve permissions"
                );
                assert_eq!(
                    (before.mtime(), before.mtime_nsec()),
                    (after.mtime(), after.mtime_nsec()),
                    "in-place dedupe must preserve mtime"
                );
            }
            assert_eq!(
                fs::read(&source).expect("read source"),
                bytes,
                "source bytes must be unchanged"
            );
            assert_eq!(
                fs::read(&destination).expect("read destination"),
                bytes,
                "destination bytes must be unchanged"
            );
            // Real copy-on-write isolation: writing the destination must not
            // change the source that now shares the same extents.
            fs::write(&destination, b"ferun-native-dedupe-isolation-probe")
                .expect("write isolation probe");
            assert_eq!(
                fs::read(&source).expect("read source after probe"),
                bytes,
                "a real shared-extent clone must isolate subsequent writes"
            );
            cleanup();
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use imp::{clone_pair, local, support};

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(total: u64, block_size: u64) -> Vec<(u64, u64)> {
        let mut ranges = Vec::new();
        let mut offset = 0_u64;
        while let Some(length) = checked_next_range_len(total, offset, block_size).unwrap() {
            ranges.push((offset, length));
            offset += length;
        }
        ranges
    }

    #[test]
    fn range_plan_covers_whole_file() {
        for (total, block_size) in [
            (0, 4096),
            (1, 4096),
            (4095, 4096),
            (4096, 4096),
            (4097, 4096),
            (8 * 1024 * 1024 + 12_345, 4096),
            (MAX_DEDUPE_LEN, 4096),
            (MAX_DEDUPE_LEN + 1, 4096),
            (MAX_DEDUPE_LEN * 2 + 123, 4096),
            (MAX_DEDUPE_LEN + 100, 65_536),
            (MAX_DEDUPE_LEN + 100, 49_152),
        ] {
            let ranges = plan(total, block_size);
            let sum: u64 = ranges.iter().map(|(_, length)| *length).sum();
            assert_eq!(sum, total, "ranges {ranges:?} for total {total}");
            assert!(
                !ranges.is_empty() || total == 0,
                "missing ranges for {total}"
            );

            for (index, (offset, length)) in ranges.iter().enumerate() {
                assert_eq!(offset % block_size, 0, "unaligned offset in {ranges:?}");
                assert!(*length > 0, "zero-length range in {ranges:?}");
                assert!(*length <= MAX_DEDUPE_LEN, "oversized range in {ranges:?}");
                if index + 1 < ranges.len() {
                    assert_eq!(
                        length % block_size,
                        0,
                        "unaligned non-final range in {ranges:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn range_plan_uses_expected_chunks() {
        assert_eq!(plan(0, 4096), vec![]);
        assert_eq!(plan(4096, 4096), vec![(0, 4096)]);
        assert_eq!(plan(4097, 4096), vec![(0, 4097)]);
        assert_eq!(
            plan(MAX_DEDUPE_LEN + 1, 4096),
            vec![(0, MAX_DEDUPE_LEN), (MAX_DEDUPE_LEN, 1)]
        );
        assert_eq!(
            plan(MAX_DEDUPE_LEN * 2 + 1, 4096),
            vec![
                (0, MAX_DEDUPE_LEN),
                (MAX_DEDUPE_LEN, MAX_DEDUPE_LEN),
                (MAX_DEDUPE_LEN * 2, 1)
            ]
        );
    }

    #[test]
    fn range_plan_rejects_unusable_block_sizes() {
        assert_eq!(
            checked_next_range_len(4096, 0, 0).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            checked_next_range_len(4096, 0, MAX_DEDUPE_LEN + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            checked_next_range_len(4096, 4097, 4096).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn range_plan_stops_at_eof() {
        assert_eq!(checked_next_range_len(100, 100, 4096).unwrap(), None);
        assert_eq!(checked_next_range_len(100, 0, 4096).unwrap(), Some(100));
    }

    #[test]
    fn status_classification_is_exact() {
        assert_eq!(
            classify_dedupe_status(FILE_DEDUPE_RANGE_SAME, 1234),
            DedupeOutcome::Deduped(1234)
        );
        assert_eq!(
            classify_dedupe_status(FILE_DEDUPE_RANGE_DIFFERS, 0),
            DedupeOutcome::Differs
        );
        assert_eq!(classify_dedupe_status(-22, 0), DedupeOutcome::Failed(-22));
        assert_eq!(classify_dedupe_status(7, 0), DedupeOutcome::Failed(7));
    }

    #[test]
    fn only_xfs_and_btrfs_are_supported() {
        assert!(is_supported_filesystem(XFS_SUPER_MAGIC));
        assert!(is_supported_filesystem(BTRFS_SUPER_MAGIC));
        assert!(!is_supported_filesystem(EXT4_SUPER_MAGIC));
        assert!(!is_supported_filesystem(TMPFS_MAGIC));
        assert!(!is_supported_filesystem(0x794c_7630)); // overlayfs
        assert!(!is_supported_filesystem(0x6969)); // NFS
    }

    #[test]
    fn local_filesystems_are_an_allowlist() {
        for magic in [
            EXT4_SUPER_MAGIC,
            XFS_SUPER_MAGIC,
            BTRFS_SUPER_MAGIC,
            TMPFS_MAGIC,
            F2FS_SUPER_MAGIC,
            RAMFS_MAGIC,
            ZFS_SUPER_MAGIC,
        ] {
            assert!(is_known_local_filesystem(magic), "0x{magic:08x}");
        }
        for magic in [
            0x794c_7630, // overlayfs
            0x6969,      // NFS
            0xff53_4d42, // CIFS
            0x6573_5546, // FUSE
            0x9fa0,      // proc
            0xdead_beef, // unknown
        ] {
            assert!(!is_known_local_filesystem(magic), "0x{magic:08x}");
        }
    }

    #[test]
    fn snapshots_compare_all_identity_fields() {
        let base = FileSnapshot {
            dev: 1,
            ino: 2,
            mode: 0o100_644,
            nlink: 1,
            size: 10,
            mtime: 3,
            mtime_nsec: 4,
            ctime: 5,
            ctime_nsec: 6,
        };
        assert_eq!(base, base);

        for changed in [
            FileSnapshot { dev: 9, ..base },
            FileSnapshot { ino: 9, ..base },
            FileSnapshot {
                mode: 0o100_600,
                ..base
            },
            FileSnapshot { nlink: 2, ..base },
            FileSnapshot { size: 11, ..base },
            FileSnapshot { mtime: 9, ..base },
            FileSnapshot {
                mtime_nsec: 9,
                ..base
            },
            FileSnapshot { ctime: 9, ..base },
            FileSnapshot {
                ctime_nsec: 9,
                ..base
            },
        ] {
            assert_ne!(base, changed);
        }
    }
}
