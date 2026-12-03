//! Windows ReFS / Dev Drive block-clone backend.
//!
//! ## Mechanism
//!
//! Deduplication is an in-place `FSCTL_DUPLICATE_EXTENTS_TO_FILE` transaction.
//! The destination keeps its path, file ID, security descriptor, alternate
//! data streams and logical size; only whole allocation clusters of its
//! default data stream are remapped to the source file's clusters. ReFS
//! reference-counts those clusters and performs allocate-on-write, so a later
//! write through either name cannot change the other file's bytes.
//!
//! This deliberately differs from the macOS staged-rename model. A rename
//! would replace the destination inode, and therefore its creation time, file
//! ID, hard-link relationships and any metadata the caller snapshotted. It
//! would also make failure recovery more complicated without improving reader
//! atomicity: the only bytes this backend remaps have already been proven
//! identical, so no reader can observe different content at any point.
//!
//! ## Caller contract and revalidation
//!
//! The caller owns the Cargo/profile locks and has already grouped the paths
//! by a confirmed snapshot. This module still fails closed:
//!
//! * only ReFS volumes that advertise `FILE_SUPPORTS_BLOCK_REFCOUNTING`
//!   (including Dev Drives) are accepted; NTFS and unknown filesystems return
//!   [`std::io::ErrorKind::Unsupported`];
//! * only local volumes are accepted (remote protocol or `DRIVE_REMOTE` is
//!   rejected);
//! * source and destination are opened with `FILE_FLAG_OPEN_REPARSE_POINT`, so
//!   a final symlink/junction is not silently followed;
//! * both handles must report the same 64-bit volume serial from
//!   `FILE_ID_INFO` and the same `\\?\Volume{GUID}` prefix, a regular file,
//!   no pending delete, exactly one hard link, a non-negative size, and no
//!   unsupported (read-only, compressed, encrypted, offline/cloud, reparse or
//!   device) attributes;
//! * the complete files are compared byte by byte through the two already-open
//!   handles, and their identities, sizes, attributes and basic-info timestamps
//!   are rechecked immediately afterwards;
//! * both handles are opened with `FILE_SHARE_READ` only. This denies new
//!   writers and deleters while still allowing readers. An existing handle
//!   that is not compatible with that share request is reported as
//!   [`std::io::ErrorKind::ResourceBusy`] so the caller can skip it instead of
//!   waiting or breaking the build;
//! * the source and destination are flushed before the FSCTL. ReFS block
//!   cloning remaps on-disk extents; flushing prevents a dirty source cache
//!   from producing a target that shares stale or zero-filled extents;
//! * the source and destination integrity-stream settings and cluster size
//!   must match. ReFS block cloning requires equal integrity settings, and
//!   both the source and destination range must start and end on cluster
//!   boundaries;
//! * hard links are never created and `nlink != 1` is rejected.
//!
//! ## Cluster tail and failure semantics
//!
//! Only `floor(size / cluster_size) * cluster_size` bytes are cloned. A final
//! partial cluster is not cloned because the documented FSCTL contract forbids
//! a destination region past EOF or an unaligned end. Those tail bytes are
//! already byte-identical (verified above), so they remain untouched and keep
//! their existing allocation. Files smaller than one cluster cannot share any
//! extent and return `Unsupported` instead of pretending to deduplicate.
//!
//! Each FSCTL chunk is at most 1 GiB, below the documented 4 GiB limit and
//! cluster aligned. If a later chunk fails, earlier chunks are already shared;
//! this is not partial *content* change because every copied byte was equal to
//! the destination byte before the operation. A retry is idempotent.
//!
//! Timestamp suppression is a required precondition, not best-effort. Before
//! any read of file data or mutating FSCTL, both handles set `LastAccessTime`,
//! `LastWriteTime` and `ChangeTime` to `-1`, the documented
//! `FILE_BASIC_INFO` value meaning "do not update this attribute for
//! subsequent I/O on this handle", and then re-query the times to verify that
//! the freeze request itself changed nothing. If the filesystem rejects or
//! ignores the request, the clone fails with the destination untouched. There
//! is deliberately no restore-on-completion fallback: a SIGKILL between the
//! FSCTL and a later restore would leave metadata advanced, so preservation
//! must be provided by the freeze on the same handles, not by code that might
//! never execute.
//!
//! When the freeze succeeds, all three auto-updated timestamps are protected
//! for the lifetime of those handles. This includes `ChangeTime`: it would
//! only be inherently unavoidable if the freeze were refused, and a refusal
//! now aborts before mutation. Because native ReFS behaviour is not assumed
//! from documentation alone, the post-clone path re-reads `FILE_BASIC_INFO`
//! through the same handles and requires `CreationTime`, `LastAccessTime`,
//! `LastWriteTime`, `ChangeTime` and the attributes to be exactly unchanged.
//! A filesystem that accepts the freeze but still advances a required field
//! therefore produces an explicit failure, never a success that claims
//! preservation it did not prove.
//!
//! ## Failure classification
//!
//! Busy, unsupported, cross-device and read-only outcomes are no-effect skips
//! only while nothing has been mutated. Once any `FSCTL_DUPLICATE_EXTENTS_TO_FILE`
//! call has been attempted, earlier chunks may already share extents, so such
//! an error is reclassified away from the skippable kinds and the caller sees
//! a failure. This keeps an attempted or partially applied clone from being
//! reported as "skipped, destination untouched".
//!
//! ## Identity
//!
//! [`identity`] returns the 64-bit volume serial from `FILE_ID_INFO` (not the
//! legacy 32-bit `dwVolumeSerialNumber`), the full 128-bit file ID, and the
//! hard-link count. The 128-bit identifier is converted to `u128` in
//! little-endian byte order so the same native handle always maps to the same
//! value.
//!
//! ## ABI notes
//!
//! The module is compiled for Windows targets only. It relies on the
//! `windows-sys` 0.61 layouts for `FILE_ID_INFO`, `FILE_STANDARD_INFO`,
//! `FILE_BASIC_INFO`, `FILE_REMOTE_PROTOCOL_INFO`,
//! `FSCTL_GET_INTEGRITY_INFORMATION_BUFFER` and `DUPLICATE_EXTENTS_DATA`.
//! `DUPLICATE_EXTENTS_DATA` is passed as the native 64-bit structure; this
//! crate's Windows CI target is `x86_64-pc-windows-msvc`.
//!
//! `FILE_REMOTE_PROTOCOL_INFO` is requested through an 8-byte-aligned buffer
//! whose documented `StructureVersion` (2, Windows 8 or later) and
//! `StructureSize` (`sizeof(FILE_REMOTE_PROTOCOL_INFO)`) are filled in before
//! the call. The Rust layout is only 4-byte aligned, while the kernel probe
//! for this information class requires 8-byte alignment; a 4-aligned buffer is
//! refused with `ERROR_NOACCESS` (998) without returning any protocol
//! information. That error means "cannot verify", never "local": only the
//! documented class-unsupported answers are treated as a positive local
//! result.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::mem::{align_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_BUSY, ERROR_CALL_NOT_IMPLEMENTED, ERROR_DISK_FULL, ERROR_FILE_TOO_LARGE,
    ERROR_HANDLE_DISK_FULL, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_LOCK_VIOLATION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION,
    ERROR_WRITE_PROTECT, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_INTEGRITY_STREAM, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_VIRTUAL,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_REMOTE_PROTOCOL_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileBasicInfo,
    FileIdInfo, FileRemoteProtocolInfo, FileStandardInfo, FlushFileBuffers, GetDiskFreeSpaceW,
    GetDriveTypeW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, GetVolumePathNameW, SYNCHRONIZE, SetFileInformationByHandle,
    VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_GET_INTEGRITY_INFORMATION,
    FSCTL_GET_INTEGRITY_INFORMATION_BUFFER,
};
use windows_sys::Win32::System::SystemServices::{
    FILE_READ_ONLY_VOLUME, FILE_SUPPORTS_BLOCK_REFCOUNTING,
};

/// Largest single block-clone request. The documented limit is below 4 GiB;
/// 1 GiB is comfortably below it and remains a multiple of both 4 KiB and
/// 64 KiB clusters.
const MAX_CLONE_BYTES: u64 = 1 << 30;

const DRIVE_UNKNOWN: u32 = 0;
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOTE: u32 = 4;

const DUPLICATE_EXTENTS_DATA_SIZE: u32 = size_of::<DUPLICATE_EXTENTS_DATA>() as u32;

// These are native Win32 layouts, not Rust-only structures. Compile-time
// checks catch a windows-sys ABI change without needing a live ReFS volume.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<DUPLICATE_EXTENTS_DATA>() == 32);
    assert!(size_of::<FILE_ID_INFO>() == 24);
    assert!(size_of::<FILE_STANDARD_INFO>() == 24);
    assert!(size_of::<FILE_BASIC_INFO>() == 40);
    assert!(size_of::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>() == 16);
};

#[derive(Debug, Clone)]
struct VolumeInformation {
    filesystem: String,
    flags: u32,
}

/// Immutable description of one opened regular file.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FileSnapshot {
    volume: u64,
    file_id: u128,
    nlink: u64,
    size: u64,
    attributes: u32,
    last_write_time: i64,
}

impl FileSnapshot {
    fn is_sparse(self) -> bool {
        self.attributes & FILE_ATTRIBUTE_SPARSE_FILE != 0
    }

    fn has_integrity_stream(self) -> bool {
        self.attributes & FILE_ATTRIBUTE_INTEGRITY_STREAM != 0
    }

    /// Identity and content-defining fields. Access time is excluded because it
    /// is not part of content identity; the required timestamp freeze keeps
    /// our reads from advancing it, and [`verify_basic_unchanged`] proves that
    /// on success.
    fn content_identity(self) -> Self {
        Self {
            volume: self.volume,
            file_id: self.file_id,
            nlink: self.nlink,
            size: self.size,
            attributes: self.attributes,
            last_write_time: self.last_write_time,
        }
    }
}

fn unsupported(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message.into())
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn buffer_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).expect("fixed Windows structure fits in a DWORD")
}

fn classify_win32(code: Option<i32>) -> io::ErrorKind {
    let Some(code) = code.and_then(|code| u32::try_from(code).ok()) else {
        return io::ErrorKind::Other;
    };
    match code {
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_BUSY => io::ErrorKind::ResourceBusy,
        ERROR_NOT_SAME_DEVICE => io::ErrorKind::CrossesDevices,
        ERROR_WRITE_PROTECT => io::ErrorKind::ReadOnlyFilesystem,
        ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL => io::ErrorKind::StorageFull,
        ERROR_FILE_TOO_LARGE => io::ErrorKind::FileTooLarge,
        ERROR_HANDLE_EOF => io::ErrorKind::UnexpectedEof,
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED => {
            io::ErrorKind::Unsupported
        }
        _ => io::Error::from_raw_os_error(code as i32).kind(),
    }
}

/// Error kinds callers may treat as a benign, no-effect skip.
///
/// This predicate is intentionally narrow. It exists so a failure that happens
/// *after* an extent clone was attempted is never presented as one of these
/// skippable outcomes: by then some extents may already be shared, and the
/// destination is no longer known to be untouched.
fn is_no_effect_skip(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ResourceBusy
            | io::ErrorKind::Unsupported
            | io::ErrorKind::CrossesDevices
            | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Reclassify a failure that may follow an extent-clone attempt.
///
/// `FSCTL_DUPLICATE_EXTENTS_TO_FILE` is issued in chunks. Once any chunk has
/// been attempted, a skip-kind failure (busy, unsupported, cross-device,
/// read-only) can no longer be reported as "the destination was not touched":
/// earlier chunks may already have remapped extents, and even the failing
/// chunk's effect is not proved by the error code. Such errors become
/// `Other`, which callers must not treat as a no-effect skip. Errors that
/// already mean "mutation state unknown or inconsistent" keep their kind.
fn effect_unknown(error: io::Error) -> io::Error {
    if is_no_effect_skip(error.kind()) {
        io::Error::other(format!(
            "{error}; an extent clone was already attempted, so the destination is not guaranteed to be untouched"
        ))
    } else {
        error
    }
}

/// Capture the most recent Win32 error and convert the busy/sharing family to
/// a stable, skippable `ResourceBusy` instead of the generic `Uncategorized`.
fn win32_error(context: &str) -> io::Error {
    let source = io::Error::last_os_error();
    io::Error::new(
        classify_win32(source.raw_os_error()),
        format!("{context}: {source}"),
    )
}

fn path_error(context: &str, path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        classify_win32(source.raw_os_error()),
        format!("{context} {}: {source}", path.display()),
    )
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Open a path for read-only volume/locality classification.
///
/// Classification follows a final symbolic link or junction; only the mutating
/// clone path refuses reparse points, because those are the paths whose
/// identity the caller snapshotted.
fn open_probe(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    options
        .open(path)
        .map_err(|error| path_error("open for filesystem inspection", path, error))
}

/// Open a file for the in-place clone transaction.
///
/// `FILE_SHARE_READ` is intentional: it permits readers but denies new writers
/// and deleters. An existing incompatible handle makes the open fail with
/// `ERROR_SHARING_VIOLATION`, which [`classify_win32`] turns into
/// `ResourceBusy`.
fn open_clone_handle(path: &Path, role: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    options
        .open(path)
        .map_err(|error| path_error(&format!("open {role} for block clone"), path, error))
}

fn query_file_id(handle: HANDLE) -> io::Result<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `info` is a valid writable FILE_ID_INFO and the size matches the
    // class requested. The handle remains owned by the caller.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast::<c_void>(),
            buffer_size::<FILE_ID_INFO>(),
        )
    };
    if result == 0 {
        return Err(win32_error("GetFileInformationByHandleEx(FileIdInfo)"));
    }
    Ok(info)
}

fn query_standard(handle: HANDLE) -> io::Result<FILE_STANDARD_INFO> {
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: `info` is a valid writable FILE_STANDARD_INFO and the size
    // matches the class requested. The handle remains owned by the caller.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
            buffer_size::<FILE_STANDARD_INFO>(),
        )
    };
    if result == 0 {
        return Err(win32_error(
            "GetFileInformationByHandleEx(FileStandardInfo)",
        ));
    }
    Ok(info)
}

fn query_basic(handle: HANDLE) -> io::Result<FILE_BASIC_INFO> {
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: `info` is a valid writable FILE_BASIC_INFO and the size matches
    // the class requested. The handle remains owned by the caller.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&mut info as *mut FILE_BASIC_INFO).cast::<c_void>(),
            buffer_size::<FILE_BASIC_INFO>(),
        )
    };
    if result == 0 {
        return Err(win32_error("GetFileInformationByHandleEx(FileBasicInfo)"));
    }
    Ok(info)
}

fn query_volume(handle: HANDLE) -> io::Result<VolumeInformation> {
    let mut flags = 0u32;
    let mut filesystem_name = [0u16; 64];
    // SAFETY: the optional name/serial/component buffers are null with zero
    // length, and the two output buffers are valid for their stated lengths.
    let result = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            filesystem_name.as_mut_ptr(),
            filesystem_name.len() as u32,
        )
    };
    if result == 0 {
        return Err(win32_error("GetVolumeInformationByHandleW"));
    }
    let length = filesystem_name
        .iter()
        .position(|code| *code == 0)
        .unwrap_or(filesystem_name.len());
    Ok(VolumeInformation {
        filesystem: String::from_utf16_lossy(&filesystem_name[..length]),
        flags,
    })
}

fn query_integrity(handle: HANDLE) -> io::Result<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER> {
    let mut info = FSCTL_GET_INTEGRITY_INFORMATION_BUFFER::default();
    let mut returned = 0u32;
    // SAFETY: FSCTL_GET_INTEGRITY_INFORMATION takes no input and writes one
    // FSCTL_GET_INTEGRITY_INFORMATION_BUFFER; both pointers are valid.
    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_INTEGRITY_INFORMATION,
            null(),
            0,
            (&mut info as *mut FSCTL_GET_INTEGRITY_INFORMATION_BUFFER).cast::<c_void>(),
            buffer_size::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>(),
            &mut returned,
            null_mut(),
        )
    };
    if result == 0 {
        return Err(win32_error("FSCTL_GET_INTEGRITY_INFORMATION"));
    }
    if returned != buffer_size::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>() {
        return Err(invalid_data(format!(
            "FSCTL_GET_INTEGRITY_INFORMATION returned {returned} bytes, expected {}",
            buffer_size::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>()
        )));
    }
    Ok(info)
}

/// An 8-byte-aligned `FILE_REMOTE_PROTOCOL_INFO` request buffer.
///
/// `windows-sys` models the structure with 4-byte alignment, but the kernel's
/// probe for this information class requires an 8-byte-aligned user buffer.
/// A 4-aligned buffer is refused with `ERROR_NOACCESS` (998) before any
/// information is returned, with no protocol value to inspect. This wrapper
/// raises the alignment without changing the field layout or the size passed
/// to `GetFileInformationByHandleEx`.
#[repr(C, align(8))]
struct RemoteProtocolInfo(FILE_REMOTE_PROTOCOL_INFO);

// `StructureSize` is the native structure size, and the buffer must meet the
// kernel's alignment requirement for this class.
const _: () = {
    assert!(align_of::<RemoteProtocolInfo>() >= 8);
    assert!(align_of::<RemoteProtocolInfo>() >= align_of::<FILE_REMOTE_PROTOCOL_INFO>());
    assert!(size_of::<RemoteProtocolInfo>() >= size_of::<FILE_REMOTE_PROTOCOL_INFO>());
};

impl RemoteProtocolInfo {
    /// The documented request fields, with every reserved byte zeroed.
    ///
    /// `FILE_REMOTE_PROTOCOL_INFO` is an input/output parameter: the caller
    /// supplies `StructureVersion` (2 for Windows 8/Windows Server 2012 and
    /// later) and `StructureSize` (`sizeof` of the structure) before the call.
    /// Leaving those zeroed does not describe a valid request.
    fn request() -> Self {
        Self(FILE_REMOTE_PROTOCOL_INFO {
            StructureVersion: 2,
            StructureSize: u16::try_from(size_of::<FILE_REMOTE_PROTOCOL_INFO>())
                .expect("FILE_REMOTE_PROTOCOL_INFO fits in a USHORT"),
            ..FILE_REMOTE_PROTOCOL_INFO::default()
        })
    }
}

/// `true` only for the documented "this handle does not answer this class"
/// answers, i.e. a positively local file.
///
/// `ERROR_NOACCESS` is deliberately absent: it reports that the request buffer
/// itself was refused (typically because it was misaligned), so it proves
/// nothing about locality and must stay fail-closed.
fn remote_protocol_means_local(code: u32) -> bool {
    matches!(
        code,
        ERROR_INVALID_FUNCTION
            | ERROR_NOT_SUPPORTED
            | ERROR_CALL_NOT_IMPLEMENTED
            | ERROR_INVALID_PARAMETER
    )
}

/// `true` only when the handle positively reports a remote protocol.
///
/// Local files normally reject `FileRemoteProtocolInfo` with
/// `ERROR_INVALID_PARAMETER`; a few local filesystems report unsupported
/// instead. `ERROR_NOACCESS` is not one of those documented "this class is not
/// supported here" answers, so it is reported as "cannot verify", never as a
/// local file. Any other failure is likewise treated as "cannot verify", which
/// is conservative (the caller returns `Unsupported`).
fn is_remote(handle: HANDLE) -> io::Result<bool> {
    let mut info = RemoteProtocolInfo::request();
    // SAFETY: `info` is valid, 8-byte-aligned writable storage of at least the
    // requested class's size, and the handle remains owned by the caller. The
    // declared buffer size is the native structure size, matching
    // `StructureSize`.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileRemoteProtocolInfo,
            (&raw mut info.0).cast::<c_void>(),
            buffer_size::<FILE_REMOTE_PROTOCOL_INFO>(),
        )
    };
    if result != 0 {
        // A successful query is only meaningful when it names a protocol. Some
        // local filesystems answer with a zeroed structure instead of failing.
        return Ok(info.0.Protocol != 0);
    }
    let source = io::Error::last_os_error();
    match source
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
    {
        Some(code) if remote_protocol_means_local(code) => Ok(false),
        _ => Err(unsupported(format!(
            "cannot verify whether the filesystem is local: {source}"
        ))),
    }
}

fn volume_root(path: &Path) -> io::Result<Vec<u16>> {
    let path_wide = wide(path);
    let mut root = vec![0u16; 32_768];
    // SAFETY: `path_wide` is NUL-terminated and `root` is valid writable
    // storage for its stated length.
    let result =
        unsafe { GetVolumePathNameW(path_wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
    if result == 0 {
        return Err(unsupported(format!(
            "cannot determine the volume mount point for {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let length = root
        .iter()
        .position(|code| *code == 0)
        .unwrap_or(root.len());
    root.truncate(length);
    if root.is_empty() {
        return Err(unsupported(format!(
            "{} reported an empty volume mount point",
            path.display()
        )));
    }
    // GetDriveTypeW requires a NUL-terminated string.
    root.push(0);
    Ok(root)
}

fn ensure_supported_volume(handle: HANDLE, path: &Path) -> io::Result<()> {
    let volume = query_volume(handle).map_err(|error| {
        unsupported(format!(
            "cannot inspect the filesystem for {}: {error}",
            path.display()
        ))
    })?;
    if !volume.filesystem.eq_ignore_ascii_case("ReFS") {
        return Err(unsupported(format!(
            "{} is on filesystem {:?}, not ReFS/Dev Drive; block cloning requires ReFS",
            path.display(),
            volume.filesystem
        )));
    }
    if volume.flags & FILE_SUPPORTS_BLOCK_REFCOUNTING == 0 {
        return Err(unsupported(format!(
            "{} is on a ReFS volume that does not advertise FILE_SUPPORTS_BLOCK_REFCOUNTING",
            path.display()
        )));
    }
    if volume.flags & FILE_READ_ONLY_VOLUME != 0 {
        return Err(unsupported(format!(
            "{} is on a read-only volume",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_local(handle: HANDLE, path: &Path) -> io::Result<()> {
    if is_remote(handle)? {
        return Err(unsupported(format!(
            "{} is on a remote filesystem",
            path.display()
        )));
    }
    let root = volume_root(path)?;
    // SAFETY: `root` is NUL-terminated (GetVolumePathNameW writes a trailing
    // NUL) and contains at least one element.
    let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
    match drive_type {
        DRIVE_REMOTE => Err(unsupported(format!(
            "{} is on a remote drive",
            path.display()
        ))),
        DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR => Err(unsupported(format!(
            "{} is on a drive whose locality cannot be verified",
            path.display()
        ))),
        _ => Ok(()),
    }
}

/// Volume GUID path prefix (`\\?\Volume{...}`) for an open handle.
///
/// The 64-bit volume serial in `FILE_ID_INFO` is opaque and documented as not
/// necessarily unique. The GUID prefix is the stronger same-volume check used
/// before mutating a destination.
fn volume_guid(handle: HANDLE, path: &Path) -> io::Result<String> {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: `buffer` is valid writable storage for its stated length and the
    // handle remains owned by the caller.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            VOLUME_NAME_GUID,
        )
    };
    if length == 0 {
        return Err(unsupported(format!(
            "cannot read the volume GUID path for {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let length = usize::try_from(length).unwrap_or(buffer.len());
    if length >= buffer.len() {
        return Err(unsupported(format!(
            "volume GUID path for {} exceeded the inspection buffer",
            path.display()
        )));
    }
    let text = String::from_utf16_lossy(&buffer[..length]);
    let lower = text.to_ascii_lowercase();
    let Some(close) = lower.find('}') else {
        return Err(unsupported(format!(
            "{} returned an unexpected volume GUID path {text:?}",
            path.display()
        )));
    };
    if !lower.starts_with(r"\\?\volume{") {
        return Err(unsupported(format!(
            "{} returned an unexpected volume GUID path {text:?}",
            path.display()
        )));
    }
    Ok(lower[..=close].to_owned())
}

/// Cluster size reported by the volume geometry, used when the ReFS integrity
/// query reports zero (older ReFS implementations).
fn volume_cluster_size(path: &Path) -> io::Result<u64> {
    let root = volume_root(path)?;
    let mut sectors_per_cluster = 0u32;
    let mut bytes_per_sector = 0u32;
    let mut free_clusters = 0u32;
    let mut total_clusters = 0u32;
    // SAFETY: `root` is NUL-terminated and the four output pointers are valid
    // writable storage.
    let result = unsafe {
        GetDiskFreeSpaceW(
            root.as_ptr(),
            &mut sectors_per_cluster,
            &mut bytes_per_sector,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if result == 0 {
        return Err(unsupported(format!(
            "cannot read cluster geometry for {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let cluster = u64::from(sectors_per_cluster) * u64::from(bytes_per_sector);
    if cluster == 0 {
        return Err(unsupported(format!(
            "{} reports a zero cluster size",
            path.display()
        )));
    }
    Ok(cluster)
}

fn inspect(file: &File, path: &Path, role: &str) -> io::Result<FileSnapshot> {
    let handle = file.as_raw_handle() as HANDLE;
    let id = query_file_id(handle)
        .map_err(|error| path_error(&format!("read {role} file identity for"), path, error))?;
    let standard = query_standard(handle)
        .map_err(|error| path_error(&format!("read {role} standard info for"), path, error))?;
    let basic = query_basic(handle)
        .map_err(|error| path_error(&format!("read {role} basic info for"), path, error))?;

    if standard.Directory {
        return Err(invalid_input(format!(
            "{}: {role} is a directory, not a regular file",
            path.display()
        )));
    }
    if standard.DeletePending {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("{}: {role} is marked for deletion", path.display()),
        ));
    }
    if standard.NumberOfLinks != 1 {
        return Err(invalid_input(format!(
            "{}: {role} has {} hard links; refusing to deduplicate a multiply-linked inode",
            path.display(),
            standard.NumberOfLinks
        )));
    }
    if standard.EndOfFile < 0 {
        return Err(invalid_data(format!(
            "{}: {role} reported a negative size {}",
            path.display(),
            standard.EndOfFile
        )));
    }

    let attributes = basic.FileAttributes;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(unsupported(format!(
            "{}: {role} is a reparse point; block clone requires a non-reparse handle",
            path.display()
        )));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 || attributes & FILE_ATTRIBUTE_DEVICE != 0 {
        return Err(invalid_input(format!(
            "{}: {role} is not a regular file (attributes 0x{attributes:08x})",
            path.display()
        )));
    }
    let unsupported_attributes = FILE_ATTRIBUTE_COMPRESSED
        | FILE_ATTRIBUTE_ENCRYPTED
        | FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_READONLY
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_VIRTUAL;
    if attributes & unsupported_attributes != 0 {
        return Err(unsupported(format!(
            "{}: {role} has attributes 0x{attributes:08x} that are incompatible with block cloning",
            path.display()
        )));
    }

    Ok(FileSnapshot {
        volume: id.VolumeSerialNumber,
        file_id: u128::from_le_bytes(id.FileId.Identifier),
        nlink: u64::from(standard.NumberOfLinks),
        size: standard.EndOfFile as u64,
        attributes,
        last_write_time: basic.LastWriteTime,
    })
}

fn revalidate(file: &File, path: &Path, role: &str, expected: FileSnapshot) -> io::Result<()> {
    let current = inspect(file, path, role)?;
    if current.content_identity() != expected.content_identity() {
        return Err(invalid_data(format!(
            "{}: {role} changed during the block-clone transaction; refusing to continue",
            path.display()
        )));
    }
    Ok(())
}

fn read_chunk<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
    path: &Path,
    role: &str,
) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(path_error(
                    &format!("read {role} for byte verification"),
                    path,
                    error,
                ));
            }
        }
    }
    Ok(filled)
}

/// Compare the complete contents through the already-open handles.
fn verify_equal(
    source: &File,
    destination: &File,
    source_path: &Path,
    destination_path: &Path,
) -> io::Result<()> {
    let mut source = source;
    let mut destination = destination;
    let mut source_buffer = vec![0u8; 256 * 1024];
    let mut destination_buffer = vec![0u8; 256 * 1024];
    loop {
        let source_count = read_chunk(&mut source, &mut source_buffer, source_path, "source")?;
        let destination_count = read_chunk(
            &mut destination,
            &mut destination_buffer,
            destination_path,
            "destination",
        )?;
        if source_count != destination_count {
            return Err(invalid_data(format!(
                "{} and {} read different lengths during byte verification",
                source_path.display(),
                destination_path.display()
            )));
        }
        if source_count == 0 {
            return Ok(());
        }
        if source_buffer[..source_count] != destination_buffer[..destination_count] {
            return Err(invalid_data(format!(
                "{} and {} differ; a digest match must not be used as proof of equal bytes",
                source_path.display(),
                destination_path.display()
            )));
        }
    }
}

/// The documented `-1` timestamp-suppression request.
///
/// Only the three auto-updated fields are frozen. `CreationTime` and the
/// attributes are left alone (zero means "no change"), because the caller
/// snapshotted them and the clone must preserve them exactly.
fn timestamp_freeze() -> FILE_BASIC_INFO {
    FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: -1,
        LastWriteTime: -1,
        ChangeTime: -1,
        FileAttributes: 0,
    }
}

/// Suppress time-stamp maintenance for every subsequent operation on this
/// handle, failing closed if the filesystem does not accept the suppression.
///
/// `-1` is the documented `FILE_BASIC_INFORMATION` value meaning "do not
/// change this value for all subsequent operations on the same handle" for
/// `LastAccessTime`, `LastWriteTime` and `ChangeTime`. `CreationTime` and the
/// attributes are left alone.
///
/// # Fail-closed semantics
///
/// This function is called **before** any mutating FSCTL. If the filesystem
/// rejects the freeze request (`SetFileInformationByHandle` returns failure)
/// or if the freeze itself alters metadata (a filesystem that stores `-1`
/// literally), this function returns an error and the caller must not proceed
/// to the block clone. The rationale is that SIGKILL between the FSCTL and any
/// post-completion restore would leave timestamps permanently advanced; since
/// restore cannot be guaranteed under kill, we refuse to mutate unless the
/// freeze is confirmed effective on the same handle that will be used for the
/// FSCTL.
///
/// A rejected request that left metadata unchanged is a true no-effect skip.
/// If the request itself changed metadata, the original values are repaired
/// immediately; a successful repair is reported as `Unsupported` (no extent
/// clone occurred), while a repair that cannot be proved is reported as
/// `Other` so it is never mistaken for an untouched destination.
///
/// When this function succeeds, `LastAccessTime`, `LastWriteTime` and
/// `ChangeTime` are frozen for the lifetime of this handle. On ReFS (the only
/// filesystem that reaches this code path), the freeze is expected to be
/// honoured. `ChangeTime` preservation is therefore conditional on freeze
/// success, not an inherent Win32 limitation: when frozen, no operation on
/// this handle advances it; when not frozen, we do not proceed.
fn freeze_timestamps(
    handle: HANDLE,
    path: &Path,
    role: &str,
    original: FILE_BASIC_INFO,
) -> io::Result<()> {
    let before = query_basic(handle).map_err(|error| {
        path_error(
            &format!("read {role} metadata before freezing"),
            path,
            error,
        )
    })?;
    let frozen = timestamp_freeze();
    // SAFETY: `frozen` is a valid FILE_BASIC_INFO and `handle` is an open
    // handle owned by the caller. `SetFileInformationByHandle` does not retain
    // the pointer.
    let result = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&frozen as *const FILE_BASIC_INFO).cast::<c_void>(),
            buffer_size::<FILE_BASIC_INFO>(),
        )
    };
    // Capture the API error before querying: query_basic may overwrite the
    // thread's last-error value.
    let set_error = (result == 0).then(io::Error::last_os_error);
    let after = query_basic(handle).map_err(|error| {
        path_error(&format!("read {role} metadata after freezing"), path, error)
    })?;
    if after.CreationTime != before.CreationTime
        || after.LastAccessTime != before.LastAccessTime
        || after.LastWriteTime != before.LastWriteTime
        || after.ChangeTime != before.ChangeTime
        || after.FileAttributes != before.FileAttributes
    {
        // The filesystem took -1 literally or otherwise mutated metadata as a
        // side effect of the freeze attempt. Repair the original values while
        // still before any extent clone, then fail closed.
        return match restore_basic_info(handle, path, role, original) {
            Ok(()) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "{}: {role} timestamp suppression is not effective (the request changed metadata); \
                     original metadata was restored and the block clone was not attempted",
                    path.display()
                ),
            )),
            Err(restore_error) => Err(io::Error::other(format!(
                "{}: {role} timestamp suppression changed metadata and restoration could not be proved: \
                 {restore_error}; no extent clone was attempted, but metadata may be modified",
                path.display()
            ))),
        };
    }
    if let Some(error) = set_error {
        // Fail closed: the filesystem refused to suppress timestamp updates.
        // The request left metadata unchanged, so no data or metadata was
        // mutated and this remains a no-effect skip.
        return Err(path_error(
            &format!("freeze {role} timestamps (required before block clone)"),
            path,
            error,
        ));
    }
    Ok(())
}

fn flush(file: &File, path: &Path, role: &str) -> io::Result<()> {
    // SAFETY: the handle is owned by `file` and remains open for this call.
    let result = unsafe { FlushFileBuffers(file.as_raw_handle() as HANDLE) };
    if result == 0 {
        return Err(path_error(
            &format!("flush {role} before block clone"),
            path,
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// Restore the timestamp/attribute fields changed by a freeze attempt that a
/// filesystem took literally.
///
/// This is only used to repair a `-1` freeze that unexpectedly mutated a
/// field. It is deliberately not part of the success path: the transaction
/// fails closed unless the freeze is effective, so there is no
/// restore-on-completion fallback to rely on.
fn restore_basic_info(
    handle: HANDLE,
    path: &Path,
    role: &str,
    original: FILE_BASIC_INFO,
) -> io::Result<()> {
    let current = query_basic(handle).map_err(|error| {
        path_error(
            &format!("read {role} metadata for restoration of"),
            path,
            error,
        )
    })?;
    let matches = |wanted: i64, actual: i64| wanted == 0 || wanted == actual;
    if matches(original.CreationTime, current.CreationTime)
        && matches(original.LastAccessTime, current.LastAccessTime)
        && matches(original.LastWriteTime, current.LastWriteTime)
        && matches(original.ChangeTime, current.ChangeTime)
        && (original.FileAttributes == 0 || original.FileAttributes == current.FileAttributes)
    {
        return Ok(());
    }

    let desired = FILE_BASIC_INFO {
        CreationTime: original.CreationTime,
        LastAccessTime: original.LastAccessTime,
        LastWriteTime: original.LastWriteTime,
        // FILE_BASIC_INFO documents explicit ChangeTime as settable on NTFS
        // and ReFS; zero means "leave it alone" for filesystems that reject
        // an explicit value.
        ChangeTime: original.ChangeTime,
        FileAttributes: original.FileAttributes,
    };
    // SAFETY: `desired` is a valid FILE_BASIC_INFO and the size matches the
    // class requested. The handle remains owned by the caller.
    let result = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&desired as *const FILE_BASIC_INFO).cast::<c_void>(),
            buffer_size::<FILE_BASIC_INFO>(),
        )
    };
    if result == 0 {
        return Err(path_error(
            &format!("restore {role} metadata for"),
            path,
            io::Error::last_os_error(),
        ));
    }

    let after = query_basic(handle)
        .map_err(|error| path_error(&format!("verify {role} metadata for"), path, error))?;
    let expected_matches = matches(original.CreationTime, after.CreationTime)
        && matches(original.LastAccessTime, after.LastAccessTime)
        && matches(original.LastWriteTime, after.LastWriteTime)
        && matches(original.ChangeTime, after.ChangeTime)
        && (original.FileAttributes == 0 || original.FileAttributes == after.FileAttributes);
    if !expected_matches {
        return Err(invalid_data(format!(
            "{}: {role} metadata was not restored exactly",
            path.display()
        )));
    }
    Ok(())
}

/// Prove that the freeze protected every required basic-info field through the
/// transaction.
///
/// The documented `-1` freeze covers `LastAccessTime`, `LastWriteTime` and
/// `ChangeTime` for I/O on the same handle, but documentation is not proof for
/// an unverified native ReFS path. After the FSCTL, re-read `FILE_BASIC_INFO`
/// through the same handles and require every field captured before the freeze
/// to be exactly unchanged. This is what allows a successful return to claim
/// metadata preservation: without the equality, the operation fails instead.
fn verify_basic_unchanged(
    handle: HANDLE,
    path: &Path,
    role: &str,
    original: &FILE_BASIC_INFO,
) -> io::Result<()> {
    let after = query_basic(handle).map_err(effect_unknown)?;
    let fields = [
        ("CreationTime", original.CreationTime, after.CreationTime),
        (
            "LastAccessTime",
            original.LastAccessTime,
            after.LastAccessTime,
        ),
        ("LastWriteTime", original.LastWriteTime, after.LastWriteTime),
        ("ChangeTime", original.ChangeTime, after.ChangeTime),
        (
            "FileAttributes",
            i64::from(original.FileAttributes),
            i64::from(after.FileAttributes),
        ),
    ];
    if let Some((field, before, after)) = fields
        .into_iter()
        .find(|(_, before, after)| before != after)
    {
        return Err(invalid_data(format!(
            "{}: {role} {field} changed from {before} to {after} despite the required timestamp freeze; metadata preservation could not be proved",
            path.display()
        )));
    }
    Ok(())
}

fn clone_error(
    offset: u64,
    length: u64,
    source: io::Error,
    source_path: &Path,
    destination_path: &Path,
) -> io::Error {
    io::Error::new(
        classify_win32(source.raw_os_error()),
        format!(
            "FSCTL_DUPLICATE_EXTENTS_TO_FILE {} -> {} offset={offset} length={length}: {source}",
            source_path.display(),
            destination_path.display()
        ),
    )
}

/// Clone the aligned prefix of an already-verified pair.
///
/// Both handles are positioned at EOF after [`verify_equal`]; the FSCTL does
/// not use the file pointer, so no seek is needed.
///
/// In unit-test builds only, after every chunk succeeds this function can
/// record a path-specific checkpoint marker and block briefly, so the
/// killed-clone test can prove an actual extent share happened before it
/// terminates the process. The hook is compiled out of non-test builds and is
/// controlled solely by a test environment variable.
///
/// # Failure classification
///
/// Only failures that happen before the first `DeviceIoControl` call may
/// escape as no-effect skip kinds such as `Unsupported` (the sub-cluster
/// refusal below). Once a chunk has been attempted, every failure is passed
/// through [`effect_unknown`], because earlier chunks may already share
/// extents. In particular, a busy or unsupported error from a later chunk is
/// never reported as a benign skip.
fn clone_aligned_prefix(
    source: &File,
    destination: &File,
    source_path: &Path,
    destination_path: &Path,
    size: u64,
    cluster_size: u64,
) -> io::Result<()> {
    let prefix = (size / cluster_size) * cluster_size;
    if prefix == 0 {
        return Err(unsupported(format!(
            "{} and {} are smaller than one {} byte cluster; there is no aligned extent to share",
            source_path.display(),
            destination_path.display(),
            cluster_size
        )));
    }

    let mut offset = 0u64;
    let mut attempted = false;
    while offset < prefix {
        let remaining = prefix - offset;
        let length = remaining.min(MAX_CLONE_BYTES);
        debug_assert_eq!(length % cluster_size, 0);
        let source_offset = i64::try_from(offset).map_err(|_| {
            let error = unsupported(format!(
                "{} is too large for a 64-bit block-clone offset",
                source_path.display()
            ));
            if attempted {
                effect_unknown(error)
            } else {
                error
            }
        })?;
        let target_offset = source_offset;
        let byte_count = i64::try_from(length).map_err(|_| {
            let error = unsupported(format!(
                "block-clone chunk length {length} does not fit in LARGE_INTEGER"
            ));
            if attempted {
                effect_unknown(error)
            } else {
                error
            }
        })?;
        let request = DUPLICATE_EXTENTS_DATA {
            FileHandle: source.as_raw_handle() as HANDLE,
            SourceFileOffset: source_offset,
            TargetFileOffset: target_offset,
            ByteCount: byte_count,
        };
        let mut returned = 0u32;
        // Mark the possibility of mutation before the call, not after it: even
        // a failing FSCTL may have applied part of its request.
        attempted = true;
        // SAFETY: `request` is a valid DUPLICATE_EXTENTS_DATA, the source
        // handle is open for the duration of the call, the destination handle
        // is the device handle, and there is no output buffer.
        let result = unsafe {
            DeviceIoControl(
                destination.as_raw_handle() as HANDLE,
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                (&request as *const DUPLICATE_EXTENTS_DATA).cast::<c_void>(),
                DUPLICATE_EXTENTS_DATA_SIZE,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if result == 0 {
            return Err(effect_unknown(clone_error(
                offset,
                length,
                io::Error::last_os_error(),
                source_path,
                destination_path,
            )));
        }
        offset += length;
    }
    // Test-only checkpoint: when the kill probe is active, record that every
    // native FSCTL_DUPLICATE_EXTENTS_TO_FILE for the aligned prefix returned
    // success, then block here. This lives only in test builds so the
    // production binary has no public/test-environment switch. The parent
    // waits for this path-specific marker as proof of mutation and only then
    // kills the child, so the kill is strictly after a successful extent share
    // and before the caller's post-FSCTL identity/timestamp verification.
    #[cfg(test)]
    if let Some(marker) = std::env::var_os("FERUN_WINDOWS_KILL_PROBE_CLONE_MARKER") {
        use std::io::Write;
        let marker_path = std::path::PathBuf::from(&marker);
        let temp_path = marker_path.with_extension("partial");
        if let Some(parent) = marker_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let payload = format!(
            "{}\n{}\n{}\n",
            source_path.display(),
            destination_path.display(),
            prefix
        );
        // Write and flush a side file, then rename it into place. The parent
        // only observes the marker once its contents are complete, so it
        // cannot read a half-written proof and mistake it for the expected
        // aligned-prefix evidence.
        let wrote = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .and_then(|mut file| {
                file.write_all(payload.as_bytes())?;
                file.sync_all()
            })
            .is_ok();
        if wrote {
            let _ = std::fs::rename(&temp_path, &marker_path);
        }
        if !wrote || !marker_path.exists() {
            return Err(io::Error::other(format!(
                "test checkpoint could not be recorded at {}",
                marker_path.display()
            )));
        }
        // Hold until the parent terminates this process. Returning would let
        // the caller continue into post-FSCTL verification, which is exactly
        // what the killed-clone test must exclude. The timeout only keeps a
        // broken parent from leaking the child forever.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        return Err(io::Error::other(
            "test checkpoint timed out before the parent terminated the process",
        ));
    }
    Ok(())
}

/// Deduplicate `destination` against `source` with an in-place ReFS block
/// clone. Both paths must already be covered by the caller's locks.
pub(super) fn clone_pair(source: &Path, destination: &Path) -> io::Result<()> {
    if source == destination {
        return Err(invalid_input(
            "source and destination are the same path; nothing can be deduplicated",
        ));
    }

    // Capability and locality gates before opening a writable destination:
    // NTFS, remote shares and unknown filesystems are skipped without any
    // chance of mutation.
    support(source)?;
    support(destination)?;
    local(source)?;
    local(destination)?;

    let source_file = open_clone_handle(source, "source")?;
    let destination_file = open_clone_handle(destination, "destination")?;

    // Recheck the capability on the handles, so a path swap between the
    // probes and the opens cannot bypass the ReFS requirement.
    ensure_supported_volume(source_file.as_raw_handle() as HANDLE, source)?;
    ensure_supported_volume(destination_file.as_raw_handle() as HANDLE, destination)?;
    if is_remote(source_file.as_raw_handle() as HANDLE)?
        || is_remote(destination_file.as_raw_handle() as HANDLE)?
    {
        return Err(unsupported(
            "one of the opened handles is on a remote filesystem",
        ));
    }
    let source_guid = volume_guid(source_file.as_raw_handle() as HANDLE, source)?;
    let destination_guid = volume_guid(destination_file.as_raw_handle() as HANDLE, destination)?;
    if source_guid != destination_guid {
        return Err(io::Error::new(
            io::ErrorKind::CrossesDevices,
            format!(
                "{} and {} are on different volumes ({source_guid} vs {destination_guid}); block clone requires one volume",
                source.display(),
                destination.display()
            ),
        ));
    }

    let source_snapshot = inspect(&source_file, source, "source")?;
    let destination_snapshot = inspect(&destination_file, destination, "destination")?;

    if source_snapshot.volume != destination_snapshot.volume {
        return Err(io::Error::new(
            io::ErrorKind::CrossesDevices,
            format!(
                "{} and {} are on different volumes ({:#x} vs {:#x}); block clone requires one volume",
                source.display(),
                destination.display(),
                source_snapshot.volume,
                destination_snapshot.volume
            ),
        ));
    }
    if source_snapshot.file_id == destination_snapshot.file_id {
        return Err(invalid_input(format!(
            "{} and {} resolve to the same file ID; refusing to clone a file onto itself",
            source.display(),
            destination.display()
        )));
    }
    if source_snapshot.size != destination_snapshot.size {
        return Err(invalid_data(format!(
            "{} and {} have different sizes ({} vs {}); refusing a content mismatch",
            source.display(),
            destination.display(),
            source_snapshot.size,
            destination_snapshot.size
        )));
    }
    if source_snapshot.is_sparse() != destination_snapshot.is_sparse() {
        return Err(unsupported(format!(
            "{} and {} differ in sparse-file state; ReFS block clone requires identical sparse settings",
            source.display(),
            destination.display()
        )));
    }
    if source_snapshot.has_integrity_stream() != destination_snapshot.has_integrity_stream() {
        return Err(unsupported(format!(
            "{} and {} differ in integrity-stream state; ReFS block clone requires identical settings",
            source.display(),
            destination.display()
        )));
    }

    let source_basic = query_basic(source_file.as_raw_handle() as HANDLE)
        .map_err(|error| path_error("read source metadata for", source, error))?;
    let destination_basic = query_basic(destination_file.as_raw_handle() as HANDLE)
        .map_err(|error| path_error("read destination metadata for", destination, error))?;

    // Required timestamp suppression happens before any byte read or mutating
    // FSCTL, on the exact handles that will be used for both. If either freeze
    // is rejected or is not effective, the operation fails here with the
    // destination untouched. There is no restore-on-completion fallback:
    // SIGKILL between the FSCTL and a later restore would leave timestamps
    // advanced, so preservation must come from the freeze itself, not from
    // code that might never run.
    freeze_timestamps(
        source_file.as_raw_handle() as HANDLE,
        source,
        "source",
        source_basic,
    )?;
    freeze_timestamps(
        destination_file.as_raw_handle() as HANDLE,
        destination,
        "destination",
        destination_basic,
    )?;

    // No post-completion restore and no metadata repair: the freeze was
    // required before mutation, and a failure after an attempted FSCTL may
    // have shared extents, so it must be reported as a failure rather than
    // downgraded to a no-effect skip.
    (|| -> io::Result<()> {
        let source_integrity =
            query_integrity(source_file.as_raw_handle() as HANDLE).map_err(|error| {
                unsupported(format!(
                    "cannot read ReFS integrity information for {}: {error}",
                    source.display()
                ))
            })?;
        let destination_integrity = query_integrity(destination_file.as_raw_handle() as HANDLE)
            .map_err(|error| {
                unsupported(format!(
                    "cannot read ReFS integrity information for {}: {error}",
                    destination.display()
                ))
            })?;
        if source_integrity.ChecksumAlgorithm != destination_integrity.ChecksumAlgorithm
            || source_integrity.Flags != destination_integrity.Flags
            || source_integrity.ChecksumChunkSizeInBytes
                != destination_integrity.ChecksumChunkSizeInBytes
        {
            return Err(unsupported(format!(
                "{} and {} have different ReFS integrity-stream settings",
                source.display(),
                destination.display()
            )));
        }
        let source_cluster_size = u64::from(source_integrity.ClusterSizeInBytes);
        let destination_cluster_size = u64::from(destination_integrity.ClusterSizeInBytes);
        let cluster_size = if source_cluster_size == 0 {
            volume_cluster_size(source)?
        } else {
            source_cluster_size
        };
        let destination_cluster_size = if destination_cluster_size == 0 {
            volume_cluster_size(destination)?
        } else {
            destination_cluster_size
        };
        if cluster_size == 0
            || !cluster_size.is_power_of_two()
            || !matches!(cluster_size, 4096 | 65_536)
        {
            return Err(unsupported(format!(
                "ReFS reported an unsupported cluster size {cluster_size} for {}",
                source.display()
            )));
        }
        if destination_cluster_size != cluster_size {
            return Err(unsupported(format!(
                "{} and {} report different cluster sizes",
                source.display(),
                destination.display()
            )));
        }

        // The content comparison is the proof that remapping extents cannot
        // change a single visible byte. It is done under the exclusive share
        // modes, with required timestamp suppression active, so no new writer
        // can invalidate the bytes and the read cannot advance required
        // metadata.
        verify_equal(&source_file, &destination_file, source, destination)?;
        revalidate(&source_file, source, "source", source_snapshot)?;
        revalidate(
            &destination_file,
            destination,
            "destination",
            destination_snapshot,
        )?;

        // Flush both files: ReFS block cloning reads on-disk extents, and the
        // source may still have dirty cached data. Flushing the destination as
        // well avoids mixing cached destination pages with freshly remapped
        // extents.
        flush(&source_file, source, "source")?;
        flush(&destination_file, destination, "destination")?;

        clone_aligned_prefix(
            &source_file,
            &destination_file,
            source,
            destination,
            source_snapshot.size,
            cluster_size,
        )?;

        // The clone must not alter identity, link count or logical size.
        let source_after = inspect(&source_file, source, "source").map_err(effect_unknown)?;
        let destination_after =
            inspect(&destination_file, destination, "destination").map_err(effect_unknown)?;
        if source_after.volume != source_snapshot.volume
            || source_after.file_id != source_snapshot.file_id
            || source_after.nlink != source_snapshot.nlink
            || source_after.size != source_snapshot.size
        {
            return Err(invalid_data(format!(
                "{} changed identity or size during the block clone",
                source.display()
            )));
        }
        if destination_after.volume != destination_snapshot.volume
            || destination_after.file_id != destination_snapshot.file_id
            || destination_after.nlink != destination_snapshot.nlink
            || destination_after.size != destination_snapshot.size
        {
            return Err(invalid_data(format!(
                "{} changed identity or size during the block clone",
                destination.display()
            )));
        }

        // Prove, rather than assume, that required metadata survived. The
        // documented -1 freeze covers all three auto-updated timestamps, but a
        // success claim is only made when this handle-level re-read shows
        // every field unchanged.
        verify_basic_unchanged(
            source_file.as_raw_handle() as HANDLE,
            source,
            "source",
            &source_basic,
        )?;
        verify_basic_unchanged(
            destination_file.as_raw_handle() as HANDLE,
            destination,
            "destination",
            &destination_basic,
        )?;
        Ok(())
    })()
}

/// Whether `path` supports a verified native block clone.
///
/// ReFS (including a Dev Drive) with `FILE_SUPPORTS_BLOCK_REFCOUNTING` and a
/// writable volume is required. NTFS, FAT and unknown filesystems return
/// `Unsupported`.
pub(super) fn support(path: &Path) -> io::Result<()> {
    let file = open_probe(path)?;
    ensure_supported_volume(file.as_raw_handle() as HANDLE, path)
}

/// Whether `path` is on a positively identified local filesystem.
///
/// A handle-level remote-protocol query plus `GetDriveTypeW` are both used;
/// remote, unknown and unverifiable mount types are rejected.
pub(super) fn local(path: &Path) -> io::Result<()> {
    let file = open_probe(path)?;
    ensure_local(file.as_raw_handle() as HANDLE, path)
}

/// Return `(volume serial, full 128-bit file ID, hard-link count)` for an
/// already-open native handle.
///
/// The volume serial is the 64-bit `FILE_ID_INFO::VolumeSerialNumber`, not the
/// legacy 32-bit `BY_HANDLE_FILE_INFORMATION::dwVolumeSerialNumber`. The
/// 128-bit ID is read in little-endian byte order. The third element is the
/// hard-link count from `FILE_STANDARD_INFO`, not the file size.
///
/// # Visibility
///
/// This is crate-visible because `crate::hash` (a sibling of the platform
/// module) calls it; `pub(super)` would only reach the platform module and
/// would not compile from `hash`.
pub(crate) fn identity(file: &std::fs::File) -> io::Result<(u64, u128, u64)> {
    let handle = file.as_raw_handle() as HANDLE;
    let id = query_file_id(handle)?;
    let standard = query_standard(handle)?;
    Ok((
        id.VolumeSerialNumber,
        u128::from_le_bytes(id.FileId.Identifier),
        u64::from(standard.NumberOfLinks),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, FileTimes};
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Synthetic test directory. It prefers `FERUN_FIXTURE_ROOT` so a ReFS CI
    /// job exercises the real block-clone path rather than the runner's NTFS
    /// system volume.
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let base = std::env::var_os("FERUN_FIXTURE_ROOT")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let unique = format!(
                "ferun-windows-test-{}-{}",
                std::process::id(),
                TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            );
            let path = base.join(unique);
            fs::create_dir(&path).expect("create synthetic test directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("write synthetic file");
    }

    fn set_modified(path: &Path, modified: SystemTime) {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open synthetic file to set mtime");
        file.set_times(FileTimes::new().set_modified(modified))
            .expect("set synthetic file mtime");
    }

    fn identity_of(path: &Path) -> (u64, u128, u64) {
        let file = File::open(path).expect("open synthetic file for identity");
        identity(&file).expect("read native file identity")
    }

    fn basic_info_of(path: &Path) -> FILE_BASIC_INFO {
        // Metadata-only access: opening for data read could itself account an
        // access, which would confound the comparison. Use the same access
        // mask as the classification probe.
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)
            .expect("open synthetic file for basic info");
        query_basic(file.as_raw_handle() as HANDLE).expect("read native basic info")
    }

    fn assert_basic_unchanged(before: &FILE_BASIC_INFO, after: &FILE_BASIC_INFO, role: &str) {
        assert_eq!(
            before.CreationTime, after.CreationTime,
            "{role} CreationTime"
        );
        assert_eq!(
            before.LastAccessTime, after.LastAccessTime,
            "{role} LastAccessTime"
        );
        assert_eq!(
            before.LastWriteTime, after.LastWriteTime,
            "{role} LastWriteTime"
        );
        assert_eq!(before.ChangeTime, after.ChangeTime, "{role} ChangeTime");
        assert_eq!(
            before.FileAttributes, after.FileAttributes,
            "{role} attributes"
        );
    }

    fn fixture_filesystem() -> Option<String> {
        std::env::var("FERUN_FIXTURE_FS")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
    }

    /// Cluster size to expect from the production block-clone path.
    ///
    /// Mirrors `clone`: prefer the ReFS integrity cluster size and fall back
    /// to volume geometry, without opening a second handle that could contend
    /// with the child's clone open.
    fn cluster_size_for(path: &Path) -> u64 {
        let file = open_probe(path).expect("open test file for cluster inspection");
        match query_integrity(file.as_raw_handle() as HANDLE) {
            Ok(info) if info.ClusterSizeInBytes != 0 => u64::from(info.ClusterSizeInBytes),
            _ => volume_cluster_size(path).expect("read fixture cluster size"),
        }
    }

    #[test]
    fn timestamp_freeze_covers_all_auto_updated_times_only() {
        let freeze = timestamp_freeze();
        assert_eq!(
            freeze.LastAccessTime, -1,
            "LastAccessTime must be frozen before reads"
        );
        assert_eq!(
            freeze.LastWriteTime, -1,
            "LastWriteTime must be frozen before the clone"
        );
        assert_eq!(
            freeze.ChangeTime, -1,
            "ChangeTime must be frozen; it is not inherently unavoidable"
        );
        assert_eq!(
            freeze.CreationTime, 0,
            "CreationTime must be left unchanged"
        );
        assert_eq!(
            freeze.FileAttributes, 0,
            "attributes must be left unchanged"
        );
    }

    #[test]
    fn no_effect_skip_classification_is_narrow() {
        for kind in [
            io::ErrorKind::ResourceBusy,
            io::ErrorKind::Unsupported,
            io::ErrorKind::CrossesDevices,
            io::ErrorKind::ReadOnlyFilesystem,
        ] {
            assert!(is_no_effect_skip(kind), "{kind:?} must be a skip");
        }
        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::StorageFull,
            io::ErrorKind::FileTooLarge,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Other,
        ] {
            assert!(!is_no_effect_skip(kind), "{kind:?} must not be a skip");
        }
    }

    #[test]
    fn effect_unknown_reclassifies_every_skippable_kind() {
        for kind in [
            io::ErrorKind::ResourceBusy,
            io::ErrorKind::Unsupported,
            io::ErrorKind::CrossesDevices,
            io::ErrorKind::ReadOnlyFilesystem,
        ] {
            let error = effect_unknown(io::Error::new(kind, "synthetic"));
            assert_eq!(
                error.kind(),
                io::ErrorKind::Other,
                "{kind:?} must not escape as a no-effect skip after an FSCTL"
            );
            assert!(
                error.to_string().contains("not guaranteed to be untouched"),
                "message must not claim the destination is untouched: {error}"
            );
        }

        let error = effect_unknown(invalid_data("content changed"));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "content changed");
    }

    #[test]
    fn remote_protocol_request_sets_documented_fields() {
        let request = RemoteProtocolInfo::request();
        assert_eq!(
            request.0.StructureVersion, 2,
            "StructureVersion must be 2 for Windows 8 / Server 2012 and later"
        );
        assert_eq!(
            u32::from(request.0.StructureSize),
            buffer_size::<FILE_REMOTE_PROTOCOL_INFO>(),
            "StructureSize must equal sizeof(FILE_REMOTE_PROTOCOL_INFO)"
        );
        assert!(
            align_of::<RemoteProtocolInfo>() >= 8,
            "FileRemoteProtocolInfo requires an 8-byte-aligned request buffer"
        );
    }

    #[test]
    fn noaccess_is_never_treated_as_a_local_answer() {
        // ERROR_NOACCESS (998) is the kernel's refusal of the request buffer,
        // not the documented "this class is unsupported here" local answer.
        assert!(
            !remote_protocol_means_local(windows_sys::Win32::Foundation::ERROR_NOACCESS),
            "ERROR_NOACCESS must stay fail-closed, not accept the path as local"
        );
        for code in [
            ERROR_INVALID_PARAMETER,
            ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED,
            ERROR_CALL_NOT_IMPLEMENTED,
        ] {
            assert!(
                remote_protocol_means_local(code),
                "{code} is a documented local answer"
            );
        }
    }

    #[test]
    fn is_remote_reports_a_local_file_without_error() {
        let dir = TestDir::new();
        let path = dir.path().join("local-probe");
        write_file(&path, b"local");
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .expect("open local probe file");
        // Before the alignment fix this regressed to ERROR_NOACCESS (998) on
        // both native ReFS and NTFS runners, even though the file is local.
        let remote = is_remote(file.as_raw_handle() as HANDLE)
            .expect("local file must produce a verifiable locality answer");
        assert!(!remote, "a local file must not report a remote protocol");
    }

    #[test]
    fn classify_win32_maps_the_busy_and_unsupported_families() {
        assert_eq!(
            classify_win32(Some(ERROR_SHARING_VIOLATION as i32)),
            io::ErrorKind::ResourceBusy
        );
        assert_eq!(
            classify_win32(Some(ERROR_LOCK_VIOLATION as i32)),
            io::ErrorKind::ResourceBusy
        );
        assert_eq!(
            classify_win32(Some(ERROR_BUSY as i32)),
            io::ErrorKind::ResourceBusy
        );
        for code in [
            ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED,
            ERROR_CALL_NOT_IMPLEMENTED,
        ] {
            assert_eq!(
                classify_win32(Some(code as i32)),
                io::ErrorKind::Unsupported
            );
        }
        assert_eq!(classify_win32(None), io::ErrorKind::Other);
    }

    #[test]
    fn identity_reports_volume_file_id_and_link_count() {
        let dir = TestDir::new();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        write_file(&first, b"first");
        write_file(&second, b"second");

        let (first_volume, first_id, first_links) = identity_of(&first);
        let (second_volume, second_id, second_links) = identity_of(&second);
        assert_eq!(first_links, 1);
        assert_eq!(second_links, 1);
        assert_eq!(first_volume, second_volume);
        assert_ne!(first_id, 0, "a full file ID must not be all zero");
        assert_ne!(second_id, 0, "a full file ID must not be all zero");
        assert_ne!(first_id, second_id);
    }

    #[test]
    fn support_matches_the_declared_fixture_filesystem() {
        let dir = TestDir::new();
        let supported = support(dir.path());
        match fixture_filesystem().as_deref() {
            Some("refs") => {
                supported.expect("ReFS fixture must support block cloning");
            }
            Some("ntfs") => {
                let error = supported.expect_err("NTFS must not support block cloning");
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                assert!(
                    error.to_string().to_ascii_lowercase().contains("refs"),
                    "NTFS rejection should explain the ReFS requirement: {error}"
                );
            }
            _ => match supported {
                Ok(()) => {}
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::Unsupported),
            },
        }
        local(dir.path()).expect("synthetic test directory must be local");
    }

    #[test]
    fn clone_round_trip_preserves_content_identity_and_attributes() {
        let dir = TestDir::new();
        if support(dir.path()).is_err() {
            eprintln!("skipping block-clone round trip: filesystem is not ReFS");
            return;
        }

        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        // Deliberately not a cluster multiple, so the partial tail cannot be
        // block-cloned and must remain untouched.
        let bytes = vec![0x5a_u8; 96 * 1024 + 7];
        write_file(&source, &bytes);
        write_file(&destination, &bytes);

        let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        set_modified(&destination, modified);

        let source_basic_before = basic_info_of(&source);
        let destination_basic_before = basic_info_of(&destination);
        let source_identity = identity_of(&source);
        let destination_identity = identity_of(&destination);
        let attributes_before = fs::metadata(&destination)
            .expect("stat destination")
            .file_attributes();
        assert_eq!(source_identity.2, 1);
        assert_eq!(destination_identity.2, 1);
        assert_ne!(source_identity.1, destination_identity.1);

        clone_pair(&source, &destination).expect("block clone");

        // Read basic info before any test-side read: a successful clone must
        // leave every required timestamp (including ChangeTime) and the
        // attributes exactly as they were, proved on fresh handles.
        assert_basic_unchanged(&source_basic_before, &basic_info_of(&source), "source");
        assert_basic_unchanged(
            &destination_basic_before,
            &basic_info_of(&destination),
            "destination",
        );

        assert_eq!(fs::read(&destination).expect("read destination"), bytes);
        assert_eq!(fs::read(&source).expect("read source"), bytes);
        let destination_metadata = fs::metadata(&destination).expect("stat destination");
        assert_eq!(destination_metadata.len(), bytes.len() as u64);
        assert_eq!(
            destination_metadata.modified().expect("destination mtime"),
            modified
        );
        assert_eq!(
            destination_metadata.file_attributes(),
            attributes_before,
            "destination attributes must be preserved"
        );
        assert_eq!(
            identity_of(&destination),
            destination_identity,
            "in-place block cloning must preserve the destination file ID and link count"
        );
        assert_eq!(
            identity_of(&source),
            source_identity,
            "the source file must keep its identity and link count"
        );

        // Prove allocate-on-write isolation: writing the destination must not
        // change the source.
        fs::write(&destination, b"ferun-cow-isolation-probe").expect("write isolation probe");
        assert_eq!(
            fs::read(&source).expect("read source after probe"),
            bytes,
            "writing a cloned destination must not change the source"
        );
    }

    #[test]
    fn clone_rejects_mismatched_bytes_without_touching_destination() {
        let dir = TestDir::new();
        if support(dir.path()).is_err() {
            let source = dir.path().join("source");
            let destination = dir.path().join("destination");
            write_file(&source, b"source");
            write_file(&destination, b"destin");
            let error = clone_pair(&source, &destination)
                .expect_err("NTFS must be skipped by the capability gate");
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            return;
        }

        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        let mut source_bytes = vec![0x11_u8; 32 * 1024];
        let mut destination_bytes = source_bytes.clone();
        source_bytes[31_000] = 0x22;
        destination_bytes[31_000] = 0x33;
        write_file(&source, &source_bytes);
        write_file(&destination, &destination_bytes);

        let modified = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        set_modified(&destination, modified);
        let before_identity = identity_of(&destination);
        let destination_basic_before = basic_info_of(&destination);

        let error =
            clone_pair(&source, &destination).expect_err("different bytes must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read(&destination).expect("read destination"),
            destination_bytes
        );
        assert_eq!(
            fs::metadata(&destination)
                .expect("stat destination")
                .modified()
                .expect("destination mtime"),
            modified
        );
        assert_eq!(identity_of(&destination), before_identity);
        assert_basic_unchanged(
            &destination_basic_before,
            &basic_info_of(&destination),
            "destination after a pre-FSCTL content rejection",
        );
    }

    #[test]
    fn clone_rejects_files_smaller_than_a_cluster() {
        let dir = TestDir::new();
        if support(dir.path()).is_err() {
            return;
        }

        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"x");
        write_file(&destination, b"x");
        let before_identity = identity_of(&destination);
        let destination_basic_before = basic_info_of(&destination);

        let error = clone_pair(&source, &destination)
            .expect_err("a sub-cluster file has no aligned extent");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(fs::read(&destination).expect("read destination"), b"x");
        assert_eq!(identity_of(&destination), before_identity);
        assert_basic_unchanged(
            &destination_basic_before,
            &basic_info_of(&destination),
            "destination after a pre-FSCTL sub-cluster rejection",
        );
    }

    #[test]
    fn clone_rejects_the_same_path() {
        let dir = TestDir::new();
        let path = dir.path().join("same");
        write_file(&path, b"same");
        let error = clone_pair(&path, &path).expect_err("same path must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn clone_reports_busy_when_the_destination_is_exclusively_open() {
        let dir = TestDir::new();
        if support(dir.path()).is_err() {
            return;
        }

        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"same bytes");
        write_file(&destination, b"same bytes");
        let destination_basic_before = basic_info_of(&destination);

        let exclusive = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE)
            .share_mode(0)
            .open(&destination)
            .expect("open destination exclusively");
        let error = clone_pair(&source, &destination)
            .expect_err("an exclusively open destination must be skipped");
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        drop(exclusive);
        assert_basic_unchanged(
            &destination_basic_before,
            &basic_info_of(&destination),
            "destination after a busy no-effect skip",
        );
    }

    /// Child half of [`clone_survives_a_post_clone_process_abort_without_restore`].
    ///
    /// The parent supplies a path-specific checkpoint marker. The test-only
    /// checkpoint in [`clone_aligned_prefix`] writes that marker only after the
    /// native `FSCTL_DUPLICATE_EXTENTS_TO_FILE` returned success for an
    /// aligned range, then blocks before any post-FSCTL identity/timestamp
    /// verification or cleanup can run. The parent's external `kill` therefore
    /// happens strictly between a proven extent share and normal completion.
    ///
    /// There is deliberately no in-child watchdog: a timer can fire before the
    /// FSCTL and let the parent observe an untouched file as if the
    /// transaction had survived. An early error exits with status 17 and no
    /// marker, which the parent treats as a test failure, never a skip.
    #[test]
    #[ignore = "spawned by clone_survives_a_post_clone_process_abort_without_restore"]
    fn clone_kill_probe_child() {
        let Some(source) = std::env::var_os("FERUN_WINDOWS_KILL_PROBE_SOURCE") else {
            return;
        };
        let destination = std::env::var_os("FERUN_WINDOWS_KILL_PROBE_DESTINATION")
            .expect("kill probe destination");
        // The checkpoint environment is part of the probe contract. Without
        // it the clone could complete normally and the parent would have no
        // proof that an extent share preceded the kill.
        assert!(
            std::env::var_os("FERUN_WINDOWS_KILL_PROBE_CLONE_MARKER").is_some(),
            "kill probe requires a checkpoint marker path"
        );
        if let Err(error) = clone_pair(Path::new(&source), Path::new(&destination)) {
            eprintln!("kill probe clone failed before the extent-share checkpoint: {error}");
            std::process::exit(17);
        }
        // With the checkpoint active the clone does not return normally; the
        // parent kills this process while it is blocked after a successful
        // FSCTL. Reaching this line means the checkpoint was bypassed or
        // timed out, so the test must fail rather than claim success.
        eprintln!("kill probe clone returned without being killed by the parent");
        std::process::exit(18);
    }

    /// Scoped killed native check: a real ReFS clone in a disposable fixture
    /// process that has already completed a native extent share, then is
    /// terminated externally before post-FSCTL verification or cleanup.
    ///
    /// The child's test-only checkpoint writes a path-specific marker only
    /// after `FSCTL_DUPLICATE_EXTENTS_TO_FILE` returns success for the aligned
    /// prefix, then blocks. The parent waits for that proof, kills the actual
    /// child, joins it, and reopens the destination to prove bytes,
    /// timestamps, attributes and file ID survived. A missing marker, an early
    /// exit, a marker with the wrong aligned length, or a normally completed
    /// child all fail the test: unchanged metadata after an abort that happened
    /// before any FSCTL is not evidence of anything.
    ///
    /// This is intentionally restricted to `FERUN_FIXTURE_FS=refs` so it only
    /// exercises the dedicated disposable ReFS runner fixture, never an
    /// arbitrary developer volume or live `--apply` path. It requires
    /// `FIXTURE_FS=refs` rather than merely `support()` because the metadata
    /// claim must be proven on the filesystem the CI provisioned for it.
    #[test]
    fn clone_survives_a_post_clone_process_abort_without_restore() {
        if fixture_filesystem().as_deref() != Some("refs") {
            eprintln!("skipping killed-clone check: not the disposable ReFS fixture");
            return;
        }
        let dir = TestDir::new();
        // The fixture declares ReFS, so failing to support block cloning is a
        // fixture or backend error, not a reason to skip. A skip here would
        // let the test pass without ever attempting a native FSCTL.
        support(dir.path()).expect("the declared ReFS fixture must support block cloning");

        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        // Over one cluster, with a tail, so both the FSCTL and the untouched
        // remainder are represented.
        let bytes = vec![0x44_u8; 256 * 1024 + 5];
        write_file(&source, &bytes);
        write_file(&destination, &bytes);

        let modified = UNIX_EPOCH + Duration::from_secs(1_500_000_000);
        set_modified(&destination, modified);
        let source_identity = identity_of(&source);
        let destination_identity = identity_of(&destination);
        let source_basic_before = basic_info_of(&source);
        let destination_basic_before = basic_info_of(&destination);

        let cluster_size = cluster_size_for(&destination);
        let aligned_prefix = (bytes.len() as u64 / cluster_size) * cluster_size;
        assert!(
            aligned_prefix > 0,
            "the killed-clone fixture must be at least one cluster"
        );

        let exe = std::env::current_exe().expect("current test executable");
        let module = module_path!();
        let relative = module
            .split_once("::")
            .map(|(_, rest)| rest)
            .unwrap_or(module);
        let test_name = format!("{relative}::clone_kill_probe_child");
        // Path-specific marker: it sits beside this test's destination, so a
        // concurrent fixture or stale run cannot satisfy the wait.
        let marker = destination.with_file_name("destination.clone-marker");
        let mut child = std::process::Command::new(exe)
            .args(["--exact", &test_name, "--ignored", "--nocapture"])
            .env("FERUN_WINDOWS_KILL_PROBE_SOURCE", &source)
            .env("FERUN_WINDOWS_KILL_PROBE_DESTINATION", &destination)
            .env("FERUN_WINDOWS_KILL_PROBE_CLONE_MARKER", &marker)
            .spawn()
            .expect("spawn killed-clone child");

        // Wait for proof that the native FSCTL for this exact destination
        // succeeded. A child that exits first, errors, or never reaches the
        // FSCTL fails the test instead of producing a false pass on unchanged
        // state.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if marker.exists() {
                break;
            }
            if let Some(status) = child.try_wait().expect("poll killed-clone child") {
                let _ = child.wait();
                panic!(
                    "killed-clone child exited ({status}) before proving a successful extent share; \
                     marker {} is absent",
                    marker.display()
                );
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("killed-clone child never recorded a successful extent share");
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        // The marker is written only after every FSCTL chunk for the aligned
        // prefix succeeds, and the child blocks there. Terminate the actual
        // child as soon as the marker is observed: this happens before the
        // caller's post-FSCTL identity/timestamp verification and before any
        // normal cleanup path. The marker contents are validated afterwards;
        // an invalid marker still fails the test, but never leaves a blocked
        // child behind.
        if let Some(status) = child.try_wait().expect("poll killed-clone child") {
            let _ = child.wait();
            panic!(
                "killed-clone child exited ({status}) before external termination; \
                 no post-FSCTL kill could be proved"
            );
        }
        if let Err(error) = child.kill() {
            let _ = child.wait();
            panic!("could not terminate the child after the extent share: {error}");
        }
        let status = child.wait().expect("join the killed-clone child");
        assert!(
            !status.success(),
            "the child must be terminated externally, not exit normally: {status}"
        );

        let evidence = fs::read_to_string(&marker).expect("read extent-share marker");
        let expected = format!(
            "{}\n{}\n{}\n",
            source.display(),
            destination.display(),
            aligned_prefix
        );
        assert_eq!(
            evidence, expected,
            "the marker must prove the FSCTL covered the destination's full aligned prefix"
        );

        // No restore ran. The required freeze on the same handles must have
        // kept every basic-info field unchanged across the proven FSCTL and
        // the external termination.
        assert_basic_unchanged(
            &source_basic_before,
            &basic_info_of(&source),
            "source after a proved extent share and external termination",
        );
        assert_basic_unchanged(
            &destination_basic_before,
            &basic_info_of(&destination),
            "destination after a proved extent share and external termination",
        );
        assert_eq!(
            fs::metadata(&destination)
                .expect("stat destination after abort")
                .modified()
                .expect("destination mtime after abort"),
            modified
        );
        assert_eq!(
            identity_of(&destination),
            destination_identity,
            "the destination file ID and link count must survive the killed transaction"
        );
        assert_eq!(
            identity_of(&source),
            source_identity,
            "the source file ID and link count must survive the killed transaction"
        );
        assert_eq!(
            fs::read(&destination).expect("read destination after abort"),
            bytes,
            "a killed extent clone may share extents but must not change bytes"
        );
        assert_eq!(
            fs::read(&source).expect("read source after abort"),
            bytes,
            "the source bytes must not change when the clone is killed"
        );
    }
}
