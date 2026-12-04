//! macOS/APFS `clonefile(2)` backend for the clone transaction.
//!
//! The caller (the build-space manager) owns the profile locks and is expected
//! to have established that both paths are stable project/accounting inputs.
//! This module deliberately revalidates everything it relies on before it
//! replaces the destination, so a stale hash comparison cannot by itself turn
//! into a wrong-content replacement:
//!
//! * both paths must be regular files on the same device, not symlinks, and
//!   must not have additional hard links;
//! * the source and destination bytes are compared directly (not via a
//!   caller-provided digest);
//! * each clone is staged inside a per-pair transaction directory created on
//!   the destination volume with mode 0700 and inherited ACLs removed before
//!   the clone exists;
//! * a record in the destination parent binds the parent, transaction
//!   directory and staged inode; the original destination's permissions,
//!   mtime, birth time, flags, ACLs and extended attributes are applied to
//!   the clone and verified;
//! * the source and destination snapshots and both directory anchors are
//!   checked again immediately before a directory-relative, no-follow
//!   `renameat` replaces the destination.
//!
//! `atime` is not restored: reads performed by this backend or the CLI may
//! advance it.  If the process is killed, [`cleanup`] scans only the exact
//! approved parent supplied by the caller, removes only transactions whose
//! record proves parent/transaction/staged-inode ownership, and leaves
//! ambiguous residue in place with a recognizable error.  The caller must
//! hold the profile lock while calling [`cleanup`].

use super::CleanupOutcome;
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use libc::{
    AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, ATTR_BIT_MAP_COUNT, ATTR_CMN_CRTIME, COPYFILE_ACL,
    MNT_LOCAL, MNT_RDONLY, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG, SF_APPEND, SF_IMMUTABLE, UF_APPEND,
    UF_IMMUTABLE, UTIME_OMIT, c_char, c_int, c_uint, c_void, gid_t, mode_t, size_t, ssize_t,
    timespec, uid_t,
};

const TEMP_PREFIX: &str = ".ferun-clone-v1.";
const MARKER_SUFFIX: &str = ".owner";
const STAGED_NAME: &str = "staged.lock";
const RECORD_MAGIC: &str = "ferun-clone-stage-v1";
const RECORD_VERSION: u32 = 1;
const RECORD_MAX_BYTES: usize = 4096;
pub(super) const AMBIGUOUS_STAGING_PREFIX: &str = "ferun-ambiguous-staging-residue";
const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
const MAX_XATTR_BYTES: usize = 256 * 1024 * 1024;
const BLOCKING_RENAME_FLAGS: u32 = UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND;

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
    fn acl_to_text(acl: *mut c_void, len_p: *mut ssize_t) -> *mut c_char;
    fn acl_free(obj: *mut c_void) -> c_int;
    fn acl_init(count: c_int) -> *mut c_void;
    fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
    fn fremovexattr(fd: c_int, name: *const c_char, flags: c_int) -> c_int;
}

fn unsupported(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::Unsupported, message.into())
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

fn os_error(context: &str) -> io::Error {
    let source = io::Error::last_os_error();
    io::Error::new(source.kind(), format!("{context}: {source}"))
}

fn metadata_os_error(context: &str) -> io::Error {
    let source = io::Error::last_os_error();
    let raw = source.raw_os_error().unwrap_or(0);
    if raw == libc::EPERM
        || raw == libc::EACCES
        || raw == libc::ENOTSUP
        || raw == libc::ENOSYS
        || raw == libc::EINVAL
    {
        unsupported(format!("cannot preserve {context}: {source}"))
    } else {
        io::Error::new(
            source.kind(),
            format!("cannot preserve {context}: {source}"),
        )
    }
}

fn path_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_input("path contains a NUL byte"))
}

fn name_cstring(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| invalid_input("file name contains a NUL byte"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StatSnapshot {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    uid: u32,
    gid: u32,
    size: i64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    birthtime: (i64, i64),
    flags: u32,
}

impl StatSnapshot {
    fn from_stat(st: &libc::stat) -> Self {
        let parts = |seconds: libc::time_t, nanos: libc::c_long| (seconds, nanos);
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino,
            mode: st.st_mode as u32,
            nlink: st.st_nlink as u64,
            uid: st.st_uid,
            gid: st.st_gid,
            size: st.st_size,
            mtime: parts(st.st_mtime, st.st_mtime_nsec),
            ctime: parts(st.st_ctime, st.st_ctime_nsec),
            birthtime: parts(st.st_birthtime, st.st_birthtime_nsec),
            flags: st.st_flags,
        }
    }

    fn is_regular_file(&self) -> bool {
        self.mode & S_IFMT as u32 == S_IFREG as u32
    }

    fn permissions(&self) -> mode_t {
        (self.mode & 0o7777) as mode_t
    }

    /// Identity/size/mtime/nlink revalidation required immediately before the
    /// atomic rename.  `atime` is intentionally excluded: reads performed by
    /// this backend or the CLI may advance it.
    fn destination_still_matches(&self, current: &Self) -> bool {
        self.dev == current.dev
            && self.ino == current.ino
            && self.mode == current.mode
            && self.nlink == current.nlink
            && self.uid == current.uid
            && self.gid == current.gid
            && self.size == current.size
            && self.mtime == current.mtime
            && self.ctime == current.ctime
            && self.birthtime == current.birthtime
            && self.flags == current.flags
    }

    /// Source revalidation.  `atime` is not part of the comparison; every
    /// other stat field must remain identical.
    fn source_still_matches(&self, current: &Self) -> bool {
        self.dev == current.dev
            && self.ino == current.ino
            && self.mode == current.mode
            && self.nlink == current.nlink
            && self.uid == current.uid
            && self.gid == current.gid
            && self.size == current.size
            && self.mtime == current.mtime
            && self.ctime == current.ctime
            && self.birthtime == current.birthtime
            && self.flags == current.flags
    }
}

fn stat_from_path(path: &Path) -> io::Result<StatSnapshot> {
    let path = path_cstring(path)?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `path` is NUL-terminated and `st` points to valid writable memory.
    if unsafe { libc::lstat(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(os_error("lstat"));
    }
    // SAFETY: lstat succeeded and initialized the structure.
    let st = unsafe { st.assume_init() };
    Ok(StatSnapshot::from_stat(&st))
}

fn stat_from_fd(fd: RawFd) -> io::Result<StatSnapshot> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is an open descriptor and `st` points to writable memory.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(os_error("fstat"));
    }
    // SAFETY: fstat succeeded and initialized the structure.
    let st = unsafe { st.assume_init() };
    Ok(StatSnapshot::from_stat(&st))
}

fn stat_from_at(dir_fd: RawFd, name: &OsStr) -> io::Result<StatSnapshot> {
    let name_c = name_cstring(name)?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: name is NUL-terminated and relative to dir_fd; no-follow keeps a
    // tampered symlink from being inspected as a regular file.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name_c.as_ptr(),
            st.as_mut_ptr(),
            AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(os_error("fstatat"));
    }
    // SAFETY: fstatat succeeded and initialized the structure.
    let st = unsafe { st.assume_init() };
    Ok(StatSnapshot::from_stat(&st))
}

fn validate_regular(snapshot: &StatSnapshot, role: &str) -> io::Result<()> {
    if !snapshot.is_regular_file() {
        return Err(invalid_input(format!("{role} is not a regular file")));
    }
    if snapshot.nlink > 1 {
        return Err(invalid_input(format!(
            "{role} has {} hard links; refusing to replace a multiply-linked inode",
            snapshot.nlink
        )));
    }
    if snapshot.nlink != 1 {
        return Err(invalid_input(format!("{role} has no directory link")));
    }
    Ok(())
}

struct OpenedFile {
    file: File,
    snapshot: StatSnapshot,
}

fn open_regular(path: &Path, role: &str) -> io::Result<OpenedFile> {
    let before = stat_from_path(path)?;
    validate_regular(&before, role)?;

    let path_c = path_cstring(path)?;
    // SAFETY: path is NUL-terminated; O_NOFOLLOW prevents a symlink race from
    // turning this into a different target.  The descriptor is immediately
    // owned by File.
    let fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open"));
    }
    // SAFETY: fd was just returned by open and is uniquely owned.
    let file = unsafe { File::from_raw_fd(fd) };
    let after = stat_from_fd(file.as_raw_fd())?;
    if before.dev != after.dev
        || before.ino != after.ino
        || before.mode != after.mode
        || before.size != after.size
    {
        return Err(invalid_input(format!(
            "{role} changed while it was being opened"
        )));
    }
    validate_regular(&after, role)?;
    Ok(OpenedFile {
        file,
        snapshot: after,
    })
}

fn open_dir(path: &Path) -> io::Result<File> {
    let path_c = path_cstring(path)?;
    // SAFETY: path is NUL-terminated; O_DIRECTORY makes a non-directory fail.
    let fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open directory"));
    }
    // SAFETY: fd was just returned by open and is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn split_parent(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid_input("destination has no final path component"))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((parent, name))
}

fn read_chunk(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn contents_equal(left: &mut File, right: &mut File) -> io::Result<bool> {
    let mut left_buffer = vec![0_u8; 128 * 1024];
    let mut right_buffer = vec![0_u8; 128 * 1024];
    loop {
        let left_count = read_chunk(left, &mut left_buffer)?;
        let right_count = read_chunk(right, &mut right_buffer)?;
        if left_count != right_count {
            return Ok(false);
        }
        if left_count == 0 {
            return Ok(true);
        }
        if left_buffer[..left_count] != right_buffer[..right_count] {
            return Ok(false);
        }
    }
}

struct VolumeInfo {
    local: bool,
    read_only: bool,
    fs_type: String,
}

fn volume_info(path: &Path) -> io::Result<VolumeInfo> {
    let path_c = path_cstring(path)?;
    let mut stats = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and stats points to writable memory.
    if unsafe { libc::statfs(path_c.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(os_error("statfs"));
    }
    // SAFETY: statfs succeeded and initialized the structure.
    let stats = unsafe { stats.assume_init() };
    let name_bytes: Vec<u8> = stats
        .f_fstypename
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    Ok(VolumeInfo {
        local: stats.f_flags & MNT_LOCAL as u32 != 0,
        read_only: stats.f_flags & MNT_RDONLY as u32 != 0,
        fs_type: String::from_utf8_lossy(&name_bytes).to_ascii_lowercase(),
    })
}

/// Returns `Ok(())` only for local APFS volumes from which this backend can
/// stage a `clonefile` transaction.  The check is intentionally conservative:
/// a non-local or unknown filesystem is reported as `Unsupported`.
pub(super) fn local(path: &Path) -> io::Result<()> {
    let info = volume_info(path).map_err(|error| {
        unsupported(format!(
            "cannot identify the filesystem for {}: {error}",
            path.display()
        ))
    })?;
    if !info.local {
        return Err(unsupported(format!(
            "{} is not on a local filesystem",
            path.display()
        )));
    }
    if !matches!(info.fs_type.as_str(), "apfs" | "hfs" | "hfsx") {
        return Err(unsupported(format!(
            "{} is on an unknown local filesystem {:?}",
            path.display(),
            info.fs_type
        )));
    }
    Ok(())
}

/// Returns `Ok(())` only when `path` is on a writable local APFS volume where
/// `clonefile` is the intended backend.  Existing non-APFS or non-local paths
/// are unsupported rather than errors of the destination itself.
pub(super) fn support(path: &Path) -> io::Result<()> {
    local(path)?;
    let info = volume_info(path).map_err(|error| {
        unsupported(format!(
            "cannot identify the filesystem for {}: {error}",
            path.display()
        ))
    })?;
    if info.fs_type != "apfs" {
        return Err(unsupported(format!(
            "{} is not on APFS (found {:?})",
            path.display(),
            info.fs_type
        )));
    }
    if info.read_only {
        return Err(unsupported(format!(
            "{} is on a read-only APFS volume",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExtendedAttribute {
    name: Vec<u8>,
    value: Vec<u8>,
}

fn list_xattr_names(fd: RawFd) -> io::Result<Vec<Vec<u8>>> {
    for _ in 0..3 {
        // SAFETY: null/0 asks for the required buffer size.
        let size = unsafe { libc::flistxattr(fd, ptr::null_mut(), 0, 0) };
        if size < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            return Err(os_error("flistxattr"));
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut buffer = vec![0_u8; size as usize];
        // SAFETY: buffer is writable and its size was just returned.
        let written = unsafe {
            libc::flistxattr(
                fd,
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len() as size_t,
                0,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            return Err(os_error("flistxattr"));
        }
        buffer.truncate(written as usize);
        let mut names = Vec::new();
        for name in buffer.split(|byte| *byte == 0) {
            if !name.is_empty() {
                names.push(name.to_vec());
            }
        }
        names.sort();
        return Ok(names);
    }
    Err(os_error("flistxattr did not fit in a stable buffer"))
}

fn read_xattr_value(fd: RawFd, name: &[u8]) -> io::Result<Vec<u8>> {
    let name_c =
        CString::new(name).map_err(|_| invalid_input("extended attribute name has NUL"))?;
    for _ in 0..3 {
        // SAFETY: name is NUL-terminated; null/0 asks for the value size.
        let size = unsafe { libc::fgetxattr(fd, name_c.as_ptr(), ptr::null_mut(), 0, 0, 0) };
        if size < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            return Err(os_error("fgetxattr size"));
        }
        if size as usize > MAX_XATTR_BYTES {
            return Err(unsupported(format!(
                "extended attribute {:?} is too large to stage safely",
                String::from_utf8_lossy(name)
            )));
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut value = vec![0_u8; size as usize];
        // SAFETY: value is writable and its size was just returned.
        let written = unsafe {
            libc::fgetxattr(
                fd,
                name_c.as_ptr(),
                value.as_mut_ptr().cast::<c_void>(),
                value.len() as size_t,
                0,
                0,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            return Err(os_error("fgetxattr value"));
        }
        value.truncate(written as usize);
        return Ok(value);
    }
    Err(os_error("fgetxattr did not return a stable value"))
}

fn read_xattrs(fd: RawFd) -> io::Result<Vec<ExtendedAttribute>> {
    let names = list_xattr_names(fd)?;
    let mut attributes = Vec::with_capacity(names.len());
    for name in names {
        let value = read_xattr_value(fd, &name)?;
        attributes.push(ExtendedAttribute { name, value });
    }
    attributes.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(attributes)
}

fn read_acl_text(fd: RawFd) -> io::Result<Vec<u8>> {
    // SAFETY: acl_get_fd_np only reads the descriptor.
    let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        // macOS reports no ACL as a null result.  fcopyfile below will still
        // surface a real ACL error if one exists.
        return Ok(Vec::new());
    }
    let mut length: ssize_t = 0;
    // SAFETY: acl is a live ACL object; length points to writable memory.
    let text = unsafe { acl_to_text(acl, &mut length) };
    if text.is_null() {
        // SAFETY: acl was returned by acl_get_fd_np and has not been freed.
        unsafe {
            acl_free(acl);
        }
        return Err(os_error("acl_to_text"));
    }
    let bytes = if length <= 0 {
        Vec::new()
    } else {
        // SAFETY: acl_to_text reported `length` readable bytes at `text`.
        unsafe { std::slice::from_raw_parts(text.cast::<u8>(), length as usize).to_vec() }
    };
    // SAFETY: both objects were allocated by the ACL API and are no longer in
    // use after this point.
    unsafe {
        acl_free(text.cast::<c_void>());
        acl_free(acl);
    }
    Ok(bytes)
}

fn remove_xattr(fd: RawFd, name: &[u8]) -> io::Result<()> {
    let name_c =
        CString::new(name).map_err(|_| invalid_input("extended attribute name has NUL"))?;
    // SAFETY: fd is open and name is NUL-terminated.
    if unsafe { fremovexattr(fd, name_c.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        // A racing disappearance is fine; the subsequent verification catches
        // any remaining mismatch.
        if error.raw_os_error() == Some(libc::ENOATTR) {
            return Ok(());
        }
        return Err(os_error("fremovexattr"));
    }
    Ok(())
}

fn write_xattrs(temp_fd: RawFd, temp_path: &Path, wanted: &[ExtendedAttribute]) -> io::Result<()> {
    let existing = read_xattrs(temp_fd)?;
    for attribute in existing {
        if !wanted
            .iter()
            .any(|candidate| candidate.name == attribute.name)
        {
            remove_xattr(temp_fd, &attribute.name)?;
        }
    }
    for attribute in wanted {
        let name_c = CString::new(attribute.name.as_slice())
            .map_err(|_| invalid_input("extended attribute name has NUL"))?;
        let value_ptr = if attribute.value.is_empty() {
            ptr::null()
        } else {
            attribute.value.as_ptr().cast::<c_void>()
        };
        // SAFETY: name is NUL-terminated, value is readable for its length (or
        // null for a zero-length value).
        let result = unsafe {
            libc::fsetxattr(
                temp_fd,
                name_c.as_ptr(),
                value_ptr,
                attribute.value.len() as size_t,
                0,
                0,
            )
        };
        if result != 0 {
            return Err(metadata_os_error("extended attributes"));
        }
    }
    let actual = read_xattrs(temp_fd)?;
    if actual != wanted {
        return Err(unsupported(format!(
            "extended attributes could not be preserved exactly on {}",
            temp_path.display()
        )));
    }
    Ok(())
}

fn copy_acl(destination_fd: RawFd, temp_fd: RawFd) -> io::Result<()> {
    // COPYFILE_ACL only copies the ACL.  An empty destination ACL also clears
    // an ACL inherited from the source clone.
    let result = unsafe {
        libc::fcopyfile(
            destination_fd,
            temp_fd,
            ptr::null_mut(),
            COPYFILE_ACL as libc::copyfile_flags_t,
        )
    };
    if result != 0 {
        return Err(metadata_os_error("ACL"));
    }
    Ok(())
}

fn set_birthtime(fd: RawFd, birthtime: (i64, i64)) -> io::Result<()> {
    let mut attributes = libc::attrlist {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_CRTIME,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut value = timespec {
        tv_sec: birthtime.0 as libc::time_t,
        tv_nsec: birthtime.1 as libc::c_long,
    };
    // SAFETY: attributes/value are correctly sized C structures for
    // fsetattrlist and remain valid for the duration of the call.
    let result = unsafe {
        libc::fsetattrlist(
            fd,
            (&mut attributes as *mut libc::attrlist).cast::<c_void>(),
            (&mut value as *mut timespec).cast::<c_void>(),
            std::mem::size_of::<timespec>() as size_t,
            0,
        )
    };
    if result != 0 {
        return Err(metadata_os_error("creation time"));
    }
    Ok(())
}

fn apply_destination_metadata(
    destination_fd: RawFd,
    temp_fd: RawFd,
    temp_path: &Path,
    destination: &StatSnapshot,
    xattrs: &[ExtendedAttribute],
    acl: &[u8],
) -> io::Result<()> {
    // Ownership first: chown can clear setuid/setgid, so the mode is applied
    // after it.
    // SAFETY: fchown/fchmod/futimens/fchflags only operate on the open temp fd.
    if unsafe { libc::fchown(temp_fd, destination.uid as uid_t, destination.gid as gid_t) } != 0 {
        return Err(metadata_os_error("ownership"));
    }
    if unsafe { libc::fchmod(temp_fd, destination.permissions()) } != 0 {
        return Err(metadata_os_error("permissions"));
    }

    copy_acl(destination_fd, temp_fd)?;
    write_xattrs(temp_fd, temp_path, xattrs)?;

    let times = [
        timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        timespec {
            tv_sec: destination.mtime.0 as libc::time_t,
            tv_nsec: destination.mtime.1 as libc::c_long,
        },
    ];
    // SAFETY: times has the two entries required by futimens.
    if unsafe { libc::futimens(temp_fd, times.as_ptr()) } != 0 {
        return Err(metadata_os_error("timestamps"));
    }
    set_birthtime(temp_fd, destination.birthtime)?;

    let actual_acl = read_acl_text(temp_fd)?;
    if actual_acl != acl {
        return Err(unsupported("ACLs could not be preserved exactly"));
    }

    if unsafe { libc::fchflags(temp_fd, destination.flags as c_uint) } != 0 {
        return Err(metadata_os_error("file flags"));
    }
    Ok(())
}

fn verify_staged_metadata(
    temp_fd: RawFd,
    temp_path: &Path,
    source_size: i64,
    destination: &StatSnapshot,
    xattrs: &[ExtendedAttribute],
    acl: &[u8],
) -> io::Result<()> {
    let staged = stat_from_fd(temp_fd)?;
    if !staged.is_regular_file() || staged.nlink != 1 {
        return Err(unsupported(
            "staged clone is not a regular single-link file",
        ));
    }
    if staged.size != source_size {
        return Err(unsupported("staged clone size does not match the source"));
    }
    if staged.permissions() != destination.permissions()
        || staged.uid != destination.uid
        || staged.gid != destination.gid
        || staged.mtime != destination.mtime
        || staged.birthtime != destination.birthtime
        || staged.flags != destination.flags
    {
        return Err(unsupported(format!(
            "destination metadata could not be preserved exactly on {}",
            temp_path.display()
        )));
    }
    let staged_xattrs = read_xattrs(temp_fd)?;
    if staged_xattrs != xattrs {
        return Err(unsupported(format!(
            "destination extended attributes could not be preserved exactly on {}",
            temp_path.display()
        )));
    }
    let staged_acl = read_acl_text(temp_fd)?;
    if staged_acl != acl {
        return Err(unsupported(format!(
            "destination ACL could not be preserved exactly on {}",
            temp_path.display()
        )));
    }
    Ok(())
}

fn open_dir_at(dir_fd: RawFd, name: &OsStr) -> io::Result<File> {
    let name_c = name_cstring(name)?;
    // SAFETY: name is NUL-terminated and relative to dir_fd.  O_NOFOLLOW keeps
    // a tampered entry from being resolved as a directory symlink.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name_c.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open directory entry"));
    }
    // SAFETY: fd was just returned by openat and is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_file_at(dir_fd: RawFd, name: &OsStr, flags: c_int) -> io::Result<File> {
    let name_c = name_cstring(name)?;
    // SAFETY: name is NUL-terminated and relative to dir_fd.  O_NONBLOCK
    // prevents an unexpected FIFO from blocking callers before the descriptor
    // is validated as a regular file.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name_c.as_ptr(),
            flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open directory file entry"));
    }
    // SAFETY: fd was just returned by openat and is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn create_dir_at(dir_fd: RawFd, name: &OsStr) -> io::Result<()> {
    let name_c = name_cstring(name)?;
    // SAFETY: name is NUL-terminated and relative to dir_fd.  mkdir is atomic
    // for ownership of the directory name.
    if unsafe { libc::mkdirat(dir_fd, name_c.as_ptr(), 0o700) } != 0 {
        return Err(os_error("create staging directory"));
    }
    Ok(())
}

fn remove_empty_dir_at(parent_fd: RawFd, name: &OsStr) -> io::Result<()> {
    let name_c = name_cstring(name)?;
    // SAFETY: name is relative to parent_fd; AT_REMOVEDIR refuses non-empty
    // directories and never follows a symlink.
    if unsafe { libc::unlinkat(parent_fd, name_c.as_ptr(), AT_REMOVEDIR) } != 0 {
        return Err(os_error("remove staging directory"));
    }
    Ok(())
}

fn list_dir_names(fd: RawFd) -> io::Result<Vec<OsString>> {
    // SAFETY: dup only duplicates the descriptor.  fdopendir takes ownership
    // of the duplicate on success.
    let duplicate = unsafe { libc::dup(fd) };
    if duplicate < 0 {
        return Err(os_error("dup directory descriptor"));
    }
    let directory = unsafe { libc::fdopendir(duplicate) };
    if directory.is_null() {
        // SAFETY: fdopendir failed without taking ownership of duplicate.
        unsafe {
            libc::close(duplicate);
        }
        return Err(os_error("fdopendir"));
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: readdir returns a valid entry until NULL.
        let entry = unsafe { libc::readdir(directory) };
        if entry.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated and owned by the DIR stream for the
        // duration of this iteration.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    // SAFETY: directory is a live DIR stream returned by fdopendir.
    unsafe {
        libc::closedir(directory);
    }
    names.sort();
    Ok(names)
}

fn clear_acl(fd: RawFd, context: &str) -> io::Result<()> {
    if read_acl_text(fd)?.is_empty() {
        return Ok(());
    }
    // Setting an empty ACL is the supported way to remove inherited ACL
    // entries; acl_delete_fd_np is not supported on macOS APFS.
    // SAFETY: acl_init allocates a new empty ACL object or returns NULL.
    let empty = unsafe { acl_init(0) };
    if empty.is_null() {
        return Err(metadata_os_error(context));
    }
    // SAFETY: empty is a live ACL object and fd is open.
    let result = unsafe { acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) };
    // SAFETY: empty was returned by acl_init and is no longer used.
    unsafe {
        acl_free(empty);
    }
    if result != 0 {
        return Err(metadata_os_error(context));
    }
    if !read_acl_text(fd)?.is_empty() {
        return Err(unsupported(format!(
            "could not establish empty ACL for {context}"
        )));
    }
    Ok(())
}

fn establish_private_directory(
    fd: RawFd,
    parent_dev: u64,
    context: &str,
) -> io::Result<StatSnapshot> {
    // SAFETY: fd is an open staging directory descriptor.
    if unsafe { libc::fchmod(fd, 0o700) } != 0 {
        return Err(metadata_os_error(context));
    }
    clear_acl(fd, context)?;
    let stat = stat_from_fd(fd)?;
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() } as u32;
    if stat.mode & S_IFMT as u32 != S_IFDIR as u32
        || stat.permissions() != 0o700
        || stat.uid != effective_uid
        || stat.dev != parent_dev
    {
        return Err(unsupported(format!(
            "{context} could not be made private (owner/mode/device mismatch)"
        )));
    }
    Ok(stat)
}

fn establish_private_file(fd: RawFd, mode: mode_t, context: &str) -> io::Result<StatSnapshot> {
    // SAFETY: fd is an open file descriptor.
    if unsafe { libc::fchmod(fd, mode) } != 0 {
        return Err(metadata_os_error(context));
    }
    clear_acl(fd, context)?;
    let stat = stat_from_fd(fd)?;
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() } as u32;
    if !stat.is_regular_file()
        || stat.nlink != 1
        || stat.permissions() != (mode & 0o7777)
        || stat.uid != effective_uid
    {
        return Err(unsupported(format!(
            "{context} could not be made private (owner/mode/link mismatch)"
        )));
    }
    Ok(stat)
}

fn validate_transaction_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(TEMP_PREFIX) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let [pid, sequence, random] = parts.as_slice() else {
        return false;
    };
    pid.len() == 8
        && sequence.len() == 16
        && random.len() == 8
        && [pid, sequence, random].iter().all(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn transaction_name_from_record(record_name: &OsStr) -> Option<OsString> {
    let record = record_name.to_str()?;
    let transaction = record.strip_suffix(MARKER_SUFFIX)?;
    validate_transaction_name(transaction).then(|| OsString::from(transaction))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordState {
    Intent,
    Pending,
    Staged,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StagingRecord {
    state: RecordState,
    parent_dev: u64,
    parent_ino: u64,
    transaction: OsString,
    transaction_dev: u64,
    transaction_ino: u64,
    staged_name: OsString,
    staged_identity: Option<(u64, u64, u64)>,
}

fn record_text(
    state: RecordState,
    parent_dev: u64,
    parent_ino: u64,
    transaction: &OsStr,
    transaction_dev: u64,
    transaction_ino: u64,
    staged_identity: Option<(u64, u64, u64)>,
) -> Vec<u8> {
    let state_name = match state {
        RecordState::Intent => "intent",
        RecordState::Pending => "pending",
        RecordState::Staged => "staged",
    };
    let mut text = format!(
        "{RECORD_MAGIC}\nversion {RECORD_VERSION}\nstate {state_name}\nparent {parent_dev} {parent_ino}\ntransaction {}\ntransaction-id {transaction_dev} {transaction_ino}\nstaged {STAGED_NAME}\n",
        transaction.to_string_lossy(),
    );
    if let Some((device, inode, size)) = staged_identity {
        text.push_str(&format!("staged-id {device} {inode} {size}\n"));
    }
    text.push_str("end\n");
    text.into_bytes()
}

fn parse_record(content: &[u8]) -> Option<StagingRecord> {
    let text = std::str::from_utf8(content).ok()?;
    let mut lines = text.lines();
    if lines.next()? != RECORD_MAGIC {
        return None;
    }
    let version = lines.next()?.strip_prefix("version ")?;
    if version != RECORD_VERSION.to_string() {
        return None;
    }
    let state = match lines.next()?.strip_prefix("state ")? {
        "intent" => RecordState::Intent,
        "pending" => RecordState::Pending,
        "staged" => RecordState::Staged,
        _ => return None,
    };
    let parent = lines.next()?.strip_prefix("parent ")?;
    let transaction = lines.next()?.strip_prefix("transaction ")?;
    let transaction_id = lines.next()?.strip_prefix("transaction-id ")?;
    let staged_name = lines.next()?.strip_prefix("staged ")?;
    if staged_name != STAGED_NAME || !validate_transaction_name(transaction) {
        return None;
    }
    let (parent_dev, parent_ino) = split_pair(parent)?;
    let (transaction_dev, transaction_ino) = split_pair(transaction_id)?;
    let staged_identity = match state {
        RecordState::Intent | RecordState::Pending => None,
        RecordState::Staged => {
            let staged_id = lines.next()?.strip_prefix("staged-id ")?;
            Some(split_triple(staged_id)?)
        }
    };
    if lines.next()? != "end" || lines.next().is_some() {
        return None;
    }
    Some(StagingRecord {
        state,
        parent_dev,
        parent_ino,
        transaction: OsString::from(transaction),
        transaction_dev,
        transaction_ino,
        staged_name: OsString::from(staged_name),
        staged_identity,
    })
}

fn split_pair(value: &str) -> Option<(u64, u64)> {
    let mut parts = value.split(' ');
    let first = parts.next()?.parse().ok()?;
    let second = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((first, second))
}

fn split_triple(value: &str) -> Option<(u64, u64, u64)> {
    let mut parts = value.split(' ');
    let first = parts.next()?.parse().ok()?;
    let second = parts.next()?.parse().ok()?;
    let third = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((first, second, third))
}

fn create_record_at(
    parent_fd: RawFd,
    record_name: &OsStr,
    content: &[u8],
) -> io::Result<StatSnapshot> {
    let record_c = name_cstring(record_name)?;
    // SAFETY: record_c is NUL-terminated and relative to parent_fd.  O_EXCL
    // makes the record name ownership atomic.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            record_c.as_ptr(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(os_error("create staging record"));
    }
    // SAFETY: fd was just returned by openat and is uniquely owned.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let stat = match establish_private_file(file.as_raw_fd(), 0o600, "staging record") {
        Ok(stat) => stat,
        Err(error) => {
            // SAFETY: remove the record we just created; keep the original
            // error.
            unsafe {
                libc::unlinkat(parent_fd, record_c.as_ptr(), 0);
            }
            return Err(error);
        }
    };
    if let Err(error) = file.write_all(content) {
        // SAFETY: remove the record we just created; keep the original error.
        unsafe {
            libc::unlinkat(parent_fd, record_c.as_ptr(), 0);
        }
        return Err(error);
    }
    Ok(stat)
}

fn rewrite_record_at(
    parent_fd: RawFd,
    record_name: &OsStr,
    expected: (u64, u64),
    content: &[u8],
) -> io::Result<()> {
    let record_c = name_cstring(record_name)?;
    // SAFETY: record_c is relative to parent_fd.  We reopen the exact record
    // and compare its identity before rewriting.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            record_c.as_ptr(),
            O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open staging record for rewrite"));
    }
    // SAFETY: fd was just returned by openat and is uniquely owned.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let current = stat_from_fd(file.as_raw_fd())?;
    if current.dev != expected.0 || current.ino != expected.1 {
        return Err(invalid_data("staging record was replaced"));
    }
    // SAFETY: file is an open regular record descriptor owned by this
    // transaction.  Truncate only after the inode identity is verified.
    if unsafe { libc::ftruncate(file.as_raw_fd(), 0) } != 0 {
        return Err(os_error("truncate staging record"));
    }
    file.write_all(content)?;
    Ok(())
}

fn read_record_at(
    parent_fd: RawFd,
    record_name: &OsStr,
) -> io::Result<Option<(StagingRecord, StatSnapshot)>> {
    let before = match stat_from_at(parent_fd, record_name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() } as u32;
    if !before.is_regular_file()
        || before.nlink != 1
        || before.uid != effective_uid
        || before.permissions() != 0o600
        || before.size <= 0
        || before.size as usize > RECORD_MAX_BYTES
    {
        return Ok(None);
    }
    let file = open_file_at(parent_fd, record_name, O_RDONLY)?;
    let current = stat_from_fd(file.as_raw_fd())?;
    if current.dev != before.dev || current.ino != before.ino {
        return Ok(None);
    }
    let mut content = Vec::new();
    file.take((RECORD_MAX_BYTES + 1) as u64)
        .read_to_end(&mut content)?;
    if content.len() > RECORD_MAX_BYTES {
        return Ok(None);
    }
    Ok(parse_record(&content).map(|record| (record, before)))
}

fn clear_temp_flags(dir_fd: RawFd, name: &OsStr) -> io::Result<()> {
    let name_c = name_cstring(name)?;
    // SAFETY: name is relative to dir_fd and O_NONBLOCK prevents a FIFO from
    // blocking this helper before the descriptor is validated.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name_c.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error("open staged file for flag cleanup"));
    }
    // SAFETY: fd was just returned by openat and is uniquely owned.
    let file = unsafe { File::from_raw_fd(fd) };
    let staged = stat_from_fd(file.as_raw_fd())?;
    if !staged.is_regular_file() || staged.nlink != 1 {
        return Err(unsupported(
            "staging path is not a regular single-link file during flag cleanup",
        ));
    }
    if staged.flags != 0 {
        // Source flags (not destination flags) are copied by clonefile.  All
        // flags must be cleared before fchmod/unlink; destination flags are
        // applied only after the staged metadata has been verified.
        if unsafe { libc::fchflags(file.as_raw_fd(), 0) } != 0 {
            return Err(metadata_os_error("temporary file flags"));
        }
    }
    Ok(())
}

fn generate_stage_names() -> (OsString, OsString) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    // SAFETY: getpid and arc4random have no preconditions.
    let pid = unsafe { libc::getpid() } as u32;
    let random = unsafe { libc::arc4random() };
    let dir_name = format!("{TEMP_PREFIX}{pid:08x}.{sequence:016x}.{random:08x}");
    let record_name = format!("{dir_name}{MARKER_SUFFIX}");
    (dir_name.into(), record_name.into())
}

struct Staging {
    parent: File,
    parent_path: PathBuf,
    parent_identity: (u64, u64),
    dir: File,
    dir_name: OsString,
    dir_identity: (u64, u64),
    record_name: OsString,
    record_identity: Option<(u64, u64)>,
    staged_name: OsString,
    staged_path: PathBuf,
    staged_identity: Option<(u64, u64, u64)>,
    staged_owned: bool,
    committed: bool,
}

impl Staging {
    fn parent_fd(&self) -> RawFd {
        self.parent.as_raw_fd()
    }

    fn dir_fd(&self) -> RawFd {
        self.dir.as_raw_fd()
    }

    fn record_identity(&self) -> Option<(u64, u64)> {
        self.record_identity
    }

    fn verify_staged_path_identity(&self) -> io::Result<()> {
        let Some((expected_dev, expected_ino, expected_size)) = self.staged_identity else {
            return Err(unsupported("staged clone identity was not recorded"));
        };
        let current = stat_from_at(self.dir_fd(), &self.staged_name)?;
        if current.dev != expected_dev
            || current.ino != expected_ino
            || current.size != expected_size as i64
        {
            return Err(invalid_data("staged clone path was replaced before commit"));
        }
        Ok(())
    }

    fn verify_anchors(&self) -> io::Result<()> {
        let parent_now = stat_from_path(&self.parent_path)?;
        if parent_now.dev != self.parent_identity.0 || parent_now.ino != self.parent_identity.1 {
            return Err(invalid_data(
                "destination parent path no longer names the anchored directory",
            ));
        }
        let dir_now = stat_from_at(self.parent_fd(), &self.dir_name)?;
        if dir_now.dev != self.dir_identity.0 || dir_now.ino != self.dir_identity.1 {
            return Err(invalid_data(
                "staging directory path no longer names the anchored directory",
            ));
        }
        self.verify_staged_path_identity()
    }

    fn remove_owned_empty_dir(&self) -> io::Result<()> {
        let current = stat_from_at(self.parent_fd(), &self.dir_name)?;
        if current.dev != self.dir_identity.0 || current.ino != self.dir_identity.1 {
            return Err(invalid_data("staging directory was replaced"));
        }
        remove_empty_dir_at(self.parent_fd(), &self.dir_name)
    }

    fn remove_record_if_owned(&self) -> io::Result<()> {
        let Some(expected) = self.record_identity else {
            return Ok(());
        };
        let current = match stat_from_at(self.parent_fd(), &self.record_name) {
            Ok(current) => current,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if current.dev != expected.0 || current.ino != expected.1 {
            return Err(invalid_data("staging record was replaced"));
        }
        let record_c = name_cstring(&self.record_name)?;
        // SAFETY: record name is relative to the anchored parent.
        if unsafe { libc::unlinkat(self.parent_fd(), record_c.as_ptr(), 0) } != 0 {
            return Err(os_error("remove staging record"));
        }
        Ok(())
    }

    fn commit(&mut self, destination_name: &OsStr) -> io::Result<()> {
        let staged_c = name_cstring(&self.staged_name)?;
        let destination_c = name_cstring(destination_name)?;
        // SAFETY: both names are directory-relative to anchored descriptors
        // on the same volume.  renameat never follows the final component of
        // either name.
        if unsafe {
            libc::renameat(
                self.dir_fd(),
                staged_c.as_ptr(),
                self.parent_fd(),
                destination_c.as_ptr(),
            )
        } != 0
        {
            return Err(os_error("rename staged clone"));
        }
        // The target is committed.  From here on, no error may trigger Drop
        // cleanup.  Leftovers are recoverable by cleanup().
        self.committed = true;
        // Remove the now-empty transaction directory before the record: a
        // crash between these steps leaves only a record, which cleanup can
        // remove without touching any destination.
        if self.remove_owned_empty_dir().is_ok() {
            let _ = self.remove_record_if_owned();
        }
        Ok(())
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut can_remove_record = true;
        if self.staged_owned {
            let identity_ok = match stat_from_at(self.dir_fd(), &self.staged_name) {
                Ok(current) => match self.staged_identity {
                    Some((expected_dev, expected_ino, expected_size)) => {
                        current.dev == expected_dev
                            && current.ino == expected_ino
                            && current.size == expected_size as i64
                    }
                    None => current.is_regular_file() && current.nlink == 1,
                },
                Err(error) if error.kind() == ErrorKind::NotFound => true,
                Err(_) => false,
            };
            if identity_ok {
                let _ = clear_temp_flags(self.dir_fd(), &self.staged_name);
                let still_ours = match stat_from_at(self.dir_fd(), &self.staged_name) {
                    Ok(current) => match self.staged_identity {
                        Some((dev, ino, size)) => {
                            current.dev == dev && current.ino == ino && current.size == size as i64
                        }
                        None => true,
                    },
                    Err(error) if error.kind() == ErrorKind::NotFound => true,
                    Err(_) => false,
                };
                if still_ours {
                    if let Ok(staged_c) = name_cstring(&self.staged_name) {
                        // SAFETY: staged name is relative to the anchored staging
                        // directory.
                        let result = unsafe { libc::unlinkat(self.dir_fd(), staged_c.as_ptr(), 0) };
                        if result != 0 {
                            let error = io::Error::last_os_error();
                            if error.kind() != ErrorKind::NotFound {
                                can_remove_record = false;
                            }
                        }
                    }
                } else {
                    can_remove_record = false;
                }
            } else {
                can_remove_record = false;
            }
        }
        if can_remove_record && self.remove_owned_empty_dir().is_err() {
            can_remove_record = false;
        }
        if can_remove_record {
            let _ = self.remove_record_if_owned();
        }
    }
}

fn stage_clone(
    source_fd: RawFd,
    parent: &File,
    parent_path: &Path,
    excludes: &[PathBuf],
) -> io::Result<(Staging, File)> {
    let parent_stat = stat_from_fd(parent.as_raw_fd())?;
    if parent_stat.mode & S_IFMT as u32 != S_IFDIR as u32 {
        return Err(invalid_input("destination parent is not a directory"));
    }
    let parent_identity = (parent_stat.dev, parent_stat.ino);
    let parent_now = stat_from_path(parent_path)?;
    if parent_now.dev != parent_identity.0 || parent_now.ino != parent_identity.1 {
        return Err(invalid_data(
            "destination parent path no longer names the opened directory",
        ));
    }
    for _ in 0..64 {
        let (dir_name, record_name) = generate_stage_names();
        if !staging_allowed(parent_path, &dir_name, &record_name, excludes)
            .map_err(|error| unsupported(error.to_string()))?
        {
            continue;
        }
        let staging_parent = parent.try_clone()?;
        // Create the intent record before the transaction directory so a
        // process killed at any point after this leaves an inventory-visible
        // record that directs cleanup to this exact parent.
        let intent = record_text(
            RecordState::Intent,
            parent_identity.0,
            parent_identity.1,
            &dir_name,
            0,
            0,
            None,
        );
        let record_stat = match create_record_at(parent.as_raw_fd(), &record_name, &intent) {
            Ok(stat) => stat,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        if let Err(error) = create_dir_at(parent.as_raw_fd(), &dir_name) {
            let _ = remove_record_after_validation(
                parent.as_raw_fd(),
                parent_path,
                &record_name,
                &record_stat,
            );
            if error.kind() == ErrorKind::AlreadyExists {
                continue;
            }
            return Err(error);
        }
        let dir = match open_dir_at(parent.as_raw_fd(), &dir_name) {
            Ok(dir) => dir,
            Err(error) => {
                let _ = remove_empty_dir_at(parent.as_raw_fd(), &dir_name);
                let _ = remove_record_after_validation(
                    parent.as_raw_fd(),
                    parent_path,
                    &record_name,
                    &record_stat,
                );
                return Err(error);
            }
        };
        let dir_initial = match stat_from_fd(dir.as_raw_fd()) {
            Ok(stat) => stat,
            Err(error) => {
                let _ = remove_empty_dir_at(parent.as_raw_fd(), &dir_name);
                let _ = remove_record_after_validation(
                    parent.as_raw_fd(),
                    parent_path,
                    &record_name,
                    &record_stat,
                );
                return Err(error);
            }
        };
        let mut staging = Staging {
            parent: staging_parent,
            parent_path: parent_path.to_path_buf(),
            parent_identity,
            dir,
            dir_name: dir_name.clone(),
            dir_identity: (dir_initial.dev, dir_initial.ino),
            record_name: record_name.clone(),
            record_identity: Some((record_stat.dev, record_stat.ino)),
            staged_name: OsString::from(STAGED_NAME),
            staged_path: parent_path.join(&dir_name).join(STAGED_NAME),
            staged_identity: None,
            staged_owned: false,
            committed: false,
        };
        let dir_stat =
            establish_private_directory(staging.dir_fd(), parent_identity.0, "staging directory")?;
        staging.dir_identity = (dir_stat.dev, dir_stat.ino);
        let pending = record_text(
            RecordState::Pending,
            parent_identity.0,
            parent_identity.1,
            &dir_name,
            dir_stat.dev,
            dir_stat.ino,
            None,
        );
        rewrite_record_at(
            staging.parent_fd(),
            &staging.record_name,
            staging
                .record_identity()
                .ok_or_else(|| unsupported("staging record identity was not recorded"))?,
            &pending,
        )?;

        let staged_c = name_cstring(&staging.staged_name)?;
        // SAFETY: source_fd is a validated regular file, staging.dir_fd() is
        // a private directory on the destination volume, and the staged name
        // is relative to it.  fclonefileat does not follow a source symlink
        // because it clones the descriptor.
        let clone_result =
            unsafe { libc::fclonefileat(source_fd, staging.dir_fd(), staged_c.as_ptr(), 0) };
        if clone_result != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == ErrorKind::AlreadyExists {
                drop(staging);
                continue;
            }
            // A failed clonefileat may already have created a partial staged
            // file.  If it is regular and single-linked, adopt its identity
            // so Drop can remove it.
            match stat_from_at(staging.dir_fd(), &staging.staged_name) {
                Ok(staged) if staged.is_regular_file() && staged.nlink == 1 => {
                    staging.staged_owned = true;
                    staging.staged_identity = Some((staged.dev, staged.ino, staged.size as u64));
                }
                _ => {}
            }
            if error.raw_os_error() == Some(libc::ENOTSUP)
                || error.raw_os_error() == Some(libc::EXDEV)
            {
                return Err(unsupported(format!(
                    "clonefile is not supported for this source/destination pair: {error}"
                )));
            }
            return Err(os_error("fclonefileat"));
        }
        staging.staged_owned = true;

        // The private directory blocks access while the staged inode still
        // carries the source mode/flags/ACL.  Normalize the staged inode to
        // 0600 and clear source flags/ACLs before recording its identity.
        let staged_fd = open_file_at(staging.dir_fd(), &staging.staged_name, O_RDONLY)?;
        let staged_stat = stat_from_fd(staged_fd.as_raw_fd())?;
        if !staged_stat.is_regular_file() || staged_stat.nlink != 1 {
            return Err(unsupported(
                "fclonefileat produced an unexpected staging inode",
            ));
        }
        if unsafe { libc::fchflags(staged_fd.as_raw_fd(), 0) } != 0 {
            return Err(metadata_os_error("temporary file flags"));
        }
        let staged_stat = establish_private_file(staged_fd.as_raw_fd(), 0o600, "staged clone")?;
        if staged_stat.dev != parent_identity.0 {
            return Err(unsupported("staged clone is not on the destination device"));
        }
        drop(staged_fd);
        let staged_identity = (staged_stat.dev, staged_stat.ino, staged_stat.size as u64);
        staging.staged_identity = Some(staged_identity);
        let temp_file = open_file_at(staging.dir_fd(), &staging.staged_name, O_RDWR)?;
        let temp_stat = stat_from_fd(temp_file.as_raw_fd())?;
        if temp_stat.dev != staged_identity.0
            || temp_stat.ino != staged_identity.1
            || temp_stat.size != staged_identity.2 as i64
        {
            return Err(invalid_data("staged clone changed while being opened"));
        }
        let final_record = record_text(
            RecordState::Staged,
            parent_identity.0,
            parent_identity.1,
            &staging.dir_name,
            staging.dir_identity.0,
            staging.dir_identity.1,
            Some(staged_identity),
        );
        let record_identity = staging
            .record_identity()
            .ok_or_else(|| unsupported("staging record identity was not recorded"))?;
        rewrite_record_at(
            staging.parent_fd(),
            &staging.record_name,
            record_identity,
            &final_record,
        )?;
        return Ok((staging, temp_file));
    }
    Err(unsupported(
        "could not allocate a unique clone staging name in 64 attempts",
    ))
}

fn revalidate_destination_metadata(
    destination_fd: RawFd,
    original: &StatSnapshot,
    original_xattrs: &[ExtendedAttribute],
    original_acl: &[u8],
) -> io::Result<()> {
    let current = stat_from_fd(destination_fd)?;
    if !original.destination_still_matches(&current) {
        return Err(invalid_data(
            "destination changed while the clone transaction was in flight",
        ));
    }
    let current_xattrs = read_xattrs(destination_fd)?;
    if current_xattrs != original_xattrs {
        return Err(invalid_data(
            "destination extended attributes changed while the clone transaction was in flight",
        ));
    }
    let current_acl = read_acl_text(destination_fd)?;
    if current_acl != original_acl {
        return Err(invalid_data(
            "destination ACL changed while the clone transaction was in flight",
        ));
    }
    Ok(())
}

/// Replace `destination` with a copy-on-write clone of `source` while retaining
/// the original destination's permissions, mtime, birth time, flags, ACL and
/// extended attributes.
///
/// The caller must hold both profile locks and must have revalidated its own
/// accounting snapshots.  `atime` is not restored: reads performed by this
/// function and by the CLI may advance it.
pub(super) fn clone_pair(
    source: &Path,
    destination: &Path,
    excludes: &[PathBuf],
) -> io::Result<()> {
    let (parent_path, destination_name) = split_parent(destination)?;
    let source_file = open_regular(source, "source")?;
    let mut destination_file = open_regular(destination, "destination")?;

    if source_file.snapshot.dev != destination_file.snapshot.dev {
        return Err(unsupported(
            "source and destination are on different devices; clonefile requires one volume",
        ));
    }
    if source_file.snapshot.ino == destination_file.snapshot.ino {
        return Err(invalid_input(
            "source and destination resolve to the same inode",
        ));
    }
    if source_file.snapshot.size != destination_file.snapshot.size {
        return Err(invalid_data(
            "source and destination sizes differ; refusing a content mismatch",
        ));
    }

    let parent = open_dir(parent_path)?;
    let parent_stat = stat_from_fd(parent.as_raw_fd())?;
    if parent_stat.mode & S_IFMT as u32 != S_IFDIR as u32 {
        return Err(invalid_input("destination parent is not a directory"));
    }
    if parent_stat.dev != destination_file.snapshot.dev {
        return Err(unsupported(
            "destination parent directory is on a different device than the destination",
        ));
    }

    support(parent_path)?;

    if destination_file.snapshot.flags & BLOCKING_RENAME_FLAGS != 0 {
        return Err(unsupported(
            "destination has immutable or append-only flags that cannot survive an atomic replace",
        ));
    }

    // Clone first and compare the actual staged bytes against the destination.
    // This avoids advancing the source's atime while still requiring a direct
    // byte comparison, not merely a caller digest.
    let (mut staging, mut temp_file) =
        stage_clone(source_file.file.as_raw_fd(), &parent, parent_path, excludes)?;

    if !contents_equal(&mut temp_file, &mut destination_file.file)? {
        return Err(invalid_data(
            "staged clone bytes differ from the destination; a digest match must not cause replacement",
        ));
    }

    let source_after_clone = stat_from_fd(source_file.file.as_raw_fd())?;
    let destination_after_compare = stat_from_fd(destination_file.file.as_raw_fd())?;
    if !source_file
        .snapshot
        .source_still_matches(&source_after_clone)
    {
        return Err(invalid_data("source changed during clone/byte comparison"));
    }
    if !destination_file
        .snapshot
        .destination_still_matches(&destination_after_compare)
    {
        return Err(invalid_data("destination changed during byte comparison"));
    }

    let destination_xattrs = read_xattrs(destination_file.file.as_raw_fd())?;
    let destination_acl = read_acl_text(destination_file.file.as_raw_fd())?;

    apply_destination_metadata(
        destination_file.file.as_raw_fd(),
        temp_file.as_raw_fd(),
        &staging.staged_path,
        &destination_file.snapshot,
        &destination_xattrs,
        &destination_acl,
    )?;

    verify_staged_metadata(
        temp_file.as_raw_fd(),
        &staging.staged_path,
        source_file.snapshot.size,
        &destination_file.snapshot,
        &destination_xattrs,
        &destination_acl,
    )?;

    // Re-read the destination metadata first; this can be the slowest check,
    // so it should not sit between the final path snapshots and the rename.
    revalidate_destination_metadata(
        destination_file.file.as_raw_fd(),
        &destination_file.snapshot,
        &destination_xattrs,
        &destination_acl,
    )?;

    // Final path checks: lstat detects a source/destination replaced by path;
    // verify_anchors confirms the destination parent and transaction
    // directory names still resolve to the descriptors used for rename.
    let source_now = stat_from_path(source)?;
    if !source_file.snapshot.source_still_matches(&source_now) {
        return Err(invalid_data(
            "source changed before the staged clone could be committed",
        ));
    }
    let destination_now = stat_from_path(destination)?;
    if !destination_file
        .snapshot
        .destination_still_matches(&destination_now)
    {
        return Err(invalid_data(
            "destination changed before the staged clone could be committed",
        ));
    }
    staging.verify_anchors()?;

    staging.commit(destination_name)?;
    Ok(())
}

#[allow(dead_code)] // Seam for the core to recognize without parsing the text.
pub(super) fn is_ambiguous_staging_error(error: &io::Error) -> bool {
    error.kind() == ErrorKind::InvalidData
        && error.to_string().starts_with(AMBIGUOUS_STAGING_PREFIX)
}

fn ambiguous_staging(path: &Path, reason: impl std::fmt::Display) -> io::Error {
    invalid_data(format!(
        "{AMBIGUOUS_STAGING_PREFIX}: {}: {reason}",
        path.display()
    ))
}

/// Resolve aliases and the filesystem's actual spelling wherever an entry
/// exists. An absent suffix must not hide a rule for a future staging path.
fn staging_spelling(path: &Path) -> io::Result<(PathBuf, bool)> {
    for ancestor in path.ancestors() {
        match std::fs::canonicalize(ancestor) {
            Ok(canonical) => {
                let tail = path.strip_prefix(ancestor).expect("ancestor prefix");
                if !tail.as_os_str().as_bytes().is_ascii() {
                    return Err(ambiguous_staging(
                        path,
                        "cannot resolve non-ASCII missing path",
                    ));
                }
                return Ok((canonical.join(tail), !tail.as_os_str().is_empty()));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A dangling or otherwise unresolvable symlink is not absence.
                match std::fs::symlink_metadata(ancestor) {
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    _ => return Err(ambiguous_staging(path, "cannot resolve path alias")),
                }
            }
            Err(error) => return Err(ambiguous_staging(path, error)),
        }
    }
    Err(ambiguous_staging(path, "no resolvable path ancestor"))
}

fn staging_allowed(
    parent: &Path,
    transaction: &OsStr,
    record: &OsStr,
    excludes: &[PathBuf],
) -> io::Result<bool> {
    if excludes.is_empty() {
        return Ok(true);
    }
    let transaction = parent.join(transaction);
    let paths = [
        parent.join(record),
        transaction.join(STAGED_NAME),
        transaction,
    ];
    let resolved = paths.each_ref().map(|path| staging_spelling(path));
    for exclude in excludes {
        // Match inventory's lexical normalization before resolving aliases.
        let mut lexical = PathBuf::new();
        for component in std::path::absolute(exclude)?.components() {
            if component == Component::ParentDir {
                lexical.pop();
            } else {
                lexical.push(component.as_os_str());
            }
        }
        if paths.iter().any(|path| path.starts_with(&lexical)) {
            return Ok(false);
        }
        let (excluded, missing) = staging_spelling(&lexical)?;
        for path in &resolved {
            let (path, absent) = path
                .as_ref()
                .map_err(|error| invalid_data(error.to_string()))?;
            if path.starts_with(&excluded)
                || ((missing || *absent)
                    && path.components().count() >= excluded.components().count()
                    && path
                        .components()
                        .zip(excluded.components())
                        .all(|(left, right)| {
                            left.as_os_str()
                                .as_bytes()
                                .eq_ignore_ascii_case(right.as_os_str().as_bytes())
                        }))
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn remove_record_after_validation(
    parent_fd: RawFd,
    parent_path: &Path,
    record_name: &OsStr,
    expected: &StatSnapshot,
) -> io::Result<PathBuf> {
    let current = stat_from_at(parent_fd, record_name)?;
    if current.dev != expected.dev
        || current.ino != expected.ino
        || !current.is_regular_file()
        || current.nlink != 1
    {
        return Err(ambiguous_staging(
            &parent_path.join(record_name),
            "staging record was replaced before removal",
        ));
    }
    let record_c = name_cstring(record_name)?;
    // SAFETY: record name is relative to parent_fd.
    if unsafe { libc::unlinkat(parent_fd, record_c.as_ptr(), 0) } != 0 {
        return Err(os_error("remove staging record"));
    }
    Ok(parent_path.join(record_name))
}

fn clean_bound_transaction(
    parent_fd: RawFd,
    parent_path: &Path,
    record: &StagingRecord,
    record_name: &OsStr,
    record_stat: &StatSnapshot,
    removed: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let dir_path = parent_path.join(&record.transaction);
    let dir_stat = match stat_from_at(parent_fd, &record.transaction) {
        Ok(stat) => stat,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // No transaction directory means no staged data remains.  The
            // record itself is ours and can be removed.
            removed.push(remove_record_after_validation(
                parent_fd,
                parent_path,
                record_name,
                record_stat,
            )?);
            return Ok(());
        }
        Err(error) => {
            return Err(ambiguous_staging(
                &dir_path,
                format!("cannot inspect: {error}"),
            ));
        }
    };
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() } as u32;
    let private_dir = dir_stat.mode & S_IFMT as u32 == S_IFDIR as u32
        && dir_stat.uid == effective_uid
        && dir_stat.permissions() == 0o700
        && dir_stat.dev == record.parent_dev;
    if !private_dir {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory owner/mode/device does not match the record",
        ));
    }
    if record.state == RecordState::Intent
        || dir_stat.dev != record.transaction_dev
        || dir_stat.ino != record.transaction_ino
    {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory identity does not match record",
        ));
    }
    let dir = open_dir_at(parent_fd, &record.transaction)?;
    let current_dir = stat_from_fd(dir.as_raw_fd())?;
    if current_dir.dev != dir_stat.dev || current_dir.ino != dir_stat.ino {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory changed while opening",
        ));
    }
    if !read_acl_text(dir.as_raw_fd())?.is_empty() {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory has a non-empty ACL",
        ));
    }
    let names = list_dir_names(dir.as_raw_fd())?;
    let mut staged_present = false;
    for name in &names {
        if name == OsStr::new(STAGED_NAME) {
            staged_present = true;
        } else {
            return Err(ambiguous_staging(
                &dir_path,
                format!("unexpected transaction entry {name:?}"),
            ));
        }
    }
    if staged_present {
        let staged_path = dir_path.join(STAGED_NAME);
        let staged_stat = stat_from_at(dir.as_raw_fd(), OsStr::new(STAGED_NAME))?;
        // SAFETY: geteuid has no preconditions.
        let effective_uid = unsafe { libc::geteuid() } as u32;
        if !staged_stat.is_regular_file()
            || staged_stat.nlink != 1
            || staged_stat.uid != effective_uid
        {
            return Err(ambiguous_staging(
                &staged_path,
                "staged entry is not a private regular file",
            ));
        }
        match record.staged_identity {
            Some((expected_dev, expected_ino, expected_size)) => {
                if staged_stat.dev != expected_dev
                    || staged_stat.ino != expected_ino
                    || staged_stat.size != expected_size as i64
                {
                    return Err(ambiguous_staging(
                        &staged_path,
                        "staged inode does not match the transaction record",
                    ));
                }
            }
            None => {
                return Err(ambiguous_staging(
                    &staged_path,
                    "pending transaction has an unproven staged inode",
                ));
            }
        }
        let _ = clear_temp_flags(dir.as_raw_fd(), OsStr::new(STAGED_NAME));
        // Re-check immediately before unlinking so a replacement inode that
        // appeared during flag cleanup is never removed.
        let before_unlink = stat_from_at(dir.as_raw_fd(), OsStr::new(STAGED_NAME))?;
        if before_unlink.dev != staged_stat.dev
            || before_unlink.ino != staged_stat.ino
            || before_unlink.size != staged_stat.size
        {
            return Err(ambiguous_staging(
                &staged_path,
                "staged inode was replaced before removal",
            ));
        }
        let staged_c = name_cstring(OsStr::new(STAGED_NAME))?;
        // SAFETY: staged name is relative to the validated private directory.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), staged_c.as_ptr(), 0) } != 0 {
            return Err(os_error("remove interrupted staged file"));
        }
        removed.push(staged_path);
    }
    drop(dir);
    let entry_now = stat_from_at(parent_fd, &record.transaction)?;
    if entry_now.dev != dir_stat.dev || entry_now.ino != dir_stat.ino {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory was replaced before removal",
        ));
    }
    if remove_empty_dir_at(parent_fd, &record.transaction).is_err() {
        return Err(ambiguous_staging(
            &dir_path,
            "transaction directory is not empty after staged cleanup",
        ));
    }
    removed.push(dir_path);
    removed.push(remove_record_after_validation(
        parent_fd,
        parent_path,
        record_name,
        record_stat,
    )?);
    Ok(())
}

/// Remove interrupted clone transactions from the exact supplied parent only.
///
/// The scan is nonrecursive.  Each record is checked for the Ferun magic, the
/// parent/transaction/staged-inode binding, regular-file and owner rules, and
/// a private mode-0700 transaction directory.  A replacement inode, malformed
/// record, unproven stage, extra entry, or other ambiguous residue is left in
/// place and reported as a recognizable `InvalidData` error whose message
/// begins [`AMBIGUOUS_STAGING_PREFIX`].  Destinations are never inspected
/// destructively or removed.
///
/// The caller must hold the profile lock covering `dir`.
pub(super) fn cleanup(dir: &Path, excludes: &[PathBuf]) -> io::Result<CleanupOutcome> {
    let parent = open_dir(dir)?;
    let parent_fd = parent.as_raw_fd();
    let parent_stat = stat_from_fd(parent_fd)?;
    let names = list_dir_names(parent_fd)?;
    let mut outcome = CleanupOutcome::default();
    let mut transactions_with_records = HashSet::new();
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() } as u32;
    for name in &names {
        let Some(transaction) = transaction_name_from_record(name) else {
            continue;
        };
        // Check the name, type and owner before opening anything.  Non-regular
        // entries (including FIFOs) and entries owned by another account are
        // not ours and are ignored without a blocking open.
        let before = match stat_from_at(parent_fd, name) {
            Ok(stat) => stat,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        if !before.is_regular_file() || before.uid != effective_uid {
            continue;
        }
        transactions_with_records.insert(transaction.clone());
        let record_path = dir.join(name);
        match staging_allowed(dir, &transaction, name, excludes) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                outcome.errors.push(ambiguous_staging(&record_path, error));
                continue;
            }
        }
        match read_record_at(parent_fd, name) {
            Ok(Some((record, record_stat))) => {
                if record.parent_dev != parent_stat.dev
                    || record.parent_ino != parent_stat.ino
                    || record.transaction != transaction
                    || record.staged_name != OsStr::new(STAGED_NAME)
                {
                    outcome.errors.push(ambiguous_staging(
                        &record_path,
                        "record does not bind this parent/transaction",
                    ));
                    continue;
                }
                if let Err(error) = clean_bound_transaction(
                    parent_fd,
                    dir,
                    &record,
                    name,
                    &record_stat,
                    &mut outcome.removed,
                ) {
                    outcome.errors.push(error);
                }
            }
            Ok(None) => outcome.errors.push(ambiguous_staging(
                &record_path,
                "regular record file is malformed or not Ferun-owned",
            )),
            Err(error) => outcome.errors.push(ambiguous_staging(
                &record_path,
                format!("cannot read record: {error}"),
            )),
        }
    }
    // A private directory name and mode are not proof of ownership, even
    // when empty. This pass can diagnose residue but cannot remove anything.
    for name in names {
        if !name.as_bytes().starts_with(TEMP_PREFIX.as_bytes())
            || transactions_with_records.contains(&name)
            || transaction_name_from_record(&name)
                .is_some_and(|transaction| transactions_with_records.contains(&transaction))
        {
            continue;
        }
        let stat = match stat_from_at(parent_fd, &name) {
            Ok(stat) => stat,
            Err(_) => continue,
        };
        if stat.uid == effective_uid
            && (stat.is_regular_file() || stat.mode & S_IFMT as u32 == S_IFDIR as u32)
        {
            outcome.errors.push(ambiguous_staging(
                &dir.join(&name),
                "unrecognized Ferun-shaped residue was left untouched",
            ));
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn clone_pair(source: &Path, destination: &Path) -> io::Result<()> {
        super::clone_pair(source, destination, &[])
    }

    fn stage_clone(
        source_fd: RawFd,
        parent: &File,
        parent_path: &Path,
    ) -> io::Result<(Staging, File)> {
        super::stage_clone(source_fd, parent, parent_path, &[])
    }

    fn cleanup(dir: &Path) -> io::Result<Vec<PathBuf>> {
        let outcome = super::cleanup(dir, &[])?;
        match outcome.errors.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(outcome.removed),
        }
    }

    const TEST_ACL: &[u8] =
        b"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:read\n";

    unsafe extern "C" {
        fn acl_from_text(text: *const c_char) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "ferun-macos-{label}-{}-{nonce}-{now}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
    }

    fn set_mtime(path: &Path, mtime_ns: i64) {
        let times = [
            timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            timespec {
                tv_sec: (mtime_ns / 1_000_000_000) as libc::time_t,
                tv_nsec: (mtime_ns % 1_000_000_000) as libc::c_long,
            },
        ];
        let path_c = path_cstring(path).unwrap();
        // SAFETY: path is NUL-terminated and times has two valid entries.
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, path_c.as_ptr(), times.as_ptr(), 0) },
            0,
            "utimensat failed: {}",
            io::Error::last_os_error()
        );
    }

    fn set_xattr(path: &Path, name: &[u8], value: &[u8]) {
        let path_c = path_cstring(path).unwrap();
        let name_c = CString::new(name).unwrap();
        // SAFETY: all pointers are valid for the duration of the call.
        assert_eq!(
            unsafe {
                libc::setxattr(
                    path_c.as_ptr(),
                    name_c.as_ptr(),
                    value.as_ptr().cast::<c_void>(),
                    value.len() as size_t,
                    0,
                    0,
                )
            },
            0,
            "setxattr failed: {}",
            io::Error::last_os_error()
        );
    }

    fn set_flags(path: &Path, flags: u32) {
        let path_c = path_cstring(path).unwrap();
        // SAFETY: path is NUL-terminated.
        assert_eq!(
            unsafe { libc::chflags(path_c.as_ptr(), flags as c_uint) },
            0,
            "chflags failed: {}",
            io::Error::last_os_error()
        );
    }

    fn set_acl(path: &Path, text: &[u8]) {
        let text_c = CString::new(text).unwrap();
        // SAFETY: text is NUL-terminated; acl_from_text returns an owned object
        // or null.
        let acl = unsafe { acl_from_text(text_c.as_ptr()) };
        assert!(!acl.is_null(), "acl_from_text failed");
        let file = File::open(path).unwrap();
        // SAFETY: acl is live and the descriptor is open for reading.
        let result = unsafe { acl_set_fd_np(file.as_raw_fd(), acl, ACL_TYPE_EXTENDED) };
        // SAFETY: acl is an object returned by acl_from_text.
        unsafe {
            acl_free(acl);
        }
        assert_eq!(result, 0, "acl_set_fd_np failed");
    }

    fn make_fifo(path: &Path) {
        let path_c = path_cstring(path).unwrap();
        // SAFETY: path is NUL-terminated and mode is valid.
        assert_eq!(
            unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) },
            0,
            "mkfifo failed: {}",
            io::Error::last_os_error()
        );
    }

    fn xattrs_of(path: &Path) -> Vec<ExtendedAttribute> {
        let file = File::open(path).unwrap();
        let mut attributes = read_xattrs(file.as_raw_fd()).unwrap();
        attributes.sort_by(|left, right| left.name.cmp(&right.name));
        attributes
    }

    fn acl_of(path: &Path) -> Vec<u8> {
        let file = File::open(path).unwrap();
        read_acl_text(file.as_raw_fd()).unwrap()
    }

    fn effective_uid() -> u32 {
        // SAFETY: geteuid has no preconditions.
        (unsafe { libc::geteuid() }) as u32
    }

    fn assert_no_staging_artifacts(root: &Path) {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                assert!(
                    !name.to_string_lossy().starts_with(TEMP_PREFIX),
                    "staging artifact left behind: {}",
                    entry.path().display()
                );
                if entry.file_type().unwrap().is_dir() {
                    stack.push(entry.path());
                }
            }
        }
    }

    fn assert_private_dir(path: &Path) -> StatSnapshot {
        let stat = stat_from_path(path).unwrap();
        assert!(stat.mode & S_IFMT as u32 == S_IFDIR as u32);
        assert_eq!(stat.permissions(), 0o700);
        assert_eq!(stat.uid, effective_uid());
        assert!(
            acl_of(path).is_empty(),
            "staging directory inherited an ACL"
        );
        stat
    }

    #[test]
    fn private_staging_directory_clears_inherited_acl() {
        let dir = TestDir::new("private-acl");
        let staging = dir.path().join("manual-staging");
        fs::create_dir(&staging).unwrap();
        set_acl(&staging, TEST_ACL);
        fs::set_permissions(&staging, Permissions::from_mode(0o755)).unwrap();
        let file = File::open(&staging).unwrap();
        let stat = establish_private_directory(
            file.as_raw_fd(),
            stat_from_path(dir.path()).unwrap().dev,
            "manual staging directory",
        )
        .unwrap();
        assert_eq!(stat.permissions(), 0o700);
        assert_private_dir(&staging);
    }

    #[test]
    fn support_and_local_report_apfs_temp_directory() {
        let dir = TestDir::new("support");
        support(dir.path()).unwrap();
        local(dir.path()).unwrap();

        let missing = dir.path().join("does-not-exist");
        assert_eq!(local(&missing).unwrap_err().kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn clone_pair_preserves_required_metadata_and_content() {
        let dir = TestDir::new("metadata");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        let source_bytes = vec![b's'; 256 * 1024 + 7];
        write_file(&source, &source_bytes);
        write_file(&destination, &source_bytes);

        set_xattr(&source, b"user.ferun.source", b"source-only");
        set_xattr(&destination, b"user.ferun.alpha", b"alpha");
        set_xattr(&destination, b"user.ferun.beta", &[0, 1, 2, 253]);
        fs::set_permissions(&destination, Permissions::from_mode(0o640)).unwrap();
        set_mtime(&destination, 1_222_222_222_987_654_321);
        set_flags(&destination, libc::UF_HIDDEN);
        set_acl(&destination, TEST_ACL);

        let before = stat_from_path(&destination).unwrap();
        let before_xattrs = xattrs_of(&destination);
        let before_acl = acl_of(&destination);
        assert_eq!(before_xattrs.len(), 2);

        clone_pair(&source, &destination).unwrap();

        let after = stat_from_path(&destination).unwrap();
        assert_ne!(after.ino, before.ino, "destination inode was not replaced");
        assert_eq!(after.permissions(), before.permissions());
        assert_eq!(after.uid, before.uid);
        assert_eq!(after.gid, before.gid);
        assert_eq!(after.mtime, before.mtime);
        assert_eq!(after.birthtime, before.birthtime);
        assert_eq!(after.flags, before.flags);
        assert_eq!(xattrs_of(&destination), before_xattrs);
        assert_eq!(acl_of(&destination), before_acl);
        assert_eq!(fs::read(&destination).unwrap(), source_bytes);
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_preserves_0600_mtime_and_xattr_from_permissive_source() {
        let dir = TestDir::new("review-metadata");
        let destination = dir.path().join("destination");
        let source_dir = dir.path().join("private-source");
        fs::create_dir(&source_dir).unwrap();
        let private_source = source_dir.join("source");
        let bytes = vec![b'x'; 262_145];
        write_file(&private_source, &bytes);
        write_file(&destination, &bytes);
        fs::set_permissions(&private_source, Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(&destination, Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        set_xattr(&destination, b"user.ferun.required", b"kept");
        set_mtime(&destination, 1_333_333_333_123_456_789);
        let before = stat_from_path(&destination).unwrap();

        clone_pair(&private_source, &destination).unwrap();

        let after = stat_from_path(&destination).unwrap();
        assert_eq!(after.permissions(), 0o600);
        assert_eq!(after.mtime, before.mtime);
        assert_eq!(
            xattrs_of(&destination),
            vec![ExtendedAttribute {
                name: b"user.ferun.required".to_vec(),
                value: b"kept".to_vec(),
            }]
        );
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn staging_directory_is_private_before_payload_is_visible() {
        let dir = TestDir::new("staging-privacy");
        let source_parent = dir.path().join("private-source");
        fs::create_dir(&source_parent).unwrap();
        fs::set_permissions(&source_parent, Permissions::from_mode(0o700)).unwrap();
        let source = source_parent.join("source");
        write_file(&source, b"private staging payload bytes");
        fs::set_permissions(&source, Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        set_acl(dir.path(), TEST_ACL);

        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();

        let dir_path = dir.path().join(&staging.dir_name);
        assert_private_dir(&dir_path);
        let staged_path = staging.staged_path.clone();
        let staged = stat_from_path(&staged_path).unwrap();
        assert!(staged.is_regular_file());
        assert_eq!(staged.permissions(), 0o600);
        assert_eq!(staged.uid, effective_uid());
        assert!(acl_of(&staged_path).is_empty());
        let record_path = dir.path().join(&staging.record_name);
        let record_stat = stat_from_path(&record_path).unwrap();
        assert!(record_stat.is_regular_file());
        assert_eq!(record_stat.permissions(), 0o600);
        assert_eq!(record_stat.uid, effective_uid());

        drop(temp_file);
        drop(staging);
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_rejects_wrong_content_without_touching_destination() {
        let dir = TestDir::new("wrong-content");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"source bytes that differ");
        write_file(&destination, b"destin bytes that differ");
        set_xattr(&destination, b"user.ferun.keep", b"keep");
        let before = stat_from_path(&destination).unwrap();
        let before_xattrs = xattrs_of(&destination);
        let before_bytes = fs::read(&destination).unwrap();

        let error = clone_pair(&source, &destination).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(fs::read(&destination).unwrap(), before_bytes);
        assert_eq!(stat_from_path(&destination).unwrap().ino, before.ino);
        assert_eq!(xattrs_of(&destination), before_xattrs);
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_rejects_symlinks_hardlinks_and_directories() {
        let dir = TestDir::new("invalid-paths");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"same bytes");
        write_file(&destination, b"same bytes");

        let source_link = dir.path().join("source-link");
        symlink(&source, &source_link).unwrap();
        assert!(clone_pair(&source_link, &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"same bytes");
        assert_no_staging_artifacts(dir.path());

        let destination_link = dir.path().join("destination-link");
        symlink(&destination, &destination_link).unwrap();
        assert!(clone_pair(&source, &destination_link).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"same bytes");

        let source_alias = dir.path().join("source-alias");
        fs::hard_link(&source, &source_alias).unwrap();
        assert!(clone_pair(&source, &destination).is_err());
        fs::remove_file(&source_alias).unwrap();

        let destination_alias = dir.path().join("destination-alias");
        fs::hard_link(&destination, &destination_alias).unwrap();
        assert!(clone_pair(&source, &destination).is_err());
        fs::remove_file(&destination_alias).unwrap();

        let directory = dir.path().join("directory");
        fs::create_dir(&directory).unwrap();
        assert!(clone_pair(&source, &directory).is_err());

        assert_eq!(fs::read(&destination).unwrap(), b"same bytes");
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_refuses_immutable_destination_without_staging() {
        let dir = TestDir::new("immutable");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"same bytes");
        write_file(&destination, b"same bytes");
        set_flags(&destination, libc::UF_IMMUTABLE);

        let error = clone_pair(&source, &destination).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert_eq!(fs::read(&destination).unwrap(), b"same bytes");
        assert_no_staging_artifacts(dir.path());

        set_flags(&destination, 0);
    }

    fn assert_ambiguous(error: &io::Error) {
        assert!(
            is_ambiguous_staging_error(error),
            "not a recognizable ambiguity diagnostic: {error}"
        );
    }

    fn pending_transaction(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let parent = open_dir(dir).unwrap();
        let parent_stat = stat_from_fd(parent.as_raw_fd()).unwrap();
        let (dir_name, record_name) = generate_stage_names();
        create_dir_at(parent.as_raw_fd(), &dir_name).unwrap();
        let tx = open_dir_at(parent.as_raw_fd(), &dir_name).unwrap();
        let tx_stat = establish_private_directory(tx.as_raw_fd(), parent_stat.dev, "test").unwrap();
        let record = record_text(
            RecordState::Pending,
            parent_stat.dev,
            parent_stat.ino,
            &dir_name,
            tx_stat.dev,
            tx_stat.ino,
            None,
        );
        create_record_at(parent.as_raw_fd(), &record_name, &record).unwrap();
        (
            dir.join(&dir_name),
            dir.join(&record_name),
            dir.join(&dir_name).join(STAGED_NAME),
        )
    }

    #[test]
    fn cleanup_removes_bound_transaction_and_leaves_destination() {
        let dir = TestDir::new("cleanup-bound");
        let destination = dir.path().join("destination");
        write_file(&destination, b"destination before cleanup");
        let source = dir.path().join("source");
        write_file(&source, b"interrupted staged clone");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let staged_path = staging.staged_path.clone();
        let record_path = dir.path().join(&staging.record_name);
        let tx_path = dir.path().join(&staging.dir_name);
        assert!(staged_path.exists() && record_path.exists() && tx_path.is_dir());
        std::mem::forget(staging);
        drop(temp_file);

        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&staged_path));
        assert!(removed.contains(&record_path));
        assert!(removed.contains(&tx_path));
        assert!(!staged_path.exists() && !record_path.exists() && !tx_path.exists());
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"destination before cleanup"
        );
    }

    fn create_intent(dir: &Path, make_dir: bool) -> (PathBuf, PathBuf) {
        let parent = open_dir(dir).unwrap();
        let parent_stat = stat_from_fd(parent.as_raw_fd()).unwrap();
        let (dir_name, record_name) = generate_stage_names();
        let record = record_text(
            RecordState::Intent,
            parent_stat.dev,
            parent_stat.ino,
            &dir_name,
            0,
            0,
            None,
        );
        create_record_at(parent.as_raw_fd(), &record_name, &record).unwrap();
        if make_dir {
            create_dir_at(parent.as_raw_fd(), &dir_name).unwrap();
            let tx = open_dir_at(parent.as_raw_fd(), &dir_name).unwrap();
            establish_private_directory(tx.as_raw_fd(), parent_stat.dev, "test").unwrap();
        }
        (dir.join(&dir_name), dir.join(&record_name))
    }

    #[test]
    fn cleanup_recovers_record_only_intent_but_leaves_unbound_empty_directory() {
        let dir = TestDir::new("cleanup-intent");
        let (tx_path, record_path) = create_intent(dir.path(), false);
        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&record_path));
        assert!(!record_path.exists() && !tx_path.exists());

        let (tx_path, record_path) = create_intent(dir.path(), true);
        assert_ambiguous(&cleanup(dir.path()).unwrap_err());
        assert!(record_path.is_file() && tx_path.is_dir());
    }

    #[test]
    fn cleanup_reports_intent_record_with_unproven_contents() {
        let dir = TestDir::new("cleanup-intent-residue");
        let (tx_path, record_path) = create_intent(dir.path(), true);
        let staged_path = tx_path.join(STAGED_NAME);
        write_file(&staged_path, b"unproven intent residue");
        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(tx_path.exists() && record_path.exists() && staged_path.exists());
    }

    #[test]
    fn cleanup_removes_empty_transaction_and_pending_record_without_stage() {
        let dir = TestDir::new("cleanup-pending");
        let (tx_path, record_path, _) = pending_transaction(dir.path());
        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&tx_path));
        assert!(removed.contains(&record_path));
        assert!(!tx_path.exists() && !record_path.exists());
    }

    #[test]
    fn cleanup_preserves_and_diagnoses_an_unrecorded_empty_transaction() {
        let dir = TestDir::new("cleanup-unrecorded-empty");
        let parent = open_dir(dir.path()).unwrap();
        let (dir_name, _) = generate_stage_names();
        create_dir_at(parent.as_raw_fd(), &dir_name).unwrap();
        let empty = dir.path().join(&dir_name);
        let result = cleanup(dir.path());
        assert!(empty.is_dir());
        assert_ambiguous(&result.unwrap_err());
    }

    #[test]
    fn cleanup_preserves_identity_mismatched_empty_transaction() {
        let dir = TestDir::new("cleanup-swapped-empty");
        let (transaction, record, _) = pending_transaction(dir.path());
        let original = dir.path().join("displaced");
        fs::rename(&transaction, &original).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        create_dir_at(parent.as_raw_fd(), transaction.file_name().unwrap()).unwrap();

        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(transaction.is_dir() && record.is_file() && original.is_dir());
    }

    #[test]
    fn cleanup_reports_pending_stage_without_inode_binding() {
        let dir = TestDir::new("cleanup-unproven");
        let (tx_path, record_path, staged_path) = pending_transaction(dir.path());
        write_file(&staged_path, b"unproven but private staged bytes");
        fs::set_permissions(&staged_path, Permissions::from_mode(0o666)).unwrap();
        assert_private_dir(&tx_path);
        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(tx_path.exists() && record_path.exists() && staged_path.exists());
    }

    #[test]
    fn cleanup_leaves_replaced_staged_inode_untouched() {
        let dir = TestDir::new("cleanup-replaced");
        let source = dir.path().join("source");
        write_file(&source, b"staged source bytes");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let tx_path = dir.path().join(&staging.dir_name);
        let record_path = dir.path().join(&staging.record_name);
        let staged_path = staging.staged_path.clone();
        std::mem::forget(staging);
        drop(temp_file);
        fs::remove_file(&staged_path).unwrap();
        write_file(&staged_path, b"replacement inode");

        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(tx_path.exists() && record_path.exists() && staged_path.exists());
    }

    #[test]
    fn cleanup_reports_malformed_record_and_extra_entries() {
        let dir = TestDir::new("cleanup-malformed");
        let (tx_path, record_path, staged_path) = pending_transaction(dir.path());
        write_file(&staged_path, b"payload");
        write_file(&record_path, b"not a ferun record\n");
        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(tx_path.exists() && record_path.exists() && staged_path.exists());

        let extra = tx_path.join("unexpected");
        write_file(&extra, b"extra");
        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(tx_path.exists() && record_path.exists() && staged_path.exists() && extra.exists());
    }

    #[test]
    fn cleanup_ignores_fifos_without_blocking() {
        let dir = TestDir::new("cleanup-fifo");
        let source = dir.path().join("source");
        write_file(&source, b"payload");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let record_path = dir.path().join(&staging.record_name);
        let tx_path = dir.path().join(&staging.dir_name);
        std::mem::forget(staging);
        drop(temp_file);

        make_fifo(&dir.path().join("app.owner"));
        let (fifo_name, _) = generate_stage_names();
        let fifo_record = dir
            .path()
            .join(format!("{}{MARKER_SUFFIX}", fifo_name.to_string_lossy()));
        make_fifo(&fifo_record);

        let root = dir.path().to_path_buf();
        let (sender, receiver) = mpsc::channel();
        let _ = thread::spawn(move || {
            let _ = sender.send(cleanup(&root));
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("cleanup blocked on FIFO");
        let removed = result.expect("FIFO must not be opened");
        assert!(removed.contains(&record_path));
        assert!(!tx_path.exists());
        assert!(dir.path().join("app.owner").exists());
        assert!(fifo_record.exists());
    }

    #[test]
    fn cleanup_is_not_recursive_and_only_scans_exact_parent() {
        let root = TestDir::new("cleanup-exact");
        let nested = root.path().join("nested");
        fs::create_dir(&nested).unwrap();
        let source = nested.join("source");
        write_file(&source, b"nested staging");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(&nested).unwrap();
        let (staging, temp_file) = stage_clone(source_file.as_raw_fd(), &parent, &nested).unwrap();
        let record_path = nested.join(&staging.record_name);
        let tx_path = nested.join(&staging.dir_name);
        std::mem::forget(staging);
        drop(temp_file);

        let removed = cleanup(root.path()).unwrap();
        assert!(removed.is_empty());
        assert!(record_path.exists() && tx_path.exists());

        let removed = cleanup(&nested).unwrap();
        assert!(removed.contains(&record_path));
        assert!(removed.contains(&tx_path));
        assert!(!record_path.exists() && !tx_path.exists());
    }

    #[test]
    fn cleanup_reports_unrecognized_direct_ferun_residue() {
        let dir = TestDir::new("cleanup-direct-residue");
        let (name, _) = generate_stage_names();
        let old_shape = dir.path().join(format!("{}.tmp", name.to_string_lossy()));
        write_file(&old_shape, b"unproven");
        let error = cleanup(dir.path()).unwrap_err();
        assert_ambiguous(&error);
        assert!(old_shape.exists());
    }

    #[test]
    fn cleanup_after_rename_removes_record_and_empty_transaction() {
        let dir = TestDir::new("cleanup-after-rename");
        let destination = dir.path().join("destination");
        write_file(&destination, b"old destination");
        let source = dir.path().join("source");
        write_file(&source, b"new destination");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (mut staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let record_path = dir.path().join(&staging.record_name);
        let tx_path = dir.path().join(&staging.dir_name);
        let staged_c = name_cstring(&staging.staged_name).unwrap();
        let destination_c = name_cstring(OsStr::new("destination")).unwrap();
        // SAFETY: both names are relative to the staged parent descriptors.
        assert_eq!(
            unsafe {
                libc::renameat(
                    staging.dir_fd(),
                    staged_c.as_ptr(),
                    staging.parent_fd(),
                    destination_c.as_ptr(),
                )
            },
            0
        );
        staging.committed = true;
        drop(temp_file);
        drop(staging);
        assert!(record_path.exists() && tx_path.is_dir());
        assert_eq!(fs::read(&destination).unwrap(), b"new destination");

        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&record_path));
        assert!(removed.contains(&tx_path));
        assert!(!record_path.exists() && !tx_path.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"new destination");
    }

    #[test]
    fn cleanup_removes_unreadable_staged_file() {
        let dir = TestDir::new("cleanup-mode");
        let source = dir.path().join("source");
        write_file(&source, b"mode 000 staging");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let staged_path = staging.staged_path.clone();
        let record_path = dir.path().join(&staging.record_name);
        std::mem::forget(staging);
        drop(temp_file);
        fs::set_permissions(&staged_path, Permissions::from_mode(0o000)).unwrap();

        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&staged_path));
        assert!(removed.contains(&record_path));
        assert!(!staged_path.exists() && !record_path.exists());
    }

    #[test]
    fn interrupted_staging_is_recoverable_after_guard_is_forgotten() {
        let dir = TestDir::new("interrupted");
        let source = dir.path().join("source");
        write_file(&source, b"same bytes for interrupted staging");
        let source_file = File::open(&source).unwrap();
        let parent = open_dir(dir.path()).unwrap();
        let (staging, temp_file) =
            stage_clone(source_file.as_raw_fd(), &parent, dir.path()).unwrap();
        let staged_path = staging.staged_path.clone();
        let record_path = dir.path().join(&staging.record_name);
        let tx_path = dir.path().join(&staging.dir_name);
        std::mem::forget(staging);
        drop(temp_file);
        assert!(staged_path.exists() && record_path.exists() && tx_path.is_dir());

        let removed = cleanup(dir.path()).unwrap();
        assert!(removed.contains(&staged_path));
        assert!(removed.contains(&record_path));
        assert!(removed.contains(&tx_path));
        assert!(!staged_path.exists() && !record_path.exists() && !tx_path.exists());
    }

    #[test]
    fn clone_pair_rejects_hardlinked_destination_and_preserves_all_links() {
        let dir = TestDir::new("hardlink");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        let alias = dir.path().join("alias");
        write_file(&source, b"same bytes for hardlink");
        write_file(&destination, b"same bytes for hardlink");
        fs::hard_link(&destination, &alias).unwrap();

        assert!(clone_pair(&source, &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"same bytes for hardlink");
        assert_eq!(fs::read(&alias).unwrap(), b"same bytes for hardlink");
        fs::remove_file(&alias).unwrap();
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_rejects_different_sizes_without_staging() {
        let dir = TestDir::new("size-mismatch");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"short");
        write_file(&destination, b"a much longer destination");
        let error = clone_pair(&source, &destination).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"a much longer destination"
        );
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_produces_copy_on_write_isolation() {
        let dir = TestDir::new("cow-isolation");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        let bytes = b"copy-on-write isolation bytes";
        write_file(&source, bytes);
        write_file(&destination, bytes);

        clone_pair(&source, &destination).unwrap();
        assert_eq!(stat_from_path(&source).unwrap().nlink, 1);
        assert_eq!(stat_from_path(&destination).unwrap().nlink, 1);

        write_file(&destination, b"destination only");
        assert_eq!(
            fs::read(&source).unwrap(),
            bytes,
            "writing the clone must not change the source"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"destination only");
    }

    #[test]
    fn clone_pair_clears_an_acl_inherited_from_the_source() {
        let dir = TestDir::new("acl-clear");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"same bytes with source ACL");
        write_file(&destination, b"same bytes with source ACL");
        set_acl(&source, TEST_ACL);
        assert_eq!(acl_of(&destination), b"");

        clone_pair(&source, &destination).unwrap();

        assert_eq!(
            acl_of(&destination),
            b"",
            "the destination's empty ACL must win over the source clone ACL"
        );
        assert_eq!(acl_of(&source), TEST_ACL);
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"same bytes with source ACL"
        );
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_handles_an_immutable_source_flag() {
        let dir = TestDir::new("immutable-source");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"immutable source bytes");
        write_file(&destination, b"immutable source bytes");
        set_flags(&source, libc::UF_IMMUTABLE);

        clone_pair(&source, &destination).unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"immutable source bytes");
        assert_eq!(
            stat_from_path(&destination).unwrap().flags,
            0,
            "destination flags, not source flags, must be applied"
        );
        assert_eq!(
            stat_from_path(&source).unwrap().flags,
            libc::UF_IMMUTABLE,
            "the source must keep its flags"
        );
        set_flags(&source, 0);
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn clone_pair_handles_a_read_only_source_mode() {
        let dir = TestDir::new("read-only-source");
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        write_file(&source, b"read-only source bytes");
        write_file(&destination, b"read-only source bytes");
        fs::set_permissions(&source, Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&destination, Permissions::from_mode(0o640)).unwrap();

        clone_pair(&source, &destination).unwrap();

        assert_eq!(
            stat_from_path(&source).unwrap().permissions(),
            0o444,
            "source permissions must not be changed"
        );
        assert_eq!(
            stat_from_path(&destination).unwrap().permissions(),
            0o640,
            "destination permissions must be preserved"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"read-only source bytes");
        assert_no_staging_artifacts(dir.path());
    }

    #[test]
    fn set_and_read_xattrs_round_trip() {
        let dir = TestDir::new("xattr-roundtrip");
        let path = dir.path().join("file");
        write_file(&path, b"x");
        set_xattr(&path, b"user.ferun.one", b"one");
        set_xattr(&path, b"user.ferun.two", b"two");
        let attributes = xattrs_of(&path);
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].name, b"user.ferun.one");
        assert_eq!(attributes[1].name, b"user.ferun.two");
        assert_eq!(attributes[0].value, b"one");
        assert_eq!(attributes[1].value, b"two");
    }
}
