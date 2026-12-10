use super::*;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Component;

pub(in crate::install) fn read_owned_file(
    path: &Path,
    limit: u64,
) -> Result<(PathBuf, Vec<u8>), InputsError> {
    let resolved = trusted_path(path, false)?;
    let named = fs::symlink_metadata(&resolved).map_err(|error| path_io(path, error))?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&resolved)
        .map_err(|error| path_io(path, error))?;
    let before = file.metadata().map_err(|error| path_io(path, error))?;
    check_leaf(&resolved, &before)?;
    if !same_version(&named, &before) {
        return Err(unsafe_path(path, "file was replaced before opening"));
    }
    let too_large = || InputsError::TooLarge {
        path: path.to_owned(),
    };
    if before.len() > limit {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| path_io(path, error))?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    let after = file.metadata().map_err(|error| path_io(path, error))?;
    let current_path = trusted_path(path, false)?;
    let current = fs::symlink_metadata(&current_path).map_err(|error| path_io(path, error))?;
    if current_path != resolved
        || !same_version(&before, &after)
        || !same_version(&after, &current)
        || bytes.len() as u64 != after.len()
    {
        return Err(unsafe_path(
            path,
            "file changed or was replaced while reading",
        ));
    }
    Ok((resolved, bytes))
}

fn same_version(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.uid(),
        a.mode(),
        a.nlink(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.uid(),
        b.mode(),
        b.nlink(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    )
}

pub(in crate::install) fn trusted_path(
    path: &Path,
    allow_missing: bool,
) -> Result<PathBuf, InputsError> {
    resolve_leaf(path, Leaf::File(allow_missing))
}

pub(in crate::install) fn trusted_directory(path: &Path) -> Result<PathBuf, InputsError> {
    resolve_leaf(path, Leaf::Directory)
}

/// A configured worktree or target root may not exist yet. Validate every
/// existing component with the same trust walk as the inputs/audit paths, then
/// admit the missing suffix only when its parent is not a root-owned sticky
/// writable directory. The returned path is canonical for the existing prefix
/// with the missing components appended; nothing is created.
pub(in crate::install) fn trusted_directory_allow_missing(
    path: &Path,
) -> Result<PathBuf, InputsError> {
    resolve_leaf(path, Leaf::MissingDirectory)
}

fn resolve_leaf(path: &Path, leaf: Leaf) -> Result<PathBuf, InputsError> {
    require_absolute(path, "owner-controlled path")
        .map_err(|()| unsafe_path(path, "expected absolute normalized UTF-8 path"))?;
    let root = Path::new("/");
    let root_meta = fs::symlink_metadata(root).map_err(|error| path_io(root, error))?;
    let uid = unsafe { libc::geteuid() };
    let sticky = check_dir(root, &root_meta, uid)?;
    walk(path, root.to_owned(), sticky, uid, leaf, &mut 0).map(|(path, _)| path)
}

#[derive(Clone, Copy)]
enum Leaf {
    Directory,
    MissingDirectory,
    File(bool),
}

// Validate the entry and its parent before following any alias, and validate
// every component of the alias target (not just realpath's final destination).
fn walk(
    path: &Path,
    mut resolved: PathBuf,
    mut sticky: bool,
    uid: u32,
    leaf: Leaf,
    hops: &mut usize,
) -> Result<(PathBuf, bool), InputsError> {
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        match component {
            Component::RootDir | Component::ParentDir => {
                if component == Component::RootDir {
                    resolved = PathBuf::from("/");
                } else {
                    resolved.pop();
                }
                let meta =
                    fs::symlink_metadata(&resolved).map_err(|error| path_io(&resolved, error))?;
                sticky = check_dir(&resolved, &meta, uid)?;
            }
            Component::CurDir => {}
            Component::Normal(name) => {
                let entry = resolved.join(name);
                let last = components.peek().is_none();
                let meta = match fs::symlink_metadata(&entry) {
                    Ok(meta) => meta,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if last && matches!(leaf, Leaf::File(true)) && !sticky {
                            let parent = fs::canonicalize(&resolved)
                                .map_err(|error| path_io(&entry, error))?;
                            return Ok((parent.join(name), false));
                        }
                        if matches!(leaf, Leaf::MissingDirectory) {
                            if sticky {
                                return Err(unsafe_path(
                                    &entry,
                                    "missing directory is directly below a root-owned sticky \
                                     writable directory",
                                ));
                            }
                            let parent = fs::canonicalize(&resolved)
                                .map_err(|error| path_io(&entry, error))?;
                            let mut missing = parent.join(name);
                            for component in components.by_ref() {
                                match component {
                                    Component::Normal(part) => missing.push(part),
                                    Component::CurDir => {}
                                    _ => {
                                        return Err(unsafe_path(
                                            &missing,
                                            "unexpected component in missing directory suffix",
                                        ));
                                    }
                                }
                            }
                            return Ok((missing, false));
                        }
                        return Err(unsafe_path(
                            &entry,
                            "missing leaf or trusted existing parent",
                        ));
                    }
                    Err(error) => return Err(path_io(&entry, error)),
                };
                if last && matches!(leaf, Leaf::File(_)) {
                    check_leaf(&entry, &meta)?;
                    let canonical =
                        fs::canonicalize(&entry).map_err(|error| path_io(&entry, error))?;
                    let current =
                        fs::symlink_metadata(&canonical).map_err(|error| path_io(&entry, error))?;
                    if !same_version(&meta, &current) {
                        return Err(unsafe_path(&entry, "file changed during resolution"));
                    }
                    return Ok((canonical, false));
                }
                if meta.uid() != uid && meta.uid() != 0 {
                    return Err(unsafe_path(
                        &entry,
                        "ancestor is not owned by root or the effective user",
                    ));
                }
                if meta.file_type().is_symlink() {
                    *hops += 1;
                    if *hops > 40 {
                        return Err(unsafe_path(&entry, "too many ancestor symlinks"));
                    }
                    let destination =
                        fs::read_link(&entry).map_err(|error| path_io(&entry, error))?;
                    let (next_resolved, next_sticky) =
                        walk(&destination, resolved, sticky, uid, Leaf::Directory, hops)?;
                    if last && matches!(leaf, Leaf::MissingDirectory) && next_sticky {
                        return Err(unsafe_path(
                            &next_resolved,
                            "configured worktree or target is a root-owned group/world-writable \
                             sticky directory",
                        ));
                    }
                    resolved = next_resolved;
                    sticky = next_sticky;
                } else {
                    let next_sticky = check_dir(&entry, &meta, uid)?;
                    if last && matches!(leaf, Leaf::MissingDirectory) && next_sticky {
                        return Err(unsafe_path(
                            &entry,
                            "configured worktree or target is a root-owned group/world-writable \
                             sticky directory",
                        ));
                    }
                    sticky = next_sticky;
                    resolved = entry;
                }
            }
            Component::Prefix(_) => return Err(unsafe_path(path, "unsupported path prefix")),
        }
    }
    if matches!(leaf, Leaf::MissingDirectory) && sticky {
        return Err(unsafe_path(
            &resolved,
            "configured worktree or target is a root-owned group/world-writable sticky directory",
        ));
    }
    Ok((resolved, sticky))
}

fn check_dir(path: &Path, meta: &fs::Metadata, uid: u32) -> Result<bool, InputsError> {
    let sticky = meta.uid() == 0 && u64::from(meta.mode()) & u64::from(libc::S_ISVTX) != 0;
    if !meta.is_dir()
        || (meta.uid() != uid && meta.uid() != 0)
        || (meta.mode() & 0o022 != 0 && !sticky)
    {
        return Err(unsafe_path(path, "ancestor is not a trusted directory"));
    }
    check_acl(path)?;
    Ok(sticky && meta.mode() & 0o022 != 0)
}

fn check_leaf(path: &Path, meta: &fs::Metadata) -> Result<(), InputsError> {
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o022 != 0 {
        return Err(unsafe_path(
            path,
            "must be a regular, non-linked file not writable by group or others",
        ));
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(InputsError::NotOwner {
            path: path.to_owned(),
        });
    }
    check_acl(path)
}

#[cfg(target_os = "macos")]
pub(crate) fn check_acl(path: &Path) -> Result<(), InputsError> {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt as _;
    unsafe extern "C" {
        fn acl_get_link_np(path: *const c_char, kind: c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, id: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| unsafe_path(path, "invalid ACL path"))?;
    let acl = unsafe { acl_get_link_np(name.as_ptr(), 0x100) }; // ACL_TYPE_EXTENDED
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(path_io(path, error))
        };
    }
    let mut id = 0; // ACL_FIRST_ENTRY
    let result = loop {
        let mut entry = std::ptr::null_mut();
        if unsafe { acl_get_entry(acl, id, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            break if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(path_io(path, error))
            };
        }
        let mut tag = 0;
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != 2 {
            // only ACL_EXTENDED_DENY
            break Err(unsafe_path(
                path,
                "extended ACL may grant another user access",
            ));
        }
        id = -1; // ACL_NEXT_ENTRY
    };
    unsafe { acl_free(acl) };
    result
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn check_acl(_path: &Path) -> Result<(), InputsError> {
    // Linux POSIX ACL write grants are included in the mode's group mask.
    Ok(())
}
