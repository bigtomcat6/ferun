//! Native macOS/Linux clone and publication backend for seed staging.
//!
//! This slice implements the [`StagingBackend`] seam owned by the sibling
//! `staging` module. It deliberately contains no policy beyond the backend
//! contract:
//!
//! * **Clone** uses the native copy-on-write primitive only. On macOS it is
//!   `fclonefileat(2)` from an already-open source descriptor into a
//!   directory descriptor and name; on Linux it is `FICLONE` from an open
//!   source descriptor into a newly created, exclusively opened destination.
//!   macOS also exposes [`NativeUnixBackend::clone_tree_no_copy_checked`] for
//!   a whole directory hierarchy; it uses the same descriptor primitive and
//!   has no path-based or byte-copy fallback. A filesystem that cannot clone
//!   yields [`io::ErrorKind::Unsupported`].
//! * **Publish** uses a native no-replace rename only. On macOS it is
//!   `renameatx_np(..., RENAME_EXCL)`; on Linux it is the `renameat2`
//!   syscall with `RENAME_NOREPLACE`. A plain `rename(2)` is never used as a
//!   fallback, because it can replace a target that appeared late.
//!
//! # Identity anchoring
//!
//! The source is opened with `O_NOFOLLOW`, its descriptor is compared with
//! the caller-approved [`FileIdentity`] before any clone, and the path is
//! checked again afterwards. The checked clone opens the **immediate** staged
//! parent with `O_DIRECTORY | O_NOFOLLOW` and checks it against the identity
//! recorded by staging. Clone, mkdir, and rollback operate relative to the
//! verified descriptors, and rollback also checks mount identity (not just
//! the device number, which can be shared by Linux bind mounts).
//! [`NativeUnixBackend::publish_no_replace_checked`] verifies the planned
//! parent once and uses that single descriptor for both siblings of the
//! rename.
//!
//! The cloned inode is opened and checked against the approved source:
//! same volume, different inode, exactly one link, same size, same
//! modification time, same mode, owner, and group. On Linux the name is
//! compared with the exact still-open `FICLONE` destination descriptor, not a
//! fresh open by name. A substitution detected by the descriptor/name
//! cross-check fails closed. The backend returns the verified clone identity
//! so staging cannot adopt a replacement through its own path lookup.
//!
//! Publication returns success as soon as the native no-replace rename
//! succeeds. It performs no fallible work against the target afterwards; the
//! common staging layer verifies the committed destination and reports
//! `CommittedUnverified` when it cannot, instead of being told the publish
//! did not commit.
//!
//! Cross-volume pairs, filesystems that reject the native primitive, and
//! known network filesystems fail with `Unsupported`. The parent-directory
//! trust boundary, locks, and exclusions remain the caller's responsibility.
//! They must exclude concurrent same-UID or privileged mutations: Darwin
//! creation syscalls do not return a new fd, and checking then unlinking or
//! renaming is not one atomic action.
//!
//! # Metadata
//!
//! macOS `fclonefileat` copies the source attributes but, with flags `0`,
//! inherits the destination directory's ACLs instead of the source's. A donor
//! with an extended ACL is therefore refused before cloning rather than
//! silently dropped. Linux `FICLONE` shares only the data extents and leaves a
//! newly created destination's metadata at the defaults, so this backend
//! explicitly copies owner, group, permission bits, and atime/mtime with
//! `fchown`, `fchmod`, and `futimens` before checking the result. The
//! modification time therefore survives exactly for the timestamp seam that
//! runs before publication; the common layer, not this slice, owns any later
//! timestamp policy. Linux extended attributes, POSIX ACLs, and file flags are
//! not preserved; a donor carrying any of them is refused before cloning.
//! Linux also refuses a default ACL on the immediate parent and checks the
//! destination descriptor for ACLs before fchmod could unmask them and again
//! after metadata restoration.
//!
//! # Integration and compilation
//!
//! This file is a sibling of `staging.rs` and is not yet declared from
//! `lib.rs` or a seed entrypoint. When wired it must be compiled as
//! `pub mod native_unix;` beside
//! `pub mod staging;` (Unix targets only). It can be compiled and tested with a
//! temporary harness that adds both real files as sibling modules, for example:
//!
//! ```text
//! mod seed {
//!     #[path = "src/seed/staging.rs"] pub mod staging;
//!     #[path = "src/seed/native_unix.rs"] pub mod native_unix;
//! }
//! fn main() {}
//! ```
//!
//! The harness is compiled with `rustc --edition=2024 --test`; its inline
//! tests exercise the common staging tests as well as the native backend.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::staging::{DirIdentity, FileIdentity, StagingBackend};

#[cfg(target_os = "macos")]
const CLONE_ACL: u32 = 0x0004; // Darwin sys/clonefile.h

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("the native Unix seed backend supports only macOS and Linux");

/// An opened directory whose identity was checked against a caller-supplied
/// [`DirIdentity`].
///
/// The descriptor is the authority for relative operations: a later pathname
/// lookup cannot redirect a clone or a sibling rename after this token was
/// created. The token is deliberately not constructed from a fresh lookup of
/// the path that the caller planned with; the caller must supply the planned
/// identity.
#[derive(Debug)]
pub struct CheckedParent {
    path: PathBuf,
    identity: DirIdentity,
    directory: File,
}

/// The entry type observed through a checked parent descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ChildKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// No-follow metadata for one entry, captured relative to a checked parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ChildSnapshot {
    pub kind: ChildKind,
    pub volume: u64,
    pub file_id: u128,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
    pub hard_links: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl CheckedParent {
    /// Walk without following any links, except the two documented Darwin
    /// aliases, which are opened through their fixed /private spelling.
    pub(super) fn open_path(path: &Path, expected: DirIdentity) -> io::Result<Self> {
        use std::path::Component;
        let mut parts = path.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(invalid_input("staging parent must be absolute"));
        }
        let mut directory = open_directory_nofollow(Path::new("/"), "filesystem root")?;
        for (index, part) in parts.enumerate() {
            let Component::Normal(part) = part else {
                return Err(invalid_input("unsafe staging parent component"));
            };
            if index == 0 && super::staging::is_platform_temp_alias(&Path::new("/").join(part)) {
                directory =
                    open_directory_at(&directory, &CString::from(c"private"), "open /private")?;
            }
            directory = open_directory_at(
                &directory,
                &checked_component(part, "staging parent component")?,
                "open staging parent component",
            )?;
        }
        let identity = directory_identity_from_stat(&stat_from_fd(&directory)?)?;
        if identity != expected {
            return Err(invalid_data(
                "staging parent does not have the expected directory identity",
            ));
        }
        ensure_local_filesystem(&directory, "staging parent")?;
        Ok(Self {
            path: path.to_path_buf(),
            identity,
            directory,
        })
    }

    /// Open `path` without following a final symlink and require it to be the
    /// directory with `expected` identity on a local filesystem.
    pub fn open(path: &Path, expected: DirIdentity, role: &str) -> io::Result<Self> {
        let directory = open_directory_nofollow(path, role)?;
        let stat = stat_from_fd(&directory)?;
        let identity = directory_identity_from_stat(&stat)?;
        if identity != expected {
            return Err(invalid_data(format!(
                "{role} {path:?} does not have the expected directory identity"
            )));
        }
        ensure_local_filesystem(&directory, role)?;
        Ok(Self {
            path: path.to_path_buf(),
            identity,
            directory,
        })
    }

    /// Path used to open this token. The descriptor, not this spelling, is the
    /// authority for later operations.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Snapshot of this checked directory itself, without following it.
    pub(super) fn self_snapshot(&self) -> io::Result<ChildSnapshot> {
        child_snapshot_from_stat(&stat_from_fd(&self.directory)?, self.identity.volume)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn extended_acl(&self) -> io::Result<Vec<u32>> {
        extended_acl_bytes(&self.directory)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn copy_extended_acl_from(&self, source: &Self) -> io::Result<()> {
        let acl = ExtendedAcl::read(&source.directory)?;
        if let Some(acl) = &acl {
            // SAFETY: the destination is the held fresh directory and the ACL is live.
            if unsafe { acl_set_fd_np(self.directory.as_raw_fd(), acl.0, ACL_TYPE_EXTENDED) } != 0 {
                return Err(os_error("set staged debug extended ACL"));
            }
        }
        // With no source ACL, the fresh directory must have no inherited ACL.
        // The caller verifies the resulting ACL in either case.
        Ok(())
    }

    /// Copy the mode, owner, group and modification time of the source directory
    /// onto this checked directory. Used to keep a freshly created staged debug
    /// directory close to the donor's native directory clone.
    pub(super) fn set_directory_metadata(&self, source: &ChildSnapshot) -> io::Result<()> {
        // SAFETY: descriptor is valid.
        if unsafe {
            libc::fchown(
                self.directory.as_raw_fd(),
                source.uid as libc::uid_t,
                source.gid as libc::gid_t,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(io::Error::new(
                    error.kind(),
                    format!("fchown staged debug: {error}"),
                ));
            }
        }
        let mode = source.mode as libc::mode_t & 0o7777;
        // SAFETY: descriptor is valid.
        if unsafe { libc::fchmod(self.directory.as_raw_fd(), mode) } != 0 {
            return Err(os_error("fchmod staged debug"));
        }
        let secs = source.mtime_ns / 1_000_000_000;
        let nanos = source.mtime_ns % 1_000_000_000;
        let times = [
            libc::timespec {
                tv_sec: secs as libc::time_t,
                tv_nsec: nanos as libc::c_long,
            },
            libc::timespec {
                tv_sec: secs as libc::time_t,
                tv_nsec: nanos as libc::c_long,
            },
        ];
        // SAFETY: descriptor is valid and `times` lives for the call.
        if unsafe { libc::futimens(self.directory.as_raw_fd(), times.as_ptr()) } != 0 {
            return Err(os_error("futimens staged debug"));
        }
        Ok(())
    }

    /// Create a symlink named `name` pointing at `target` under this checked
    /// directory, without following it.
    pub(super) fn create_symlink(&self, name: &OsStr, target: &Path) -> io::Result<()> {
        let name = checked_component(name, "staged symlink")?;
        let target_bytes = target.as_os_str().as_bytes();
        let c_target = CString::new(target_bytes)
            .map_err(|_| invalid_input("staged symlink target contains NUL"))?;
        ensure_absent(self.as_file(), &name, "staged symlink")?;
        // SAFETY: descriptors and name are valid; symlinkat does not follow.
        if unsafe { libc::symlinkat(c_target.as_ptr(), self.directory.as_raw_fd(), name.as_ptr()) }
            != 0
        {
            return Err(os_error("symlinkat"));
        }
        // Do not set timestamps by name: even a no-follow write can hit a
        // replacement regular file. Staging verifies the link text instead.
        Ok(())
    }

    #[must_use]
    pub fn identity(&self) -> DirIdentity {
        self.identity
    }

    #[must_use]
    pub fn as_file(&self) -> &File {
        &self.directory
    }

    pub(super) fn verify_same_mount(&self, other: &Self) -> io::Result<()> {
        require_same_mount(&self.directory, &other.directory)
    }

    pub(super) fn mkdir(&self, name: &OsStr) -> io::Result<()> {
        let name = checked_component(name, "staging directory")?;
        // SAFETY: a single component relative to the checked directory fd.
        if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(os_error("mkdirat"));
        }
        Ok(())
    }

    /// `None` is only for a name just created by successful mkdirat.
    pub(super) fn open_child(
        &self,
        name: &OsStr,
        expected: Option<DirIdentity>,
    ) -> io::Result<Self> {
        let component = checked_component(name, "staging directory")?;
        let directory = open_directory_at(&self.directory, &component, "open staging directory")?;
        let identity = directory_identity_from_stat(&stat_from_fd(&directory)?)?;
        if expected.is_some_and(|expected| identity != expected)
            || identity.volume != self.identity.volume
        {
            return Err(invalid_data("staging directory identity or volume changed"));
        }
        require_same_mount(&self.directory, &directory)?;
        #[cfg(target_os = "linux")]
        verify_named_mount(&self.directory, &component)?;
        verify_named_directory(&self.directory, &component, identity, "staging directory")?;
        Ok(Self {
            path: self.path.join(name),
            identity,
            directory,
        })
    }

    pub(super) fn rmdir(&self, name: &OsStr, expected: DirIdentity) -> io::Result<()> {
        let _entry = self.open_child(name, Some(expected))?;
        let name = checked_component(name, "staging directory")?;
        verify_named_directory(&self.directory, &name, expected, "staging directory")?;
        unlink_at(&self.directory, &name, libc::AT_REMOVEDIR)
    }

    /// Enumerate child names through this checked directory descriptor.
    pub(super) fn list_names(&self) -> io::Result<Vec<OsString>> {
        Ok(self
            .list_entries()?
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    }

    /// Enumerate raw names and the corresponding dirent inode numbers.
    pub(super) fn list_entries(&self) -> io::Result<Vec<(OsString, u128)>> {
        // dup shares the directory offset, which would hide entries on a second scan.
        let directory = open_directory_at(
            &self.directory,
            &CString::from(c"."),
            "open directory stream",
        )?;
        if directory_identity_from_stat(&stat_from_fd(&directory)?)? != self.identity {
            return Err(invalid_data("directory stream identity changed"));
        }
        require_same_mount(&self.directory, &directory)?;
        directory_entries(directory)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn case_sensitive(&self) -> bool {
        const PC_CASE_SENSITIVE: libc::c_int = 11; // Darwin sys/unistd.h
        // SAFETY: the descriptor is valid. An unknown result is not proof.
        unsafe { libc::fpathconf(self.directory.as_raw_fd(), PC_CASE_SENSITIVE) == 1 }
    }

    /// No-follow snapshot of one child relative to this descriptor.
    pub(super) fn child_snapshot(&self, name: &OsStr) -> io::Result<ChildSnapshot> {
        let name = checked_component(name, "child entry")?;
        child_snapshot_from_stat(&stat_at(&self.directory, &name)?, self.identity.volume)
    }

    pub(super) fn read_child_file(
        &self,
        name: &OsStr,
        expected: ChildSnapshot,
    ) -> io::Result<Vec<u8>> {
        let component = checked_component(name, "donor file")?;
        let mut file = open_regular_nofollow_at(&self.directory, &component, "read donor file")?;
        if child_snapshot_from_stat(&stat_from_fd(&file)?, self.identity.volume)? != expected {
            return Err(invalid_data("donor file changed before read"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if child_snapshot_from_stat(&stat_from_fd(&file)?, self.identity.volume)? != expected
            || self.child_snapshot(name)? != expected
        {
            return Err(invalid_data("donor file changed during read"));
        }
        Ok(bytes)
    }

    /// Read a symlink target through this descriptor without following it.
    pub(super) fn child_link_text(&self, name: &OsStr) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let name = checked_component(name, "symlink entry")?;
        let mut buffer = vec![0_u8; libc::PATH_MAX as usize];
        // SAFETY: the descriptor and name are valid; readlinkat does not follow
        // the final component and writes at most `buffer.len()` bytes.
        let read = unsafe {
            libc::readlinkat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if read < 0 {
            return Err(os_error("readlinkat"));
        }
        buffer.truncate(read as usize);
        Ok(PathBuf::from(OsString::from_vec(buffer)))
    }

    /// Recursively remove one child using checked descriptors only.
    ///
    /// Every descent opens the child with `O_DIRECTORY | O_NOFOLLOW`, verifies
    /// the same mount and local filesystem, and every removal is relative to a
    /// checked descriptor. Symlinks are unlinked, never followed; hard-linked
    /// files are unlinked, never rejected for their link count; a child on a
    /// different mount or an unexpected type is refused so the caller can
    /// report residue.
    pub(super) fn remove_tree_entry(&self, name: &OsStr) -> io::Result<()> {
        let name = checked_component(name, "prune entry")?;
        let snapshot = self.child_snapshot(OsStr::from_bytes(name.as_bytes()))?;
        match snapshot.kind {
            ChildKind::File => {
                let entry = open_regular_nofollow_at(&self.directory, &name, "prune file")?;
                require_same_mount(&self.directory, &entry)?;
                unlink_at(&self.directory, &name, 0)
            }
            ChildKind::Symlink => unlink_at(&self.directory, &name, 0),
            ChildKind::Directory => {
                let child = self.open_child(OsStr::from_bytes(name.as_bytes()), None)?;
                require_same_mount(&self.directory, &child.directory)?;
                for child_name in child.list_names()? {
                    child.remove_tree_entry(&child_name)?;
                }
                // Re-open by the original descriptor and verify the directory
                // identity and mount before the final rmdir.
                self.rmdir(OsStr::from_bytes(name.as_bytes()), child.identity())
            }
            ChildKind::Other => Err(invalid_data(
                "prune entry is not a regular file, directory, or symlink",
            )),
        }
    }

    pub(super) fn unlink_file(&self, name: &OsStr, expected: FileIdentity) -> io::Result<()> {
        let name = checked_component(name, "staging file")?;
        #[cfg(target_os = "macos")]
        let _entry = {
            let entry =
                open_regular_nofollow_at(&self.directory, &name, "open staged file for cleanup")?;
            require_same_mount(&self.directory, &entry)?;
            if !file_identity_from_stat(&stat_from_fd(&entry)?)?.same_snapshot(&expected) {
                return Err(invalid_data("staged file identity changed"));
            }
            entry
        };
        unlink_checked_file(&self.directory, &name, expected)
    }

    /// Atomically rename `staged_name` to `target_name` inside this one checked
    /// parent directory.
    ///
    /// Both names must be single relative components. The staged entry is
    /// verified to be a directory with `staged_identity` immediately before
    /// the native no-replace rename. After a successful rename this method
    /// performs no further filesystem access; the caller owns any post-commit
    /// verification.
    pub fn publish_sibling_no_replace(
        &self,
        staged_name: &OsStr,
        staged_identity: DirIdentity,
        target_name: &OsStr,
    ) -> io::Result<()> {
        let staged_name = checked_component(staged_name, "staged name")?;
        let target_name = checked_component(target_name, "target name")?;
        verify_named_directory(
            &self.directory,
            &staged_name,
            staged_identity,
            "staged name",
        )?;
        ensure_absent(&self.directory, &target_name, "publication target")?;
        // Revalidate immediately before the rename; the no-replace primitive
        // preserves a target that appears in the meantime.
        verify_named_directory(
            &self.directory,
            &staged_name,
            staged_identity,
            "staged name",
        )?;
        native_rename(&self.directory, &staged_name, &self.directory, &target_name)
    }
}

/// Native same-volume clone and no-replace publication backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeUnixBackend;

impl NativeUnixBackend {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Clone relative to the caller's expected *immediate* parent, never just
    /// an ancestor. Return the verified output identity.
    pub fn clone_no_copy_checked(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity> {
        let (parent_path, name) = split_parent(staged)?;
        let parent = CheckedParent::open_path(parent_path, staged_parent)?;
        let (source, source_stat, source_identity) = prepare_clone(donor, expected)?;
        if parent.identity().volume != source_identity.volume {
            return Err(unsupported("staged parent is not on the donor volume"));
        }
        ensure_absent(parent.as_file(), &name, "staged clone")?;
        clone_prepared_with_flags(
            donor,
            staged,
            &source,
            &source_stat,
            &source_identity,
            parent.as_file(),
            &name,
            0,
        )
    }
    /// Clone the whole-target tag with CLONE_ACL, preserving an extended ACL
    /// exactly as the old recursive tree clone did. Only the whole-target
    /// `CACHEDIR.TAG` may use this path; per-file/member/wrapper clones keep
    /// refusing donor ACLs.
    #[cfg(target_os = "macos")]
    pub fn clone_tag_no_copy_checked(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity> {
        let (parent_path, name) = split_parent(staged)?;
        let parent = CheckedParent::open_path(parent_path, staged_parent)?;
        let (source, source_stat, source_identity) = prepare_tag_clone(donor, expected)?;
        if parent.identity().volume != source_identity.volume {
            return Err(unsupported("staged parent is not on the donor volume"));
        }
        ensure_absent(parent.as_file(), &name, "staged clone")?;
        clone_prepared_with_flags(
            donor,
            staged,
            &source,
            &source_stat,
            &source_identity,
            parent.as_file(),
            &name,
            CLONE_ACL,
        )
    }

    /// Clone a whole directory tree into an absent child of a checked parent.
    ///
    /// macOS APFS `fclonefileat(..., CLONE_ACL)` clones the directory
    /// hierarchy as if each item were cloned individually: bytes, extended
    /// attributes, ACLs, symlinks, timestamps and the root `CACHEDIR.TAG` are
    /// preserved, and every object is a new inode. There is deliberately no
    /// byte-copy or path-based fallback; an unavailable descriptor clone or a
    /// source that is not a real directory is refused.
    #[cfg(target_os = "macos")]
    pub fn clone_tree_no_copy_checked(
        &self,
        donor: &Path,
        expected: DirIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<DirIdentity> {
        let (parent_path, name) = split_parent(staged)?;
        let parent = CheckedParent::open_path(parent_path, staged_parent)?;
        let source = open_directory_nofollow(donor, "donor tree")?;
        let source_stat = stat_from_fd(&source)?;
        let source_identity = directory_identity_from_stat(&source_stat)?;
        if source_identity != expected {
            return Err(invalid_data(
                "donor tree does not have the approved directory identity",
            ));
        }
        ensure_local_filesystem(&source, "donor tree")?;
        ensure_local_filesystem(parent.as_file(), "staged parent")?;
        if parent.identity().volume != source_identity.volume {
            return Err(unsupported("staged parent is not on the donor volume"));
        }
        self.clone_open_tree(&parent, &name, &source, source_identity, staged)
    }

    #[cfg(target_os = "macos")]
    fn clone_open_tree(
        &self,
        parent: &CheckedParent,
        name: &CString,
        source: &File,
        source_identity: DirIdentity,
        staged: &Path,
    ) -> io::Result<DirIdentity> {
        ensure_absent(parent.as_file(), name, "staged tree")?;
        // CLONE_ACL is the Darwin `sys/clonefile.h` flag (0x0004): copy the
        // source ACLs in addition to the destination directory's inherited
        // ACLs. Without it a donor ACL would be silently replaced by the
        // staging parent's inherited ACL, which is not a metadata-preserving
        // clone. libc does not expose the constant, so it is named here.
        // SAFETY: both descriptors are checked directories on the same local
        // volume and `name` is a validated single component relative to the
        // destination descriptor. fclonefileat clones the descriptor, it does
        // not follow a source path.
        let result = unsafe {
            libc::fclonefileat(
                source.as_raw_fd(),
                parent.as_file().as_raw_fd(),
                name.as_ptr(),
                CLONE_ACL,
            )
        };
        if result != 0 {
            return Err(map_clone_error(
                io::Error::last_os_error(),
                "fclonefileat",
                staged,
            ));
        }
        self.verify_cloned_tree(parent.as_file(), name, source, source_identity)
    }

    /// Verify a just-created directory clone and return its identity.
    #[cfg(target_os = "macos")]
    fn verify_cloned_tree(
        &self,
        parent: &File,
        name: &CString,
        source: &File,
        source_identity: DirIdentity,
    ) -> io::Result<DirIdentity> {
        let cloned = open_directory_at(parent, name, "cloned tree")?;
        require_same_mount(parent, &cloned)?;
        let cloned_identity = directory_identity_from_stat(&stat_from_fd(&cloned)?)?;
        if cloned_identity.volume != source_identity.volume
            || cloned_identity.file_id == source_identity.file_id
        {
            return Err(invalid_data(
                "native directory clone did not create a new directory on the donor volume",
            ));
        }
        // The clone must never mutate the donor root.
        let source_now = directory_identity_from_stat(&stat_from_fd(source)?)?;
        if source_now != source_identity {
            return Err(invalid_data("donor tree changed during directory clone"));
        }
        Ok(cloned_identity)
    }

    /// Publish a staged directory to `target` with a native no-replace rename.
    ///
    /// See [`StagingBackend::publish_no_replace`] for the full contract.
    pub fn publish_no_replace(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
    ) -> io::Result<()> {
        publish_no_replace_impl(staged, staged_identity, target)
    }

    /// Publish a staged directory using the caller's expected destination
    /// parent identity and exactly one parent descriptor for the sibling
    /// rename.
    ///
    /// This is the native primitive the staging seam must call once it can pass
    /// the planned [`DirIdentity`]. It refuses to derive parent authority from
    /// a fresh pathname lookup: `destination_parent` is compared with the
    /// opened parent before the rename, and both sibling names are resolved
    /// relative to that one descriptor.
    pub fn publish_no_replace_checked(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
        destination_parent: DirIdentity,
    ) -> io::Result<()> {
        publish_no_replace_checked_impl(staged, staged_identity, target, destination_parent)
    }

    /// Publish a staged tree whose private parent differs from the recipient
    /// parent, binding both parents to opened descriptors.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_tree_no_replace_checked(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        staged_parent: &Path,
        staged_parent_identity: DirIdentity,
        target: &Path,
        target_parent: &Path,
        target_parent_identity: DirIdentity,
    ) -> io::Result<()> {
        publish_tree_no_replace_impl(
            staged,
            staged_identity,
            staged_parent,
            staged_parent_identity,
            target,
            target_parent,
            target_parent_identity,
        )
    }
}

impl StagingBackend for NativeUnixBackend {
    fn clone_no_copy(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity> {
        #[cfg(test)]
        run_clone_hook(&BEFORE_STAGING_CLONE, staged);
        let result = self.clone_no_copy_checked(donor, expected, staged, staged_parent)?;
        #[cfg(test)]
        run_clone_hook(&AFTER_STAGING_CLONE, staged);
        Ok(result)
    }

    #[cfg(target_os = "macos")]
    fn clone_tree_no_copy(
        &self,
        donor: &Path,
        expected: DirIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<DirIdentity> {
        self.clone_tree_no_copy_checked(donor, expected, staged, staged_parent)
    }

    #[cfg(target_os = "macos")]
    fn clone_tag_no_copy(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity> {
        self.clone_tag_no_copy_checked(donor, expected, staged, staged_parent)
    }

    #[cfg(target_os = "macos")]
    fn clone_debug_child_no_copy(
        &self,
        donor: &CheckedParent,
        staged: &CheckedParent,
        name: &OsStr,
        file_id: u128,
    ) -> io::Result<()> {
        donor.verify_same_mount(staged)?;
        let before = donor.child_snapshot(name)?;
        if before.file_id != file_id {
            return Err(invalid_data("enumerated debug entry identity changed"));
        }
        let component = checked_component(name, "debug entry")?;
        let staged_path = staged.path().join(name);
        match before.kind {
            ChildKind::Directory => {
                let identity = DirIdentity {
                    volume: before.volume,
                    file_id,
                };
                let source = donor.open_child(name, Some(identity))?;
                if source.self_snapshot()? != before {
                    return Err(invalid_data("donor debug directory changed before clone"));
                }
                self.clone_open_tree(staged, &component, source.as_file(), identity, &staged_path)?;
            }
            ChildKind::File => {
                let source =
                    open_regular_nofollow_at(donor.as_file(), &component, "donor debug file")?;
                require_same_mount(donor.as_file(), &source)?;
                let stat = stat_from_fd(&source)?;
                if child_snapshot_from_stat(&stat, before.volume)? != before {
                    return Err(invalid_data("donor debug file changed before clone"));
                }
                let identity = file_identity_from_stat(&stat)?;
                let acl = extended_acl_bytes(&source)?;
                ensure_absent(staged.as_file(), &component, "staged debug file")?;
                let cloned = clone_open_file(
                    &staged_path,
                    &source,
                    staged.as_file(),
                    &component,
                    CLONE_ACL,
                )?;
                checked_staged_clone(staged.as_file(), &component, &cloned, &stat, &identity)?;
                if extended_acl_bytes(&cloned)? != acl
                    || extended_acl_bytes(&source)? != acl
                    || child_snapshot_from_stat(&stat_from_fd(&source)?, before.volume)? != before
                {
                    return Err(invalid_data(
                        "debug file or extended ACL changed during clone",
                    ));
                }
            }
            _ => return Err(invalid_data("unexpected donor debug entry type")),
        }
        Ok(())
    }

    fn publish_no_replace(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
    ) -> io::Result<()> {
        publish_no_replace_impl(staged, staged_identity, target)
    }

    fn publish_no_replace_anchored(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
        target_parent: &Path,
        target_parent_identity: DirIdentity,
    ) -> io::Result<()> {
        publish_no_replace_anchored_impl(
            staged,
            staged_identity,
            target,
            target_parent,
            target_parent_identity,
        )
    }

    fn publish_tree_no_replace(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        staged_parent: &Path,
        staged_parent_identity: DirIdentity,
        target: &Path,
        target_parent: &Path,
        target_parent_identity: DirIdentity,
    ) -> io::Result<()> {
        self.publish_tree_no_replace_checked(
            staged,
            staged_identity,
            staged_parent,
            staged_parent_identity,
            target,
            target_parent,
            target_parent_identity,
        )
    }
}

fn unsupported(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn os_error(context: &str) -> io::Error {
    let source = io::Error::last_os_error();
    io::Error::new(source.kind(), format!("{context}: {source}"))
}

// Test-only observation points. They let the fixture simulate a concurrent
// actor at the exact instant the production code must treat as committed
// (after the native rename) or as still unverified (after FICLONE). They are
// deliberately absent from non-test builds so no fallible work can be injected
// into the production path.
#[cfg(test)]
thread_local! {
    static AFTER_NATIVE_RENAME: CloneHook = const { std::cell::RefCell::new(None) };
    static BEFORE_STAGING_CLONE: CloneHook = const { std::cell::RefCell::new(None) };
    static AFTER_STAGING_CLONE: CloneHook = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
type CloneHook = std::cell::RefCell<Option<Box<dyn FnOnce(&Path)>>>;

#[cfg(test)]
fn run_clone_hook(slot: &'static std::thread::LocalKey<CloneHook>, path: &Path) {
    if let Some(hook) = slot.with(|slot| slot.borrow_mut().take()) {
        hook(path);
    }
}

#[cfg(test)]
fn set_after_native_rename_hook(hook: impl FnOnce(&Path) + 'static) {
    AFTER_NATIVE_RENAME.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_after_native_rename_hook(target: &Path) {
    AFTER_NATIVE_RENAME.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(target);
        }
    });
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static AFTER_FICLONE: std::cell::RefCell<Option<Box<dyn FnOnce(&Path)>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn set_after_ficlone_hook(hook: impl FnOnce(&Path) + 'static) {
    AFTER_FICLONE.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, target_os = "linux"))]
fn run_after_ficlone_hook(staged: &Path) {
    AFTER_FICLONE.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(staged);
        }
    });
}

fn path_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid_input(format!("path contains a NUL byte: {path:?}")))
}

fn checked_component(name: &OsStr, role: &str) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(invalid_input(format!(
            "{role} is not a single safe path component: {name:?}"
        )));
    }
    CString::new(bytes).map_err(|_| invalid_input(format!("{role} contains a NUL byte: {name:?}")))
}

fn split_parent(path: &Path) -> io::Result<(&Path, CString)> {
    if !path.is_absolute() {
        return Err(invalid_input(format!("path is not absolute: {path:?}")));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| invalid_input(format!("path has no parent directory: {path:?}")))?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid_input(format!("path has no final component: {path:?}")))?;
    let name = checked_component(name, "final path component")?;
    Ok((parent, name))
}

fn stat_from_fd(file: &File) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is valid for `file` and `stat` points to writable
    // memory for the duration of the call.
    if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(os_error("fstat"));
    }
    // SAFETY: fstat succeeded and initialized the structure.
    Ok(unsafe { stat.assume_init() })
}

fn stat_at(parent: &File, name: &CString) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated and relative to the valid parent
    // descriptor; AT_SYMLINK_NOFOLLOW keeps the final component unfollowed.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(os_error("fstatat"));
    }
    // SAFETY: fstatat succeeded and initialized the structure.
    Ok(unsafe { stat.assume_init() })
}

fn verify_named_directory(
    parent: &File,
    name: &CString,
    expected: DirIdentity,
    role: &str,
) -> io::Result<()> {
    let stat = stat_at(parent, name)?;
    if directory_identity_from_stat(&stat)? != expected {
        return Err(invalid_data(format!(
            "{role} does not have the supplied directory identity"
        )));
    }
    Ok(())
}

fn ensure_absent(parent: &File, name: &CString, role: &str) -> io::Result<()> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: as in `stat_at`; the buffer may remain uninitialized on failure.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(io::Error::new(
            error.kind(),
            format!("inspect {role}: {error}"),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{role} already exists"),
    ))
}

fn open_regular_nofollow(path: &Path, role: &str) -> io::Result<File> {
    // Anchor the leaf to an identity-checked parent descriptor rather than
    // resolving the whole path again.
    let (parent_path, name) = split_parent(path)?;
    let parent = open_directory_nofollow(parent_path, role)?;
    open_regular_nofollow_at(&parent, &name, role)
}

fn open_directory_nofollow(path: &Path, role: &str) -> io::Result<File> {
    let before = fs::symlink_metadata(path).map_err(|error| {
        io::Error::new(error.kind(), format!("inspect {role} {path:?}: {error}"))
    })?;
    if before.file_type().is_symlink() {
        return Err(invalid_data(format!("{role} is a symlink: {path:?}")));
    }
    if !before.is_dir() {
        return Err(invalid_data(format!("{role} is not a directory: {path:?}")));
    }
    let path = path_cstring(path)?;
    // SAFETY: the path is NUL-terminated; O_DIRECTORY requires a directory and
    // O_NOFOLLOW refuses a final symlink.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("open {role}: {error}"),
        ));
    }
    // SAFETY: the descriptor was just returned by open and is uniquely owned.
    let file = unsafe { File::from_raw_fd(fd) };
    let after = stat_from_fd(&file)?;
    if before.dev() != stat_device(&after) || before.ino() != stat_inode_u64(&after) {
        return Err(invalid_data(format!(
            "{role} changed while it was being opened: {path:?}"
        )));
    }
    if !stat_is_directory(&after) {
        return Err(invalid_data(format!("{role} is not a directory")));
    }
    Ok(file)
}

fn stat_device(stat: &libc::stat) -> u64 {
    stat.st_dev as u64
}

fn stat_inode_u64(stat: &libc::stat) -> u64 {
    stat.st_ino
}

fn stat_inode(stat: &libc::stat) -> u128 {
    u128::from(stat_inode_u64(stat))
}

fn stat_is_regular(stat: &libc::stat) -> bool {
    stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFREG as u32
}

fn stat_is_directory(stat: &libc::stat) -> bool {
    stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFDIR as u32
}

fn stat_is_symlink(stat: &libc::stat) -> bool {
    stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFLNK as u32
}

#[cfg(target_os = "macos")]
unsafe fn clear_errno() {
    // SAFETY: `__error` returns the thread-local errno pointer on Darwin.
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(target_os = "linux")]
unsafe fn clear_errno() {
    // SAFETY: `__errno_location` returns the thread-local errno pointer on Linux.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

fn directory_entries(directory: File) -> io::Result<Vec<(OsString, u128)>> {
    use std::os::unix::ffi::OsStringExt;
    // SAFETY: the owned directory fd is valid and fdopendir takes it on success.
    let stream = unsafe { libc::fdopendir(directory.as_raw_fd()) };
    if stream.is_null() {
        return Err(os_error("fdopendir staging directory"));
    }
    let _ = directory.into_raw_fd();
    let mut names = Vec::new();
    loop {
        // SAFETY: readdir uses the valid directory stream; errno is cleared so
        // a null result can be distinguished from an enumeration error.
        unsafe {
            clear_errno();
        }
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().unwrap_or(0) != 0 {
                unsafe {
                    libc::closedir(stream);
                }
                return Err(error);
            }
            break;
        }
        // SAFETY: `entry` is initialized for the duration of this iteration.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let inode = unsafe { (*entry).d_ino };
        names.push((OsString::from_vec(bytes.to_vec()), u128::from(inode)));
    }
    unsafe {
        libc::closedir(stream);
    }
    names.sort();
    Ok(names)
}

fn permission_bits(stat: &libc::stat) -> u32 {
    stat.st_mode as u32 & 0o7777
}

fn child_snapshot_from_stat(stat: &libc::stat, volume: u64) -> io::Result<ChildSnapshot> {
    let kind = if stat_is_symlink(stat) {
        ChildKind::Symlink
    } else if stat_is_directory(stat) {
        ChildKind::Directory
    } else if stat_is_regular(stat) {
        ChildKind::File
    } else {
        ChildKind::Other
    };
    if stat_device(stat) != volume {
        return Err(unsupported(
            "child entry is not on the checked parent's volume",
        ));
    }
    let size =
        u64::try_from(stat.st_size).map_err(|_| invalid_data("child entry has a negative size"))?;
    Ok(ChildSnapshot {
        kind,
        volume,
        file_id: stat_inode(stat),
        size,
        mtime_ns: stat_mtime_ns(stat),
        ctime_ns: i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec),
        hard_links: stat.st_nlink as u64,
        mode: permission_bits(stat),
        uid: stat.st_uid,
        gid: stat.st_gid,
    })
}

fn stat_mtime_ns(stat: &libc::stat) -> i128 {
    i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec)
}

fn file_identity_from_stat(stat: &libc::stat) -> io::Result<FileIdentity> {
    if !stat_is_regular(stat) {
        return Err(invalid_data("native clone source is not a regular file"));
    }
    let size = u64::try_from(stat.st_size)
        .map_err(|_| invalid_data("native clone source has a negative size"))?;
    Ok(FileIdentity {
        volume: stat_device(stat),
        file_id: stat_inode(stat),
        size,
        mtime_ns: stat_mtime_ns(stat),
        hard_links: stat.st_nlink as u64,
    })
}

fn file_identity_from_metadata(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        volume: metadata.dev(),
        file_id: u128::from(metadata.ino()),
        size: metadata.len(),
        mtime_ns: metadata
            .modified()
            .map(system_time_nanos)
            .unwrap_or(i128::MAX),
        hard_links: metadata.nlink(),
    }
}

fn system_time_nanos(time: std::time::SystemTime) -> i128 {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

fn directory_identity_from_stat(stat: &libc::stat) -> io::Result<DirIdentity> {
    if !stat_is_directory(stat) {
        return Err(invalid_data("expected a directory identity"));
    }
    Ok(DirIdentity {
        volume: stat_device(stat),
        file_id: stat_inode(stat),
    })
}

/// Refuse donor metadata that the native clone would silently drop.
///
/// macOS `fclonefileat(..., 0)` inherits the destination directory's ACLs
/// instead of the source's; a donor extended ACL is therefore not preserved.
/// Linux FICLONE shares data extents only, so every extended attribute, POSIX
/// ACL, and file flag would be lost. Both backends fail closed rather than
/// claiming a metadata-preserving clone they cannot provide.
#[cfg(target_os = "macos")]
const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
    fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, acl_type: libc::c_int)
    -> libc::c_int;
    fn acl_size(acl: *mut libc::c_void) -> libc::ssize_t;
    fn acl_copy_ext(
        buf: *mut libc::c_void,
        acl: *mut libc::c_void,
        size: libc::ssize_t,
    ) -> libc::ssize_t;
    fn acl_free(object: *mut libc::c_void) -> libc::c_int;
}

#[cfg(target_os = "macos")]
struct ExtendedAcl(*mut libc::c_void);

#[cfg(target_os = "macos")]
impl ExtendedAcl {
    fn read(file: &File) -> io::Result<Option<Self>> {
        // SAFETY: the descriptor is valid and the ACL type is Darwin's extended type.
        let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
        if !acl.is_null() {
            return Ok(Some(Self(acl)));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        Err(io::Error::other(format!(
            "cannot inspect extended ACL: {error}"
        )))
    }
}

#[cfg(target_os = "macos")]
impl Drop for ExtendedAcl {
    fn drop(&mut self) {
        // SAFETY: the ACL came from acl_get_fd_np and is uniquely owned.
        unsafe { acl_free(self.0) };
    }
}

#[cfg(target_os = "macos")]
fn extended_acl_bytes(file: &File) -> io::Result<Vec<u32>> {
    let Some(acl) = ExtendedAcl::read(file)? else {
        return Ok(Vec::new());
    };
    // SAFETY: the ACL is live, and the size returned is the required buffer size.
    let size = unsafe { acl_size(acl.0) };
    if size <= 0 {
        return Err(os_error("size extended ACL"));
    }
    // The external ACL format writes aligned 32-bit fields.
    let mut bytes = vec![0_u32; (size as usize).div_ceil(4)];
    if unsafe { acl_copy_ext(bytes.as_mut_ptr().cast(), acl.0, size) } != size {
        return Err(os_error("serialize extended ACL"));
    }
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn ensure_donor_metadata_supported(source: &File) -> io::Result<()> {
    if ExtendedAcl::read(source)?.is_none() {
        return Ok(());
    }
    Err(unsupported(
        "donor has an extended ACL that fclonefileat without CLONE_ACL would drop",
    ))
}

#[cfg(target_os = "linux")]
fn ensure_donor_metadata_supported(source: &File) -> io::Result<()> {
    ensure_xattrs_absent(source, "donor")?;
    ensure_donor_flags_absent(source)
}

/// Linux FICLONE does not preserve extended attributes or POSIX ACLs.
#[cfg(target_os = "linux")]
fn ensure_xattrs_absent(file: &File, role: &str) -> io::Result<()> {
    // SAFETY: the descriptor is valid; a null list pointer with size zero asks
    // the kernel for the required buffer size only.
    let size = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if size > 0 {
        return Err(unsupported(format!(
            "{role} has extended attributes or POSIX ACLs incompatible with FICLONE"
        )));
    }
    if size == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // A filesystem that does not implement extended attributes has none to
        // lose; the check positively determines there is nothing to preserve.
        Some(code) if code == libc::ENOTSUP => Ok(()),
        _ => Err(io::Error::new(
            error.kind(),
            format!("cannot inspect {role} extended attributes: {error}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn ensure_acl_absent(file: &File, name: &std::ffi::CStr, role: &str) -> io::Result<()> {
    // SAFETY: a valid descriptor and a NUL-terminated xattr name.
    let size = unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if size >= 0 {
        return Err(unsupported(format!("{role} has a POSIX ACL")));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENODATA | libc::ENOTSUP) => Ok(()),
        _ => Err(io::Error::new(
            error.kind(),
            format!("cannot inspect {role} ACL: {error}"),
        )),
    }
}

/// Linux FICLONE does not preserve `FS_IOC_GETFLAGS` metadata.
#[cfg(target_os = "linux")]
fn ensure_donor_flags_absent(source: &File) -> io::Result<()> {
    // The Linux FS_IOC_GETFLAGS/SETFLAGS handlers consume and produce an
    // `int`, even though the 64-bit ioctl number encodes a `long`.
    let mut flags = 0 as libc::c_int;
    // SAFETY: the descriptor is valid and `flags` is writable for the ioctl.
    let result = unsafe {
        libc::ioctl(
            source.as_raw_fd(),
            libc::FS_IOC_GETFLAGS,
            &mut flags as *mut libc::c_int,
        )
    };
    if result == 0 {
        if flags != 0 {
            return Err(unsupported(format!(
                "donor has Linux file flags {flags:#x} that FICLONE would not preserve"
            )));
        }
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // The filesystem does not expose file flags: there is no flag state to
        // preserve. Every other failure is uninspectable and fails closed.
        Some(code) if code == libc::ENOTTY || code == libc::ENOTSUP || code == libc::EINVAL => {
            Ok(())
        }
        _ => Err(io::Error::new(
            error.kind(),
            format!("cannot inspect donor file flags: {error}"),
        )),
    }
}

fn checked_source(
    path: &Path,
    expected: &FileIdentity,
) -> io::Result<(File, libc::stat, FileIdentity)> {
    let file = open_regular_nofollow(path, "donor")?;
    let stat = stat_from_fd(&file)?;
    let identity = file_identity_from_stat(&stat)?;
    if !identity.same_snapshot(expected) {
        return Err(invalid_data(format!(
            "donor {path:?} no longer matches the approved source identity"
        )));
    }
    ensure_donor_metadata_supported(&file)?;
    Ok((file, stat, identity))
}

fn open_directory_at(parent: &File, name: &CString, role: &str) -> io::Result<File> {
    // SAFETY: `name` is NUL-terminated and relative to the valid parent
    // descriptor; O_DIRECTORY requires a directory and O_NOFOLLOW refuses a
    // substituted final symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(os_error(role));
    }
    // SAFETY: the descriptor was just returned by openat and is uniquely owned.
    let file = unsafe { File::from_raw_fd(fd) };
    if !stat_is_directory(&stat_from_fd(&file)?) {
        return Err(invalid_data(format!("{role} is not a directory")));
    }
    Ok(file)
}

fn checked_staged_clone(
    parent: &File,
    name: &CString,
    cloned: &File,
    source_stat: &libc::stat,
    source_identity: &FileIdentity,
) -> io::Result<FileIdentity> {
    let cloned_stat = stat_from_fd(cloned)?;
    let identity = file_identity_from_stat(&cloned_stat)?;
    let named = file_identity_from_stat(&stat_at(parent, name)?)?;
    if !identity.same_snapshot(&named) {
        return Err(invalid_data(
            "cloned name no longer refers to the exact opened clone inode",
        ));
    }
    if identity.volume != source_identity.volume {
        return Err(unsupported("cloned file is not on the donor volume"));
    }
    if identity.file_id == source_identity.file_id {
        return Err(invalid_data(
            "native clone shares the donor's file identity",
        ));
    }
    if identity.hard_links != 1 {
        return Err(invalid_data(
            "native clone is hard-linked, not newly created",
        ));
    }
    if identity.size != source_identity.size {
        return Err(invalid_data("native clone size does not match the donor"));
    }
    if identity.mtime_ns != source_identity.mtime_ns {
        return Err(invalid_data(
            "native clone modification time does not match the donor",
        ));
    }
    if permission_bits(&cloned_stat) != permission_bits(source_stat) {
        return Err(invalid_data(
            "native clone permission bits do not match the donor",
        ));
    }
    if cloned_stat.st_uid != source_stat.st_uid || cloned_stat.st_gid != source_stat.st_gid {
        return Err(invalid_data(
            "native clone owner or group does not match the donor",
        ));
    }
    #[cfg(target_os = "linux")]
    if cloned_stat.st_atime != source_stat.st_atime
        || cloned_stat.st_atime_nsec != source_stat.st_atime_nsec
    {
        return Err(invalid_data(
            "native clone access time does not match the donor",
        ));
    }
    Ok(identity)
}

fn open_regular_nofollow_at(parent: &File, name: &CString, role: &str) -> io::Result<File> {
    // SAFETY: `name` is NUL-terminated and relative to the valid parent
    // descriptor; O_NOFOLLOW refuses a substituted final symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(os_error(role));
    }
    // SAFETY: the descriptor was just returned by openat and is uniquely owned.
    let file = unsafe { File::from_raw_fd(fd) };
    if !stat_is_regular(&stat_from_fd(&file)?) {
        return Err(invalid_data(format!("{role} is not a regular file")));
    }
    Ok(file)
}

fn revalidate_source(
    source: &File,
    source_path: &Path,
    source_identity: &FileIdentity,
    allow_acl: bool,
) -> io::Result<()> {
    let current = file_identity_from_stat(&stat_from_fd(source)?)?;
    if !current.same_snapshot(source_identity) {
        return Err(invalid_data(
            "donor changed while the native clone was running",
        ));
    }
    // ACLs, extended attributes, and file flags can change without changing
    // the approved size/mtime snapshot. Recheck them so a donor that gains
    // metadata the clone omitted fails instead of reporting success. The
    // whole-target tag uses CLONE_ACL, so its source ACL is intentionally
    // preserved rather than refused.
    if !allow_acl {
        ensure_donor_metadata_supported(source)?;
    }
    let path_now = fs::symlink_metadata(source_path)
        .map_err(|error| io::Error::new(error.kind(), format!("revalidate donor: {error}")))?;
    if path_now.file_type().is_symlink() || !path_now.is_file() {
        return Err(invalid_data(
            "donor path is no longer a regular, non-symlink file",
        ));
    }
    let path_identity = file_identity_from_metadata(&path_now);
    if !path_identity.same_snapshot(source_identity) {
        return Err(invalid_data(
            "donor path changed while the native clone was running",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn local_filesystem(file: &File, role: &str) -> io::Result<libc::statfs> {
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is valid and `fs` points to writable memory.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(os_error("fstatfs"));
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let fs = unsafe { fs.assume_init() };
    if fs.f_flags & libc::MNT_LOCAL as u32 == 0 {
        return Err(unsupported(format!(
            "{role} is on a network or otherwise non-local filesystem"
        )));
    }
    Ok(fs)
}

#[cfg(target_os = "macos")]
fn ensure_local_filesystem(file: &File, role: &str) -> io::Result<()> {
    local_filesystem(file, role).map(|_| ())
}

#[cfg(target_os = "macos")]
fn require_same_mount(parent: &File, entry: &File) -> io::Result<()> {
    fn mount(file: &File) -> io::Result<([i32; 2], [libc::c_char; libc::MAXPATHLEN as usize])> {
        let fs = local_filesystem(file, "staging entry")?;
        // SAFETY: Darwin fsid_t consists of exactly two 32-bit integers.
        Ok((
            unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(fs.f_fsid) },
            fs.f_mntonname,
        ))
    }
    if mount(parent)? != mount(entry)? {
        return Err(unsupported("staging entry crosses a mount boundary"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_id_at(parent: &File, name: &std::ffi::CStr) -> io::Result<u64> {
    const STATX_MNT_ID: libc::c_uint = 0x1000;
    let mut stat = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the fd and C string are valid and stat points to writable storage.
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    } != 0
    {
        return Err(os_error("statx staging mount"));
    }
    // SAFETY: statx succeeded and the struct was zero-initialized.
    let stat = unsafe { stat.assume_init() };
    if stat.stx_mask & STATX_MNT_ID == 0 {
        return Err(unsupported("staging mount identity is unavailable"));
    }
    Ok(stat.stx_mnt_id)
}

#[cfg(target_os = "linux")]
fn require_same_mount(parent: &File, entry: &File) -> io::Result<()> {
    if mount_id_at(parent, c"")? != mount_id_at(entry, c"")? {
        return Err(unsupported("staging entry crosses a mount boundary"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_named_mount(parent: &File, name: &CString) -> io::Result<()> {
    if mount_id_at(parent, c"")? != mount_id_at(parent, name)? {
        return Err(unsupported("staging entry crosses a mount boundary"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_local_filesystem(file: &File, role: &str) -> io::Result<()> {
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is valid and `fs` points to writable memory.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(os_error("fstatfs"));
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let fs = unsafe { fs.assume_init() };
    // Known network filesystem magic values. FICLONE has no portable network
    // semantics, so these are refused before the ioctl instead of relying on a
    // filesystem-specific error code. Values that libc does not name are
    // documented numerically.
    const NETWORK_MAGIC: &[i64] = &[
        libc::NFS_SUPER_MAGIC as i64,
        libc::SMB_SUPER_MAGIC as i64,
        libc::AFS_SUPER_MAGIC as i64,
        libc::CODA_SUPER_MAGIC as i64,
        libc::NCP_SUPER_MAGIC as i64,
        0xff53_4d42, // CIFS_MAGIC_NUMBER
        0xfe53_4d42, // SMB2_MAGIC_NUMBER
        0x0102_1997, // 9P_SUPER_MAGIC
    ];
    if NETWORK_MAGIC.contains(&i64::from(fs.f_type)) {
        return Err(unsupported(format!(
            "{role} is on a known network filesystem"
        )));
    }
    Ok(())
}

fn unsupported_errno(code: i32) -> bool {
    code == libc::ENOTSUP
        || code == libc::EOPNOTSUPP
        || code == libc::ENOSYS
        || code == libc::ENOTTY
        || code == libc::EXDEV
        || code == libc::EINVAL
}

fn map_clone_error(source: io::Error, operation: &str, staged: &Path) -> io::Error {
    match source.raw_os_error() {
        Some(code) if code == libc::EEXIST => io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{operation} refused an existing destination {staged:?}: {source}"),
        ),
        Some(code) if unsupported_errno(code) => unsupported(format!(
            "{operation} is unavailable for {staged:?} on this source/destination pair: {source}"
        )),
        _ => io::Error::new(
            source.kind(),
            format!("{operation} failed for {staged:?}: {source}"),
        ),
    }
}

fn map_rename_error(source: io::Error) -> io::Error {
    match source.raw_os_error() {
        Some(code) if code == libc::EEXIST => io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("native no-replace publish refused an existing target: {source}"),
        ),
        Some(code) if unsupported_errno(code) => unsupported(format!(
            "native no-replace publish is unavailable for this pair: {source}"
        )),
        _ => io::Error::new(
            source.kind(),
            format!("native no-replace publish failed: {source}"),
        ),
    }
}

fn prepare_clone(
    donor: &Path,
    expected: &FileIdentity,
) -> io::Result<(File, libc::stat, FileIdentity)> {
    let (source, source_stat, source_identity) = checked_source(donor, expected)?;
    ensure_local_filesystem(&source, "donor")?;
    Ok((source, source_stat, source_identity))
}
#[cfg(target_os = "macos")]
fn prepare_tag_clone(
    donor: &Path,
    expected: &FileIdentity,
) -> io::Result<(File, libc::stat, FileIdentity)> {
    let file = open_regular_nofollow(donor, "donor")?;
    let stat = stat_from_fd(&file)?;
    let identity = file_identity_from_stat(&stat)?;
    if !identity.same_snapshot(expected) {
        return Err(invalid_data(format!(
            "donor {donor:?} no longer matches the approved tag identity"
        )));
    }
    ensure_local_filesystem(&file, "donor")?;
    Ok((file, stat, identity))
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn clone_prepared_with_flags(
    donor: &Path,
    staged: &Path,
    source: &File,
    source_stat: &libc::stat,
    source_identity: &FileIdentity,
    parent: &File,
    name: &CString,
    flags: u32,
) -> io::Result<FileIdentity> {
    let cloned = clone_open_file(staged, source, parent, name, flags)?;
    let identity = checked_staged_clone(parent, name, &cloned, source_stat, source_identity)?;
    revalidate_source(source, donor, source_identity, flags & CLONE_ACL != 0)?;
    Ok(identity)
}

#[cfg(target_os = "macos")]
fn clone_open_file(
    staged: &Path,
    source: &File,
    parent: &File,
    name: &CString,
    flags: u32,
) -> io::Result<File> {
    // SAFETY: source descriptor is a checked regular file, parent is a checked
    // directory on the same local volume, and `name` is a validated single
    // component. `fclonefileat` clones the descriptor, not the pathname.
    let result =
        unsafe { libc::fclonefileat(source.as_raw_fd(), parent.as_raw_fd(), name.as_ptr(), flags) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("staged clone already exists: {error}"),
            ));
        }
        return Err(io::Error::new(
            error.kind(),
            format!("fclonefileat failed for {staged:?}: {error}"),
        ));
    }
    open_regular_nofollow_at(parent, name, "staged clone")
}

#[cfg(target_os = "linux")]
fn clone_prepared(
    donor: &Path,
    staged: &Path,
    source: &File,
    source_stat: &libc::stat,
    source_identity: &FileIdentity,
    parent: &File,
    name: &CString,
) -> io::Result<FileIdentity> {
    ensure_acl_absent(
        parent,
        c"system.posix_acl_default",
        "staged parent (default ACL)",
    )?;
    let destination = create_clone_at(parent, name)?;
    let result = (|| {
        // 0600 can mask inherited POSIX ACL entries; fchmod can unmask them.
        let access_acl = c"system.posix_acl_access";
        ensure_acl_absent(&destination, access_acl, "fresh clone")?;
        // SAFETY: both descriptors are valid; the destination is exclusively created.
        if unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == -1
        {
            return Err(map_clone_error(
                io::Error::last_os_error(),
                "FICLONE",
                staged,
            ));
        }
        #[cfg(test)]
        run_after_ficlone_hook(staged);
        ensure_acl_absent(&destination, access_acl, "cloned file before chmod")?;
        preserve_linux_metadata(&destination, source_stat)?;
        ensure_acl_absent(&destination, access_acl, "cloned file")?;
        ensure_xattrs_absent(&destination, "cloned file")?;
        revalidate_source(source, donor, source_identity, false)?;
        checked_staged_clone(parent, name, &destination, source_stat, source_identity)
    })();
    result.map_err(
        |error| match remove_created_entry(parent, name, &destination) {
            Ok(()) => error,
            Err(cleanup) => io::Error::new(
                error.kind(),
                format!("{error}; possible clone residue at {staged:?}: {cleanup}"),
            ),
        },
    )
}

#[cfg(target_os = "linux")]
fn create_clone_at(parent: &File, name: &CString) -> io::Result<File> {
    // SAFETY: `name` is NUL-terminated and relative to the checked parent;
    // O_CREAT | O_EXCL creates a new entry and O_NOFOLLOW refuses a symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("staged clone already exists: {error}"),
            ));
        }
        return Err(io::Error::new(
            error.kind(),
            format!("create staged clone: {error}"),
        ));
    }
    // SAFETY: the descriptor was just returned by openat and is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn preserve_linux_metadata(destination: &File, source: &libc::stat) -> io::Result<()> {
    let current = stat_from_fd(destination)?;
    if current.st_uid != source.st_uid || current.st_gid != source.st_gid {
        // SAFETY: the descriptor is valid and both ids come from the checked
        // source inode.
        if unsafe { libc::fchown(destination.as_raw_fd(), source.st_uid, source.st_gid) } != 0 {
            return Err(metadata_error(
                "fchown cloned file",
                io::Error::last_os_error(),
            ));
        }
    }
    // SAFETY: the descriptor is valid and the mode is the source permission
    // bits. fchown may have cleared set-id bits, so fchmod follows it.
    if unsafe {
        libc::fchmod(
            destination.as_raw_fd(),
            source.st_mode as libc::mode_t & 0o7777,
        )
    } != 0
    {
        return Err(metadata_error(
            "fchmod cloned file",
            io::Error::last_os_error(),
        ));
    }
    let times = [
        libc::timespec {
            tv_sec: source.st_atime,
            tv_nsec: source.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: source.st_mtime,
            tv_nsec: source.st_mtime_nsec,
        },
    ];
    // SAFETY: the descriptor is valid and `times` has the required
    // [atime, mtime] layout for the duration of the call.
    if unsafe { libc::futimens(destination.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err(metadata_error(
            "futimens cloned file",
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn metadata_error(context: &str, source: io::Error) -> io::Error {
    let raw = source.raw_os_error().unwrap_or(0);
    if raw == libc::EPERM
        || raw == libc::EACCES
        || raw == libc::ENOTSUP
        || raw == libc::EOPNOTSUPP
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

#[cfg(target_os = "linux")]
fn remove_created_entry(parent: &File, name: &CString, created: &File) -> io::Result<()> {
    require_same_mount(parent, created)?;
    let identity = file_identity_from_stat(&stat_from_fd(created)?)?;
    unlink_checked_file(parent, name, identity)
}

fn unlink_checked_file(parent: &File, name: &CString, expected: FileIdentity) -> io::Result<()> {
    let volume = stat_device(&stat_from_fd(parent)?);
    #[cfg(target_os = "linux")]
    verify_named_mount(parent, name)?;
    let actual = file_identity_from_stat(&stat_at(parent, name)?)?;
    if !actual.same_snapshot(&expected) || actual.hard_links != 1 || actual.volume != volume {
        return Err(invalid_data(
            "staged file identity, link count, or volume changed",
        ));
    }
    unlink_at(parent, name, 0)
}

fn unlink_at(parent: &File, name: &CString, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: the checked parent fd and single component are valid; callers
    // just verified the named entry. POSIX has no inode-conditional unlinkat.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(os_error("unlinkat"));
    }
    Ok(())
}

fn publish_no_replace_anchored_impl(
    staged: &Path,
    staged_identity: DirIdentity,
    target: &Path,
    target_parent: &Path,
    target_parent_identity: DirIdentity,
) -> io::Result<()> {
    let (_, staged_name) = split_parent(staged)?;
    let (target_parent_path, target_name) = split_parent(target)?;
    // The checked parent must be the directory that actually contains the
    // destination name; otherwise the rename would land somewhere other than
    // the path the common layer is about to verify.
    if target_parent_path != target_parent {
        return Err(invalid_input(format!(
            "target {target:?} is not a direct child of the checked parent {target_parent:?}"
        )));
    }

    let parent = CheckedParent::open(target_parent, target_parent_identity, "target parent")?;
    parent.publish_sibling_no_replace(
        OsStr::from_bytes(staged_name.as_bytes()),
        staged_identity,
        OsStr::from_bytes(target_name.as_bytes()),
    )?;
    #[cfg(test)]
    run_after_native_rename_hook(target);
    Ok(())
}

fn publish_no_replace_checked_impl(
    staged: &Path,
    staged_identity: DirIdentity,
    target: &Path,
    destination_parent: DirIdentity,
) -> io::Result<()> {
    let (staged_parent_path, _) = split_parent(staged)?;
    let (target_parent_path, _) = split_parent(target)?;
    if staged_parent_path != target_parent_path {
        return Err(invalid_input(format!(
            "staged {staged:?} and target {target:?} are not siblings in one parent"
        )));
    }

    publish_no_replace_anchored_impl(
        staged,
        staged_identity,
        target,
        staged_parent_path,
        destination_parent,
    )
}

/// Publish a clone from its private staging parent into the recipient parent.
///
/// Both parent directories are opened with `O_DIRECTORY | O_NOFOLLOW`, checked
/// against the caller's planned identities, and verified to be on the same
/// mount before the native no-replace rename. The names are resolved only
/// relative to those descriptors.
fn publish_tree_no_replace_impl(
    staged: &Path,
    staged_identity: DirIdentity,
    staged_parent: &Path,
    staged_parent_identity: DirIdentity,
    target: &Path,
    target_parent: &Path,
    target_parent_identity: DirIdentity,
) -> io::Result<()> {
    let (computed_staged_parent, staged_name) = split_parent(staged)?;
    if computed_staged_parent != staged_parent {
        return Err(invalid_input(format!(
            "staged {staged:?} is not a direct child of {staged_parent:?}"
        )));
    }
    let (computed_target_parent, target_name) = split_parent(target)?;
    if computed_target_parent != target_parent {
        return Err(invalid_input(format!(
            "target {target:?} is not a direct child of {target_parent:?}"
        )));
    }
    let staged_parent =
        CheckedParent::open(staged_parent, staged_parent_identity, "staged parent")?;
    let target_parent =
        CheckedParent::open(target_parent, target_parent_identity, "target parent")?;
    require_same_mount(staged_parent.as_file(), target_parent.as_file())?;
    verify_named_directory(
        staged_parent.as_file(),
        &staged_name,
        staged_identity,
        "staged name",
    )?;
    ensure_absent(target_parent.as_file(), &target_name, "publication target")?;
    // Revalidate immediately before the rename; the no-replace primitive
    // preserves a target that appears in the meantime.
    verify_named_directory(
        staged_parent.as_file(),
        &staged_name,
        staged_identity,
        "staged name",
    )?;
    native_rename(
        staged_parent.as_file(),
        &staged_name,
        target_parent.as_file(),
        &target_name,
    )
}

fn publish_no_replace_impl(
    staged: &Path,
    staged_identity: DirIdentity,
    target: &Path,
) -> io::Result<()> {
    let (staged_parent_path, staged_name) = split_parent(staged)?;
    let (target_parent_path, target_name) = split_parent(target)?;

    let staged_root = open_directory_nofollow(staged, "staged root")?;
    let staged_stat = stat_from_fd(&staged_root)?;
    if directory_identity_from_stat(&staged_stat)? != staged_identity {
        return Err(invalid_data(
            "staged root does not have the supplied directory identity",
        ));
    }

    let staged_parent = open_directory_nofollow(staged_parent_path, "staged parent")?;
    let staged_parent_stat = stat_from_fd(&staged_parent)?;
    if stat_device(&staged_parent_stat) != staged_identity.volume {
        return Err(unsupported(
            "staged root and staged parent are on different volumes",
        ));
    }
    let named_staged = stat_at(&staged_parent, &staged_name)?;
    if directory_identity_from_stat(&named_staged)? != staged_identity {
        return Err(invalid_data(
            "staged name no longer refers to the supplied staged directory",
        ));
    }
    ensure_local_filesystem(&staged_root, "staged root")?;
    ensure_local_filesystem(&staged_parent, "staged parent")?;

    let target_parent = open_directory_nofollow(target_parent_path, "target parent")?;
    let target_parent_stat = stat_from_fd(&target_parent)?;
    if stat_device(&target_parent_stat) != staged_identity.volume {
        return Err(unsupported(
            "staged root and target parent are on different volumes",
        ));
    }
    ensure_local_filesystem(&target_parent, "target parent")?;
    ensure_absent(&target_parent, &target_name, "publication target")?;

    // Revalidate the staged directory and its name immediately before the
    // rename. The native primitive is no-replace, so a target that appeared in
    // the meantime is preserved rather than overwritten.
    let staged_now = stat_from_fd(&staged_root)?;
    if directory_identity_from_stat(&staged_now)? != staged_identity {
        return Err(invalid_data("staged root changed before publication"));
    }
    let named_now = stat_at(&staged_parent, &staged_name)?;
    if directory_identity_from_stat(&named_now)? != staged_identity {
        return Err(invalid_data("staged name changed before publication"));
    }

    native_rename(&staged_parent, &staged_name, &target_parent, &target_name)?;
    // The native primitive is the commit point. The common staging layer owns
    // the destination identity check and reports CommittedUnverified if that
    // check cannot complete; this backend must not resolve the target again
    // after the rename has succeeded.
    #[cfg(test)]
    run_after_native_rename_hook(target);
    Ok(())
}

#[cfg(target_os = "macos")]
fn native_rename(
    staged_parent: &File,
    staged_name: &CString,
    target_parent: &File,
    target_name: &CString,
) -> io::Result<()> {
    // SAFETY: both descriptors are checked directories and both names are
    // validated relative components. RENAME_EXCL makes the operation fail with
    // EEXIST instead of replacing an existing target.
    let result = unsafe {
        libc::renameatx_np(
            staged_parent.as_raw_fd(),
            staged_name.as_ptr(),
            target_parent.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        return Ok(());
    }
    Err(map_rename_error(io::Error::last_os_error()))
}

#[cfg(target_os = "linux")]
fn native_rename(
    staged_parent: &File,
    staged_name: &CString,
    target_parent: &File,
    target_name: &CString,
) -> io::Result<()> {
    // SAFETY: both descriptors are checked directories and both names are
    // validated relative components. The raw syscall avoids depending on a
    // recent glibc wrapper while still using the kernel's RENAME_NOREPLACE
    // semantics; there is intentionally no plain rename fallback.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            staged_parent.as_raw_fd(),
            staged_name.as_ptr(),
            target_parent.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != -1 {
        return Ok(());
    }
    Err(map_rename_error(io::Error::last_os_error()))
}

#[cfg(test)]
mod tests {
    use super::super::staging::StageError;
    use super::super::staging::{
        ApprovedArtifact, RefuseFutureMtimes, SeedPlan, SourceScope, directory_identity_of,
        identity_of, stage_seed,
    };
    use super::*;
    use std::fs::{FileTimes, OpenOptions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    impl NativeUnixBackend {
        fn clone_fixture(
            &self,
            donor: &Path,
            expected: &FileIdentity,
            staged: &Path,
        ) -> io::Result<FileIdentity> {
            let parent = directory_identity_of(staged.parent().unwrap()).unwrap();
            self.clone_no_copy_checked(donor, expected, staged, parent)
        }
    }

    fn test_time() -> SystemTime {
        UNIX_EPOCH + Duration::new(1_600_000_000, 123_456_789)
    }

    #[test]
    fn checked_directory_lists_twice_from_its_held_descriptor() {
        let fixture = Fixture::new("list-twice");
        let directory = fixture.path("directory");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("retained"), b"").unwrap();
        let parent = CheckedParent::open(
            &directory,
            directory_identity_of(&directory).unwrap(),
            "test directory",
        )
        .unwrap();
        let expected = [OsString::from("retained")];
        assert_eq!(parent.list_names().unwrap(), expected);
        fs::rename(&directory, fixture.path("moved")).unwrap();
        fs::create_dir(&directory).unwrap();
        assert_eq!(parent.list_names().unwrap(), expected);
    }

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            Self::under(std::env::temp_dir(), label)
        }

        fn under(base: impl AsRef<Path>, label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let root = base.as_ref().join(format!(
                "ferun-native-unix-{label}-{}-{sequence}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_approved(path: &Path, contents: &[u8], mode: u32) -> (FileIdentity, fs::Metadata) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(
            FileTimes::new()
                .set_accessed(test_time())
                .set_modified(test_time()),
        )
        .unwrap();
        let metadata = fs::metadata(path).unwrap();
        (identity_of(path).unwrap(), metadata)
    }

    fn assert_clone_metadata(
        staged: &Path,
        expected: &FileIdentity,
        source: &fs::Metadata,
    ) -> fs::Metadata {
        let staged_identity = identity_of(staged).unwrap();
        assert_eq!(staged_identity.volume, expected.volume);
        assert_ne!(
            staged_identity.file_id, expected.file_id,
            "native clone must be a new inode, not a hard link"
        );
        assert_eq!(staged_identity.hard_links, 1);
        assert_eq!(staged_identity.size, expected.size);
        assert_eq!(staged_identity.mtime_ns, expected.mtime_ns);
        let metadata = fs::metadata(staged).unwrap();
        assert_eq!(metadata.uid(), source.uid());
        assert_eq!(metadata.gid(), source.gid());
        assert_eq!(
            metadata.permissions().mode() & 0o7777,
            source.permissions().mode() & 0o7777
        );
        assert_eq!(metadata.atime(), source.atime());
        assert_eq!(metadata.atime_nsec(), source.atime_nsec());
        metadata
    }

    #[test]
    fn clones_the_actual_volume_without_copy_or_hard_link() {
        let fixture = Fixture::new("clone");
        let donor = fixture.path("donor.bin");
        let contents = b"native-clone-source-bytes";
        let (expected, source_metadata) = write_approved(&donor, contents, 0o640);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone.bin");

        let backend = NativeUnixBackend::new();
        let result = backend.clone_fixture(&donor, &expected, &staged);
        #[cfg(target_os = "linux")]
        if let Err(error) = &result {
            if error.kind() == io::ErrorKind::Unsupported {
                eprintln!(
                    "native clone test skipped: the Linux test volume genuinely \
                     does not support FICLONE ({error})"
                );
                return;
            }
        }
        assert_eq!(result.unwrap(), identity_of(&staged).unwrap());

        assert_eq!(identity_of(&donor).unwrap(), expected);
        // Check atime before reading the clone: a read advances atime on
        // filesystems that maintain it.
        assert_clone_metadata(&staged, &expected, &source_metadata);
        assert_eq!(fs::read(&staged).unwrap(), contents);
    }

    #[test]
    fn stages_and_publishes_the_approved_tree_with_native_primitives() {
        let fixture = Fixture::new("stage");
        let source = fixture.path("source");
        let out = fixture.path("out");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&out).unwrap();

        let mut artifacts = Vec::new();
        let mut expected = Vec::new();
        for relative in ["deps/libx.rlib", "fingerprint/libx/hash"] {
            let path = source.join(relative);
            let (identity, metadata) =
                write_approved(&path, format!("bytes:{relative}").as_bytes(), 0o644);
            artifacts.push(ApprovedArtifact::new(relative, identity));
            expected.push((relative.to_owned(), identity, metadata));
        }
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            out.join("target"),
            artifacts,
        )
        .unwrap();

        let result = stage_seed(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes);
        #[cfg(target_os = "linux")]
        if let Err(StageError::Clone { source, .. }) = &result {
            if source.kind() == io::ErrorKind::Unsupported {
                eprintln!(
                    "native staging test skipped: the Linux test volume genuinely \
                     does not support FICLONE ({source})"
                );
                return;
            }
        }
        let published = result.unwrap();
        assert_eq!(published.target, out.join("target"));

        for (relative, identity, metadata) in expected {
            let target = published.target.join(&relative);
            // Metadata first: reading the target advances atime on Linux.
            assert_clone_metadata(&target, &identity, &metadata);
            assert_eq!(
                fs::read(&target).unwrap(),
                format!("bytes:{relative}").as_bytes()
            );
        }
        let mut entries = fs::read_dir(&out)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        entries.sort();
        assert_eq!(entries, vec![std::ffi::OsString::from("target")]);
    }

    #[cfg(target_os = "macos")]
    fn nested_plan(fixture: &Fixture) -> SeedPlan {
        let (identity, _) = write_approved(&fixture.path("source/deps/artifact"), b"good", 0o644);
        SeedPlan::new(
            SourceScope::attest(fixture.path("source")).unwrap(),
            fixture.path("target"),
            vec![ApprovedArtifact::new("deps/artifact", identity)],
        )
        .unwrap()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn staging_refuses_a_swap_of_the_immediate_clone_parent() {
        let fixture = Fixture::new("staged-parent-swap");
        let plan = nested_plan(&fixture);
        let replacement = fixture.path("staged-parent-swap-result");
        let seen = replacement.clone();
        BEFORE_STAGING_CLONE.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |staged| {
                let parent = staged.parent().unwrap();
                fs::rename(parent, parent.with_file_name("moved-deps")).unwrap();
                fs::create_dir(parent).unwrap();
                symlink(parent, seen).unwrap();
            }));
        });
        let error = stage_seed(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes).unwrap_err();
        assert!(!replacement.join("artifact").exists(), "{error}");
        assert!(!plan.destination().exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn staging_does_not_adopt_a_replacement_after_native_clone_verification() {
        let fixture = Fixture::new("returned-clone-identity");
        let plan = nested_plan(&fixture);
        let seen = fixture.path("substituted");
        let keep = seen.clone();
        let original = fixture.path("original");
        AFTER_STAGING_CLONE.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |staged| {
                fs::rename(staged, original).unwrap();
                write_approved(staged, b"fake", 0o644);
                symlink(staged, keep).unwrap();
            }));
        });
        let error = stage_seed(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(error, StageError::Cleanup { .. }), "{error}");
        assert_eq!(fs::read(seen).unwrap(), b"fake");
        assert!(!plan.destination().exists());
    }

    #[test]
    fn publish_is_exclusive_and_preserves_an_existing_target() {
        let fixture = Fixture::new("publish");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let backend = NativeUnixBackend::new();

        let staged = fixture.path("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("artifact"), b"staged bytes").unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = out.join("target");
        backend
            .publish_no_replace(&staged, staged_identity, &target)
            .unwrap();
        assert!(!staged.exists());
        assert_eq!(directory_identity_of(&target).unwrap(), staged_identity);
        assert_eq!(fs::read(target.join("artifact")).unwrap(), b"staged bytes");

        let staged_two = fixture.path("staged-two");
        fs::create_dir_all(&staged_two).unwrap();
        fs::write(staged_two.join("artifact"), b"second bytes").unwrap();
        let staged_two_identity = directory_identity_of(&staged_two).unwrap();
        let occupied = out.join("occupied");
        fs::create_dir_all(&occupied).unwrap();
        fs::write(occupied.join("sentinel"), b"keep me").unwrap();
        let error = backend
            .publish_no_replace(&staged_two, staged_two_identity, &occupied)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(fs::read(occupied.join("sentinel")).unwrap(), b"keep me");
        assert!(staged_two.exists());
        assert_eq!(
            directory_identity_of(&staged_two).unwrap(),
            staged_two_identity
        );
    }

    #[test]
    fn publish_refuses_a_substituted_staged_root() {
        let fixture = Fixture::new("publish-substituted");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let staged = fixture.path("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("owned"), b"owned").unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();

        let moved = fixture.path("moved");
        fs::rename(&staged, &moved).unwrap();
        fs::create_dir(&staged).unwrap();
        fs::write(staged.join("replacement"), b"replacement").unwrap();

        let target = out.join("target");
        let error = NativeUnixBackend::new()
            .publish_no_replace(&staged, staged_identity, &target)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!target.exists());
        assert_eq!(
            fs::read(staged.join("replacement")).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read(moved.join("owned")).unwrap(), b"owned");
    }

    #[test]
    fn clone_refuses_a_symlinked_donor_with_a_matching_identity() {
        let fixture = Fixture::new("clone-symlink");
        let real = fixture.path("real");
        let (expected, _) = write_approved(&real, b"real bytes", 0o644);
        let link = fixture.path("donor-link");
        symlink(&real, &link).unwrap();
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_fixture(&link, &expected, &staged)
            .unwrap_err();
        assert!(!staged.exists(), "{error}");
        assert_eq!(identity_of(&real).unwrap(), expected);
    }

    #[cfg(target_os = "macos")]
    fn install_donor_acl(path: &Path, entry: &str) {
        let status = std::process::Command::new("/bin/chmod")
            .arg("+a")
            .arg(entry)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success(), "could not install donor ACL: {status:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn clone_refuses_a_donor_extended_acl_before_creating_the_clone() {
        let fixture = Fixture::new("clone-acl");
        let donor = fixture.path("donor");
        write_approved(&donor, b"acl bytes", 0o640);
        install_donor_acl(&donor, "everyone allow read");
        // ACL installation changes ctime, not the approved snapshot.
        let expected = identity_of(&donor).unwrap();
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(
            !staged.exists(),
            "a donor ACL must be refused before any clone is created"
        );
        assert_eq!(identity_of(&donor).unwrap(), expected);
    }

    #[test]
    fn checked_parent_opens_only_the_supplied_directory_identity() {
        let fixture = Fixture::new("checked-parent");
        let parent = fixture.path("parent");
        fs::create_dir_all(&parent).unwrap();
        let identity = directory_identity_of(&parent).unwrap();
        let checked = CheckedParent::open(&parent, identity, "test parent").unwrap();
        assert_eq!(checked.identity(), identity);
        assert_eq!(checked.path(), parent);

        let mut wrong = identity;
        wrong.file_id = wrong.file_id.wrapping_add(1);
        let error = CheckedParent::open(&parent, wrong, "test parent").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[test]
    fn checked_parent_refuses_a_directory_replaced_after_planning() {
        let fixture = Fixture::new("checked-parent-replaced");
        let parent = fixture.path("parent");
        fs::create_dir_all(&parent).unwrap();
        let identity = directory_identity_of(&parent).unwrap();
        let moved = fixture.path("moved");
        fs::rename(&parent, &moved).unwrap();
        fs::create_dir(&parent).unwrap();

        let error = CheckedParent::open(&parent, identity, "test parent").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(directory_identity_of(&moved).unwrap(), identity);
    }

    #[test]
    fn checked_parent_refuses_a_final_symlink() {
        let fixture = Fixture::new("checked-parent-symlink");
        let real = fixture.path("real");
        fs::create_dir_all(&real).unwrap();
        let identity = directory_identity_of(&real).unwrap();
        let link = fixture.path("link");
        symlink(&real, &link).unwrap();

        let error = CheckedParent::open(&link, identity, "test parent").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(directory_identity_of(&real).unwrap(), identity);
    }

    #[test]
    fn checked_clone_uses_the_expected_immediate_parent_identity() {
        let fixture = Fixture::new("checked-clone");
        let donor = fixture.path("donor");
        let contents = b"checked clone bytes";
        let (expected, source_metadata) = write_approved(&donor, contents, 0o640);
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let staged_parent = out.join("staged").join("deps");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");
        let parent_identity = directory_identity_of(&staged_parent).unwrap();

        NativeUnixBackend::new()
            .clone_no_copy_checked(&donor, &expected, &staged, parent_identity)
            .unwrap();
        assert_clone_metadata(&staged, &expected, &source_metadata);
        assert_eq!(fs::read(&staged).unwrap(), contents);
        assert!(!staged_parent.join("other").exists());
    }

    #[test]
    fn checked_clone_refuses_the_wrong_parent_identity() {
        let fixture = Fixture::new("checked-clone-wrong");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"bytes", 0o640);
        let out = fixture.path("out");
        let wrong_parent = fixture.path("wrong-parent");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&wrong_parent).unwrap();
        let wrong = directory_identity_of(&wrong_parent).unwrap();
        let staged_parent = out.join("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_no_copy_checked(&donor, &expected, &staged, wrong)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!staged.exists());
    }

    #[test]
    fn checked_clone_refuses_a_staged_path_outside_the_expected_parent() {
        let fixture = Fixture::new("checked-clone-outside");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"bytes", 0o640);
        let out = fixture.path("out");
        let outside = fixture.path("outside");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let outside_identity = directory_identity_of(&outside).unwrap();
        let staged = out.join("staged").join("clone");
        fs::create_dir_all(staged.parent().unwrap()).unwrap();

        let error = NativeUnixBackend::new()
            .clone_no_copy_checked(&donor, &expected, &staged, outside_identity)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!staged.exists());
    }

    #[test]
    fn checked_clone_refuses_a_symlinked_staged_parent() {
        let fixture = Fixture::new("checked-clone-symlink");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"bytes", 0o640);
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let parent_identity = directory_identity_of(&out).unwrap();
        let staging_root = out.join("staged");
        fs::create_dir_all(&staging_root).unwrap();
        let elsewhere = fixture.path("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let linked_parent = staging_root.join("deps");
        symlink(&elsewhere, &linked_parent).unwrap();
        let staged = linked_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_no_copy_checked(&donor, &expected, &staged, parent_identity)
            .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::InvalidData
                    | io::ErrorKind::NotADirectory
                    | io::ErrorKind::TooManyLinks
            ),
            "{error}"
        );
        assert!(!elsewhere.join("clone").exists());
    }

    #[test]
    fn checked_publish_uses_the_expected_parent_and_one_sibling_fd() {
        let fixture = Fixture::new("checked-publish");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let parent_identity = directory_identity_of(&out).unwrap();
        let backend = NativeUnixBackend::new();

        let staged = out.join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("artifact"), b"staged bytes").unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = out.join("target");
        backend
            .publish_no_replace_checked(&staged, staged_identity, &target, parent_identity)
            .unwrap();
        assert!(!staged.exists());
        assert_eq!(directory_identity_of(&target).unwrap(), staged_identity);

        let staged_two = out.join("staged-two");
        fs::create_dir_all(&staged_two).unwrap();
        let staged_two_identity = directory_identity_of(&staged_two).unwrap();
        let target_two = out.join("target-two");
        let mut wrong_parent = parent_identity;
        wrong_parent.file_id = wrong_parent.file_id.wrapping_add(1);
        let error = backend
            .publish_no_replace_checked(&staged_two, staged_two_identity, &target_two, wrong_parent)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(staged_two.exists());
        assert!(!target_two.exists());
    }

    #[test]
    fn anchored_publish_uses_the_checked_target_parent_descriptor() {
        let fixture = Fixture::new("anchored-publish");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let parent_identity = directory_identity_of(&out).unwrap();
        let backend = NativeUnixBackend::new();

        let staged = out.join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("artifact"), b"anchored bytes").unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = out.join("target");
        backend
            .publish_no_replace_anchored(&staged, staged_identity, &target, &out, parent_identity)
            .unwrap();
        assert!(!staged.exists());
        assert_eq!(directory_identity_of(&target).unwrap(), staged_identity);

        let staged_two = out.join("staged-two");
        fs::create_dir_all(&staged_two).unwrap();
        let staged_two_identity = directory_identity_of(&staged_two).unwrap();
        let wrong_parent = fixture.path("wrong-parent");
        fs::create_dir_all(&wrong_parent).unwrap();
        let wrong_identity = directory_identity_of(&wrong_parent).unwrap();
        let error = backend
            .publish_no_replace_anchored(
                &staged_two,
                staged_two_identity,
                &out.join("target-two"),
                &out,
                wrong_identity,
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(staged_two.exists());
        assert!(!out.join("target-two").exists());
    }

    #[test]
    fn anchored_publish_refuses_a_target_outside_the_checked_parent() {
        let fixture = Fixture::new("anchored-publish-child");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let parent_identity = directory_identity_of(&out).unwrap();
        let nested = out.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let staged = out.join("staged");
        fs::create_dir_all(&staged).unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = nested.join("target");

        let error = NativeUnixBackend::new()
            .publish_no_replace_anchored(&staged, staged_identity, &target, &out, parent_identity)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(staged.exists());
        assert!(!target.exists());
    }

    #[test]
    fn checked_publish_refuses_non_sibling_paths_before_any_rename() {
        let fixture = Fixture::new("checked-publish-siblings");
        let out_a = fixture.path("out-a");
        let out_b = fixture.path("out-b");
        fs::create_dir_all(&out_a).unwrap();
        fs::create_dir_all(&out_b).unwrap();
        let staged = out_a.join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("artifact"), b"staged bytes").unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let parent_identity = directory_identity_of(&out_a).unwrap();
        let target = out_b.join("target");

        let error = NativeUnixBackend::new()
            .publish_no_replace_checked(&staged, staged_identity, &target, parent_identity)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(staged.exists());
        assert!(!target.exists());
    }

    #[test]
    fn checked_publish_does_not_resolve_the_target_after_a_successful_rename() {
        let fixture = Fixture::new("checked-publish-committed");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let parent_identity = directory_identity_of(&out).unwrap();
        let staged = out.join("staged");
        fs::create_dir_all(&staged).unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = out.join("target");
        let hook_target = target.clone();
        set_after_native_rename_hook(move |published| {
            assert_eq!(published, &hook_target);
            fs::remove_dir(published).expect("simulate concurrent removal after commit");
        });

        let result = NativeUnixBackend::new().publish_no_replace_checked(
            &staged,
            staged_identity,
            &target,
            parent_identity,
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(!target.exists());
    }

    #[test]
    fn a_successful_rename_is_reported_without_a_post_rename_path_lookup() {
        let fixture = Fixture::new("publish-committed");
        let out = fixture.path("out");
        fs::create_dir_all(&out).unwrap();
        let staged = fixture.path("staged");
        fs::create_dir_all(&staged).unwrap();
        let staged_identity = directory_identity_of(&staged).unwrap();
        let target = out.join("target");
        let hook_target = target.clone();
        set_after_native_rename_hook(move |published| {
            assert_eq!(published, &hook_target);
            // Simulate a concurrent actor removing the just-committed target.
            fs::remove_dir(published).expect("simulate concurrent removal after commit");
        });

        let result = NativeUnixBackend::new().publish_no_replace(&staged, staged_identity, &target);
        assert!(
            result.is_ok(),
            "a successful native rename must return success even if the target \
             cannot be resolved afterwards: {result:?}"
        );
        assert!(!target.exists());
    }

    #[test]
    fn clone_refuses_a_stale_identity_before_touching_the_volume() {
        let fixture = Fixture::new("clone-stale");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"original", 0o644);
        fs::write(&donor, b"changed after approval").unwrap();
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!staged.exists());
        assert_eq!(fs::read(&donor).unwrap(), b"changed after approval");
    }

    #[test]
    fn clone_refuses_an_existing_staged_entry() {
        let fixture = Fixture::new("clone-existing");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"donor bytes", 0o644);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");
        fs::write(&staged, b"sentinel").unwrap();

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(fs::read(&staged).unwrap(), b"sentinel");
        assert_eq!(identity_of(&donor).unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reports_unsupported_on_a_genuine_non_reflink_filesystem() {
        let shm = Path::new("/dev/shm");
        if !shm.is_dir() {
            eprintln!("unsupported-path test skipped: /dev/shm is absent");
            return;
        }
        let fixture = Fixture::under(shm, "unsupported");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"donor bytes", 0o644);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        match NativeUnixBackend::new().clone_fixture(&donor, &expected, &staged) {
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                assert!(
                    error.to_string().contains("FICLONE"),
                    "expected the genuine native ioctl failure, got {error}"
                );
                assert!(
                    !staged.exists(),
                    "a failed native clone must not leave its created entry"
                );
                assert_eq!(identity_of(&donor).unwrap(), expected);
            }
            Ok(_) => {
                eprintln!(
                    "unsupported-path test skipped: /dev/shm actually supports FICLONE \
                     on this runtime"
                );
            }
            Err(error) => {
                panic!("expected a native Unsupported failure, got {error:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_clone_refuses_a_destination_default_acl_before_ficlone() {
        let fixture = Fixture::new("linux-inherited-acl");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"donor bytes", 0o640);
        let staged_parent = fixture.path("staged");
        fs::create_dir(&staged_parent).unwrap();
        // Linux POSIX ACL xattr format, v2: owner rwx, named user r,
        // owning group r, mask r, other none. A 0600 creation masks but
        // does not drop this named entry; restoring 0640 would grant access.
        let mut acl = 2_u32.to_le_bytes().to_vec();
        for (tag, perms, id) in [
            (1_u16, 7_u16, u32::MAX),
            (2, 4, 12345),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perms.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let parent = File::open(&staged_parent).unwrap();
        // SAFETY: valid fd, NUL-terminated name and readable ACL buffer.
        let status = unsafe {
            libc::fsetxattr(
                parent.as_raw_fd(),
                c"system.posix_acl_default".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        let staged = staged_parent.join("clone");
        // Exercise the destination path independently of donor file flags
        // (e.g. the automatic extent flag on ext4-backed overlayfs).
        let source = File::open(&donor).unwrap();
        let error = clone_prepared_with_flags(
            &donor,
            &staged,
            &source,
            &stat_from_fd(&source).unwrap(),
            &expected,
            &parent,
            &CString::new("clone").unwrap(),
            0,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(error.to_string().contains("ACL"), "{error}");
        assert!(!staged.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_clone_refuses_a_donor_with_extended_attributes() {
        let fixture = Fixture::new("linux-xattr");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"xattr donor", 0o640);
        let donor_c = path_cstring(&donor).unwrap();
        let name = CString::new("user.ferun_seed_test").unwrap();
        let value = b"1";
        // SAFETY: both names are NUL-terminated and the value pointer is valid
        // for `value.len()` bytes for the duration of the call.
        let result = unsafe {
            libc::setxattr(
                donor_c.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOTSUP) {
                eprintln!("xattr donor test skipped: the test filesystem has no xattr support");
                return;
            }
            panic!("setxattr failed: {error}");
        }
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(!staged.exists());
        assert_eq!(identity_of(&donor).unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_clone_refuses_a_donor_with_file_flags() {
        let fixture = Fixture::new("linux-flags");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"flagged donor", 0o640);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&donor)
            .unwrap();
        let mut flags = 0 as libc::c_int;
        // SAFETY: the descriptor is valid and `flags` is writable.
        if unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::FS_IOC_GETFLAGS,
                &mut flags as *mut libc::c_int,
            )
        } != 0
        {
            eprintln!("file-flag donor test skipped: the test filesystem has no flag interface");
            return;
        }
        const FS_NODUMP_FL: libc::c_int = 0x0000_0040;
        let flagged = flags | FS_NODUMP_FL;
        // SAFETY: the descriptor is valid and `flagged` is a complete flag
        // value read from the same descriptor.
        if unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::FS_IOC_SETFLAGS,
                &flagged as *const libc::c_int,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            eprintln!("file-flag donor test skipped: cannot set a test flag: {error}");
            return;
        }
        drop(file);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(!staged.exists());
        assert_eq!(identity_of(&donor).unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_clone_rejects_a_substituted_name_but_leaves_the_replacement() {
        let fixture = Fixture::new("linux-substituted-clone");
        let donor = fixture.path("donor");
        let (expected, source_metadata) = write_approved(&donor, b"donor bytes", 0o640);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");
        let donor_mtime = source_metadata.modified().unwrap();
        let hook_staged = staged.clone();
        set_after_ficlone_hook(move |staged_path| {
            assert_eq!(staged_path, &hook_staged);
            // Substitute a different inode whose donor-visible metadata is
            // exact. The old by-name re-open would accept it.
            fs::remove_file(staged_path).unwrap();
            fs::write(staged_path, b"donor bytes").unwrap();
            fs::set_permissions(staged_path, fs::Permissions::from_mode(0o640)).unwrap();
            let replacement = OpenOptions::new().write(true).open(staged_path).unwrap();
            replacement
                .set_times(FileTimes::new().set_modified(donor_mtime))
                .unwrap();
        });

        let error = NativeUnixBackend::new()
            .clone_fixture(&donor, &expected, &staged)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        // Cleanup must not unlink an entry that is not the exact FICLONE
        // destination inode.
        assert_eq!(fs::read(&staged).unwrap(), b"donor bytes");
        assert_eq!(identity_of(&donor).unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_named_clone_is_verified_against_the_open_ficlone_destination() {
        let fixture = Fixture::new("linux-named-clone");
        let donor = fixture.path("donor");
        let (expected, source_metadata) = write_approved(&donor, b"donor bytes", 0o640);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let parent = File::open(&staged_parent).unwrap();
        let name = CString::new("clone").unwrap();
        let source = OpenOptions::new().read(true).open(&donor).unwrap();
        let source_stat = stat_from_fd(&source).unwrap();
        let destination = create_clone_at(&parent, &name).unwrap();
        // SAFETY: both descriptors are valid and FICLONE clones the whole
        // source into the freshly created destination.
        let result =
            unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) };
        if result == -1 {
            let error = io::Error::last_os_error();
            eprintln!("named-clone test skipped: FICLONE unavailable: {error}");
            return;
        }
        preserve_linux_metadata(&destination, &source_stat).unwrap();

        // Substitute a different inode whose donor-visible metadata is exact.
        // A by-name re-open would accept it; the still-open FICLONE descriptor
        // must reject it.
        let staged = staged_parent.join("clone");
        fs::remove_file(&staged).unwrap();
        fs::write(&staged, b"donor bytes").unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o640)).unwrap();
        let replacement = OpenOptions::new().write(true).open(&staged).unwrap();
        replacement
            .set_times(FileTimes::new().set_modified(source_metadata.modified().unwrap()))
            .unwrap();
        drop(replacement);

        let error = checked_staged_clone(&parent, &name, &destination, &source_stat, &expected)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(fs::read(&staged).unwrap(), b"donor bytes");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_cleanup_unlinks_only_the_exact_created_entry() {
        let fixture = Fixture::new("linux-cleanup");
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let parent = File::open(&staged_parent).unwrap();

        let owned = CString::new("owned").unwrap();
        let owned_file = create_clone_at(&parent, &owned).unwrap();
        fs::write(staged_parent.join("owned"), b"owned bytes").unwrap();
        remove_created_entry(&parent, &owned, &owned_file).unwrap();
        assert!(!staged_parent.join("owned").exists());

        let substituted = CString::new("substituted").unwrap();
        let substituted_file = create_clone_at(&parent, &substituted).unwrap();
        let substituted_path = staged_parent.join("substituted");
        fs::write(&substituted_path, b"own bytes").unwrap();
        fs::remove_file(&substituted_path).unwrap();
        fs::write(&substituted_path, b"replacement bytes").unwrap();
        assert!(remove_created_entry(&parent, &substituted, &substituted_file).is_err());
        assert_eq!(
            fs::read(&substituted_path).unwrap(),
            b"replacement bytes",
            "cleanup must not unlink an entry that is not the exact created inode"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reports_unsupported_on_a_real_non_clone_volume_when_provided() {
        let Some(base) = std::env::var_os("FERUN_NATIVE_TEST_UNSUPPORTED_DIR") else {
            eprintln!(
                "unsupported-path test skipped: set FERUN_NATIVE_TEST_UNSUPPORTED_DIR to \
                 a directory on a local volume that genuinely lacks clonefile support"
            );
            return;
        };
        // Keep the donor and the staged parent on the same supplied volume so
        // the native clone is attempted and the filesystem itself reports
        // ENOTSUP; this must not stop at the cross-volume guard.
        let fixture = Fixture::under(PathBuf::from(base), "unsupported");
        let donor = fixture.path("donor");
        let (expected, _) = write_approved(&donor, b"donor bytes", 0o644);
        let staged_parent = fixture.path("staged");
        fs::create_dir_all(&staged_parent).unwrap();
        let staged = staged_parent.join("clone");

        match NativeUnixBackend::new().clone_fixture(&donor, &expected, &staged) {
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
                assert!(
                    error.to_string().contains("fclonefileat"),
                    "expected the genuine native clone failure, got {error}"
                );
                assert_eq!(identity_of(&donor).unwrap(), expected);
            }
            Ok(_) => {
                panic!(
                    "the supplied directory is clone-capable; point \
                     FERUN_NATIVE_TEST_UNSUPPORTED_DIR at a genuinely unsupported local \
                     volume"
                );
            }
        }
    }
}
