//! Handle-based Windows security proof for the append-only audit log.
//!
//! Windows audit writing is deliberately disabled until an already-open file
//! or directory handle can be proven private. This module supplies that proof.
//! It never creates, opens, renames, deletes, or writes anything: every check
//! is performed on a handle supplied by the caller, so a pathname can never
//! substitute a different object between verification and use.
//!
//! ## Caller contract
//!
//! The caller must open the final component with at least `READ_CONTROL`,
//! `FILE_READ_ATTRIBUTES`, and `SYNCHRONIZE`, using
//! `FILE_FLAG_OPEN_REPARSE_POINT` so the final symlink/junction is not followed.
//! A directory additionally needs `FILE_FLAG_BACKUP_SEMANTICS`. The caller must
//! keep that handle open for the lifetime of the proof. The module rechecks
//! the handle's own attributes and identity, so it does not trust the flags
//! used at open time; it only trusts the queried handle.
//!
//! This module performs checks only; it does not create, open, or append. The
//! eventual anchored create/open/append layer must not reopen a pathname and
//! must bind the trusted root handle and open/create every child relative to
//! it, with reparse-point suppression and no truncation window. It should
//! validate the state directory, use the directory proof's
//! `TrustedHandle::account_sid()` to build the child's explicit owner and
//! protected DACL, use the validated directory handle as the `RootDirectory` of
//! a handle-relative create (equivalently, `NtCreateFile` with the validated
//! parent handle and `FILE_OPEN_REPARSE_POINT`), open the result with the same
//! reparse-point discipline, call `validate_file` on it, and then revalidate
//! the exact handle with `TrustedHandle::revalidate` immediately before each
//! append. A validated handle may be duplicated only when the duplicate names
//! the same object identity.
//!
//! ## Accepted object
//!
//! A file must be a regular, single-link, non-reparse data file. A directory
//! must be a real directory and not a reparse point. Both must not be pending
//! deletion, offline, cloud-recall, or virtual/device objects. The volume must
//! be a local NTFS or ReFS volume that advertises `FILE_PERSISTENT_ACLS`.
//! Locality is proven affirmatively through the same handle's
//! `FileFsDeviceInformation`: the device type must be `FILE_DEVICE_DISK`
//! (MS-FSCC; the only other documented value is read-only CD-ROM) and the
//! remote/redirected characteristics (SMB/CIFS, Terminal Services, WebDAV)
//! must be clear. A probe error, unsupported information class, short result,
//! unknown device type, or remote characteristic is a refusal; no error is
//! ever treated as proof of a local filesystem. Any remote, unknown, or
//! ACL-less filesystem is rejected with [`std::io::ErrorKind::Unsupported`].
//!
//! `GetSecurityInfo` returns a self-relative descriptor allocated with
//! `LocalAlloc`. Owner, group, DACL, SACL, ACE, and SID offsets and sizes are
//! checked against the actual `LocalSize` allocation and the
//! `GetSecurityDescriptorLength` logical extent before native SID or ACL work
//! reads them. A malformed or truncated offset/size/ACE/SID is refused.
//!
//! ## Accepted security descriptor
//!
//! The account SID comes from the current effective token (`TokenUser`), using
//! the thread token when the thread is impersonating and the process token
//! otherwise. It never comes from an environment variable or a name. It must
//! be a valid, resolvable `SidTypeUser`; service, virtual, logon-session,
//! app-container, world, and null SIDs are refused. An account that cannot be
//! resolved (including an offline domain account with no cached mapping) is
//! also a refusal.
//!
//! The object's owner must be that account SID. The DACL must be present,
//! non-defaulted, non-null, non-empty, valid, and protected (`SE_DACL_PROTECTED`
//! plus no `INHERITED_ACE`). Every ACE must be a concrete
//! `ACCESS_ALLOWED_ACE_TYPE` for exactly one of the account, LocalSystem, or
//! Builtin Administrators. Deny/audit/object/callback ACEs, unknown principals,
//! inherited ACEs, zero masks, and rights outside the concrete
//! `FILE_ALL_ACCESS` mask (including generic, `ACCESS_SYSTEM_SECURITY`, and
//! `MAXIMUM_ALLOWED` bits) are refused. A file ACE may not carry inheritance
//! flags; a directory ACE may carry only object/container/no-propagate
//! inheritance flags and inherit-only (with at least one propagation flag).
//!
//! ## Ownership and privileges
//!
//! This module never enables a privilege and never uses a privileged flag as a
//! proof. `GetSecurityInfo` is asked for the descriptor through the handle and
//! an inaccessible descriptor is a refusal, never a fallback to a pathname or
//! to a default. Highly privileged callers can of course take ownership or
//! rewrite the DACL; the policy is about what the current descriptor proves,
//! not about preventing an administrator from using their existing power.
//!
//! ## Identity
//!
//! `TrustedHandle` captures the 64-bit volume serial number and the full
//! 128-bit file ID from `FILE_ID_INFO`, plus the link count and object kind.
//! `TrustedHandle::revalidate` reruns the complete policy and requires the
//! identical identity, account, and owner before an append may proceed.
//!
//! ## Build requirements
//!
//! The native part needs the `windows-sys` feature `Win32_Security_Authorization`
//! for `GetSecurityInfo`/`SE_FILE_OBJECT` (and for the test fixture's
//! `SetNamedSecurityInfoW`). It is not part of the dependency's existing
//! `Win32_Foundation`, `Win32_Security`, `Win32_Storage_FileSystem`,
//! `Win32_System_*`, and `Win32_System_Threading` set, so integration must add
//! `Win32_Security_Authorization` alongside registering this module.
//! `IO_STATUS_BLOCK` uses the already-enabled `Win32_System_IO` feature.
//! `LocalSize` (kernel32) and `NtQueryVolumeInformationFile`/
//! `FILE_FS_DEVICE_INFORMATION` (ntdll) are stable native calls declared
//! locally because their windows-sys features are not enabled; no new crate is
//! required, but the Windows SDK import libraries `kernel32.lib` and
//! `ntdll.lib` are used at link time.
//!
//! Native ACL fixtures cannot be executed on a non-Windows host. The pure
//! policy tests run everywhere; the `native::tests` module is the required
//! Windows-native coverage for real descriptors, hard links, reparse points,
//! and filesystem checks.

/// Whether a validated handle names a regular data file or a directory.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HandleKind {
    File,
    Directory,
}

// The policy core is deliberately free of Windows types so the decision rules
// can be tested on every host. The native adapter converts only already
// validated native facts into this representation. Outside Windows it exists
// only for those cross-platform tests.
#[cfg(any(windows, test))]
mod policy {
    use super::HandleKind;
    use std::fmt;

    /// Concrete `ACCESS_ALLOWED_ACE_TYPE`; all other ACE types are refused.
    pub(crate) const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    /// An ACE copied from a parent. A protected DACL must not contain one.
    pub(crate) const INHERITED_ACE: u8 = 0x10;
    /// Directory-only inheritance flags accepted on an explicit ACE.
    pub(crate) const OBJECT_INHERIT_ACE: u8 = 0x01;
    pub(crate) const CONTAINER_INHERIT_ACE: u8 = 0x02;
    pub(crate) const NO_PROPAGATE_INHERIT_ACE: u8 = 0x04;
    pub(crate) const INHERIT_ONLY_ACE: u8 = 0x08;

    /// The concrete file/directory access universe. Generic rights, the
    /// security-SACL right, `MAXIMUM_ALLOWED`, and unknown bits are outside it.
    pub(crate) const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

    /// Win32 volume flag meaning the filesystem preserves and enforces ACLs.
    pub(crate) const FILE_PERSISTENT_ACLS_MASK: u32 = 0x0000_0008;

    /// Win32 file-attribute values relevant to the accepted object shape.
    pub(crate) const FILE_ATTRIBUTE_DIRECTORY_MASK: u32 = 0x0000_0010;
    pub(crate) const FILE_ATTRIBUTE_DEVICE_MASK: u32 = 0x0000_0040;
    pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT_MASK: u32 = 0x0000_0400;
    pub(crate) const FILE_ATTRIBUTE_OFFLINE_MASK: u32 = 0x0000_1000;
    pub(crate) const FILE_ATTRIBUTE_VIRTUAL_MASK: u32 = 0x0001_0000;
    pub(crate) const FILE_ATTRIBUTE_RECALL_ON_OPEN_MASK: u32 = 0x0004_0000;
    pub(crate) const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_MASK: u32 = 0x0040_0000;

    /// `FILE_DEVICE_DISK` from MS-FSCC `FileFsDeviceInformation`. The only
    /// other value documented for this information class is
    /// `FILE_DEVICE_CD_ROM` (2), which is not a writable local audit volume.
    pub(crate) const FILE_DEVICE_DISK_VALUE: u32 = 0x0000_0007;
    /// Remote or redirected characteristics in
    /// `FILE_FS_DEVICE_INFORMATION.Characteristics` (MS-FSCC): SMB/CIFS,
    /// Terminal Services redirection, and WebDAV. Any of these is refused.
    pub(crate) const FILE_REMOTE_OR_REDIRECTED_CHARACTERISTICS: u32 =
        0x0000_0010 | 0x0000_1000 | 0x0000_2000;

    /// S-1-5-18, LocalSystem.
    pub(crate) const SYSTEM_SID: &[u8] = &[
        1, 1, // revision, subauthority count
        0, 0, 0, 0, 0, 5, // NT authority, big-endian
        18, 0, 0, 0, // subauthority 18, little-endian
    ];

    /// S-1-5-32-544, Builtin Administrators.
    pub(crate) const ADMINISTRATORS_SID: &[u8] = &[
        1, 2, // revision, subauthority count
        0, 0, 0, 0, 0, 5, // NT authority, big-endian
        32, 0, 0, 0, // subauthority 32, little-endian
        0x20, 0x02, 0, 0, // subauthority 544, little-endian
    ];

    /// The fixed part of a SID: revision, subauthority count, and the six-byte
    /// identifier authority. Subauthorities follow at four bytes each, so the
    /// total is `8 + 4 * SubAuthorityCount`.
    pub(crate) const SID_FIXED_HEADER_LEN: usize = 8;
    /// A valid account SID has at least one subauthority, so its minimum total
    /// length is 12 bytes. Windows caps a SID at 68 bytes (15 subauthorities).
    pub(crate) const MIN_SID_LEN: usize = SID_FIXED_HEADER_LEN + 4;
    pub(crate) const MAX_SID_LEN: usize = 68;

    /// Total self-relative SID length: 8 fixed bytes plus four bytes per
    /// subauthority. A zero-subauthority SID is not an account SID.
    pub(crate) const fn sid_total_len(subauthority_count: u8) -> Option<usize> {
        if subauthority_count == 0 {
            return None;
        }
        Some(SID_FIXED_HEADER_LEN + 4 * subauthority_count as usize)
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct AceFacts {
        pub(crate) ace_type: u8,
        pub(crate) flags: u8,
        pub(crate) mask: u32,
        pub(crate) sid: Vec<u8>,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct ObjectFacts {
        pub(crate) kind: HandleKind,
        pub(crate) directory: bool,
        pub(crate) number_of_links: u32,
        pub(crate) attributes: u32,
        pub(crate) reparse_tag: u32,
        pub(crate) delete_pending: bool,
        pub(crate) end_of_file: i64,
        pub(crate) allocation_size: i64,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct DaclFacts<'a> {
        pub(crate) kind: HandleKind,
        pub(crate) dacl_present: bool,
        pub(crate) dacl_defaulted: bool,
        pub(crate) protected: bool,
        pub(crate) owner_sid: &'a [u8],
        pub(crate) account_sid: &'a [u8],
        pub(crate) aces: &'a [AceFacts],
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct PolicyError {
        reason: &'static str,
    }

    impl PolicyError {
        const fn new(reason: &'static str) -> Self {
            Self { reason }
        }

        pub(crate) const fn reason(self) -> &'static str {
            self.reason
        }
    }

    impl fmt::Display for PolicyError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.reason)
        }
    }

    impl std::error::Error for PolicyError {}

    pub(crate) fn check_acl_header_fields(
        revision: u8,
        sbz1: u8,
        acl_size: u16,
        sbz2: u16,
    ) -> Result<(), PolicyError> {
        if revision != 2 && revision != 4 {
            return Err(PolicyError::new("revision is unsupported"));
        }
        // MS-DTYP requires both reserved fields to be zero.
        if sbz1 != 0 || sbz2 != 0 {
            return Err(PolicyError::new("reserved fields are nonzero"));
        }
        // InitializeAcl requires a DWORD-aligned length, including unused space.
        if !acl_size.is_multiple_of(4) {
            return Err(PolicyError::new("size is not DWORD aligned"));
        }
        Ok(())
    }

    /// Apply the object-shape decision to facts queried from an opened handle.
    pub(crate) fn inspect_object(facts: &ObjectFacts) -> Result<(), PolicyError> {
        if facts.delete_pending {
            return Err(PolicyError::new("handle is pending deletion"));
        }
        if facts.end_of_file < 0 || facts.allocation_size < 0 {
            return Err(PolicyError::new("handle has a negative file size"));
        }
        let forbidden = FILE_ATTRIBUTE_DEVICE_MASK
            | FILE_ATTRIBUTE_OFFLINE_MASK
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_MASK
            | FILE_ATTRIBUTE_RECALL_ON_OPEN_MASK
            | FILE_ATTRIBUTE_REPARSE_POINT_MASK
            | FILE_ATTRIBUTE_VIRTUAL_MASK;
        if facts.attributes & forbidden != 0 {
            return Err(PolicyError::new(
                "handle has an offline, cloud-recall, virtual, device, or reparse attribute",
            ));
        }
        if facts.reparse_tag != 0 {
            return Err(PolicyError::new("handle carries a reparse tag"));
        }
        match facts.kind {
            HandleKind::File => {
                if facts.directory || facts.attributes & FILE_ATTRIBUTE_DIRECTORY_MASK != 0 {
                    return Err(PolicyError::new("expected a file, found a directory"));
                }
                if facts.number_of_links != 1 {
                    return Err(PolicyError::new("audit file is not a single-link file"));
                }
            }
            HandleKind::Directory => {
                if !facts.directory || facts.attributes & FILE_ATTRIBUTE_DIRECTORY_MASK == 0 {
                    return Err(PolicyError::new("expected a directory, found a file"));
                }
            }
        }
        Ok(())
    }

    /// Apply the local-filesystem decision to a queried volume name/flags pair.
    pub(crate) fn inspect_filesystem(name: &str, flags: u32) -> Result<(), PolicyError> {
        if flags & FILE_PERSISTENT_ACLS_MASK == 0 {
            return Err(PolicyError::new(
                "audit filesystem does not advertise persistent ACLs",
            ));
        }
        if !name.eq_ignore_ascii_case("NTFS") && !name.eq_ignore_ascii_case("ReFS") {
            return Err(PolicyError::new(
                "audit filesystem is not a supported local ACL filesystem",
            ));
        }
        Ok(())
    }

    /// Apply the affirmative device-evidence decision obtained from
    /// `FileFsDeviceInformation`. Only a disk filesystem without the
    /// `FILE_REMOTE_DEVICE` characteristic is local evidence; an error from a
    /// different probe is never accepted as proof of locality.
    pub(crate) fn inspect_device_evidence(
        device_type: u32,
        characteristics: u32,
    ) -> Result<(), PolicyError> {
        if device_type != FILE_DEVICE_DISK_VALUE {
            return Err(PolicyError::new(
                "device information is not a local disk filesystem",
            ));
        }
        if characteristics & FILE_REMOTE_OR_REDIRECTED_CHARACTERISTICS != 0 {
            return Err(PolicyError::new(
                "device information reports a remote or redirected filesystem",
            ));
        }
        Ok(())
    }

    /// Apply the owner/protected-DACL decision to already validated native
    /// facts. This function has no I/O and is the cross-platform test oracle
    /// for the Windows adapter.
    pub(crate) fn evaluate(facts: &DaclFacts<'_>) -> Result<(), PolicyError> {
        if facts.account_sid.is_empty() {
            return Err(PolicyError::new("account SID is empty"));
        }
        if facts.owner_sid.is_empty() {
            return Err(PolicyError::new("owner SID is empty"));
        }
        if facts.account_sid != facts.owner_sid {
            return Err(PolicyError::new("owner SID is not the current account SID"));
        }
        if !facts.dacl_present {
            return Err(PolicyError::new("DACL is absent"));
        }
        if facts.dacl_defaulted {
            return Err(PolicyError::new("DACL is defaulted"));
        }
        if !facts.protected {
            return Err(PolicyError::new("DACL is not protected"));
        }
        if facts.aces.is_empty() {
            return Err(PolicyError::new("DACL is empty"));
        }

        for ace in facts.aces {
            if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE {
                return Err(PolicyError::new("DACL contains a non-allow ACE type"));
            }
            if ace.flags & INHERITED_ACE != 0 {
                return Err(PolicyError::new("DACL contains an inherited ACE"));
            }
            match facts.kind {
                HandleKind::File => {
                    if ace.flags != 0 {
                        return Err(PolicyError::new("file DACL ACE carries inheritance flags"));
                    }
                }
                HandleKind::Directory => {
                    let allowed = OBJECT_INHERIT_ACE
                        | CONTAINER_INHERIT_ACE
                        | NO_PROPAGATE_INHERIT_ACE
                        | INHERIT_ONLY_ACE;
                    if ace.flags & !allowed != 0 {
                        return Err(PolicyError::new(
                            "directory DACL ACE carries unsupported flags",
                        ));
                    }
                    if ace.flags & INHERIT_ONLY_ACE != 0
                        && ace.flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) == 0
                    {
                        return Err(PolicyError::new(
                            "directory DACL ACE is inherit-only without propagation",
                        ));
                    }
                }
            }
            if ace.sid.len() < MIN_SID_LEN || ace.sid.len() > MAX_SID_LEN {
                return Err(PolicyError::new("DACL ACE has an invalid SID length"));
            }
            if !approved_principal(&ace.sid, facts.account_sid) {
                return Err(PolicyError::new(
                    "DACL ACE principal is outside the approved set",
                ));
            }
            if ace.mask == 0 {
                return Err(PolicyError::new("DACL ACE grants an empty access mask"));
            }
            if ace.mask & !FILE_ALL_ACCESS != 0 {
                return Err(PolicyError::new(
                    "DACL ACE grants unsupported or ambiguous rights",
                ));
            }
        }

        Ok(())
    }

    fn approved_principal(sid: &[u8], account_sid: &[u8]) -> bool {
        sid == account_sid || sid == SYSTEM_SID || sid == ADMINISTRATORS_SID
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn acl_header_accepts_zero_reserved_fields() {
            // Empty ACLs with just the header or with DWORD-aligned unused space.
            assert_eq!(check_acl_header_fields(2, 0, 8, 0), Ok(()));
            assert_eq!(check_acl_header_fields(4, 0, 12, 0), Ok(()));
        }

        #[test]
        fn acl_header_rejects_nonzero_sbz1() {
            assert!(check_acl_header_fields(2, 1, 8, 0).is_err());
        }

        #[test]
        fn acl_header_rejects_nonzero_sbz2() {
            assert!(check_acl_header_fields(2, 0, 8, 0x0100).is_err());
        }

        #[test]
        fn acl_header_rejects_size_not_dword_aligned() {
            assert!(check_acl_header_fields(2, 0, 9, 0).is_err());
        }

        /// S-1-5-21-0-0-0-1000, a shape used by local account SIDs.
        const ACCOUNT_SID: &[u8] = &[
            1, 5, // revision, subauthority count
            0, 0, 0, 0, 0, 5, // NT authority
            21, 0, 0, 0, // 21
            0, 0, 0, 0, 0, 0, 0, 0, 0xE8, 0x03, 0, 0, // 1000
        ];

        /// S-1-1-0, Everyone.
        const EVERYONE_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

        fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> AceFacts {
            AceFacts {
                ace_type,
                flags,
                mask,
                sid: sid.to_vec(),
            }
        }

        fn facts<'a>(kind: HandleKind, aces: &'a [AceFacts]) -> DaclFacts<'a> {
            DaclFacts {
                kind,
                dacl_present: true,
                dacl_defaulted: false,
                protected: true,
                owner_sid: ACCOUNT_SID,
                account_sid: ACCOUNT_SID,
                aces,
            }
        }

        fn assert_rejected(facts: &DaclFacts<'_>, reason: &str) {
            let error = evaluate(facts).expect_err("policy must reject");
            assert!(
                error.reason().contains(reason),
                "expected reason containing {reason:?}, got {:?}",
                error.reason()
            );
        }

        fn assert_rejected_object(facts: &ObjectFacts, reason: &str) {
            let error = inspect_object(facts).expect_err("object policy must reject");
            assert!(
                error.reason().contains(reason),
                "expected reason containing {reason:?}, got {:?}",
                error.reason()
            );
        }

        #[test]
        fn accepts_approved_principals_with_concrete_rights() {
            let aces = [
                ace(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_ALL_ACCESS, ACCOUNT_SID),
                ace(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_ALL_ACCESS, SYSTEM_SID),
                ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    0,
                    FILE_ALL_ACCESS,
                    ADMINISTRATORS_SID,
                ),
            ];
            assert_eq!(evaluate(&facts(HandleKind::File, &aces)), Ok(()));
        }

        #[test]
        fn accepts_account_only_dacl() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            assert_eq!(evaluate(&facts(HandleKind::File, &aces)), Ok(()));
        }

        fn object(kind: HandleKind) -> ObjectFacts {
            ObjectFacts {
                kind,
                directory: kind == HandleKind::Directory,
                number_of_links: 1,
                attributes: if kind == HandleKind::Directory {
                    FILE_ATTRIBUTE_DIRECTORY_MASK
                } else {
                    0
                },
                reparse_tag: 0,
                delete_pending: false,
                end_of_file: 0,
                allocation_size: 0,
            }
        }

        #[test]
        fn accepts_regular_file_and_directory_shapes() {
            assert_eq!(inspect_object(&object(HandleKind::File)), Ok(()));
            assert_eq!(inspect_object(&object(HandleKind::Directory)), Ok(()));
        }

        #[test]
        fn rejects_wrong_object_kind() {
            let as_file = ObjectFacts {
                kind: HandleKind::File,
                directory: true,
                attributes: FILE_ATTRIBUTE_DIRECTORY_MASK,
                ..object(HandleKind::File)
            };
            assert_rejected_object(&as_file, "directory");
            let as_directory = ObjectFacts {
                kind: HandleKind::Directory,
                directory: false,
                attributes: 0,
                ..object(HandleKind::Directory)
            };
            assert_rejected_object(&as_directory, "file");
        }

        #[test]
        fn rejects_multi_link_file() {
            let facts = ObjectFacts {
                number_of_links: 2,
                ..object(HandleKind::File)
            };
            assert_rejected_object(&facts, "single-link");
        }

        #[test]
        fn rejects_reparse_offline_virtual_device_and_recall_attributes() {
            for attribute in [
                FILE_ATTRIBUTE_REPARSE_POINT_MASK,
                FILE_ATTRIBUTE_OFFLINE_MASK,
                FILE_ATTRIBUTE_VIRTUAL_MASK,
                FILE_ATTRIBUTE_DEVICE_MASK,
                FILE_ATTRIBUTE_RECALL_ON_OPEN_MASK,
                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS_MASK,
            ] {
                let facts = ObjectFacts {
                    attributes: attribute,
                    ..object(HandleKind::File)
                };
                assert_rejected_object(&facts, "offline");
            }
        }

        #[test]
        fn rejects_reparse_tag_delete_pending_and_negative_sizes() {
            let tagged = ObjectFacts {
                reparse_tag: 0xA000_0003,
                ..object(HandleKind::File)
            };
            assert_rejected_object(&tagged, "reparse tag");
            let deleting = ObjectFacts {
                delete_pending: true,
                ..object(HandleKind::File)
            };
            assert_rejected_object(&deleting, "deletion");
            let negative = ObjectFacts {
                end_of_file: -1,
                ..object(HandleKind::File)
            };
            assert_rejected_object(&negative, "negative");
        }

        #[test]
        fn accepts_local_ntfs_and_refs_with_persistent_acls() {
            for name in ["NTFS", "ntfs", "ReFS", "refs"] {
                assert_eq!(inspect_filesystem(name, FILE_PERSISTENT_ACLS_MASK), Ok(()));
            }
        }

        #[test]
        fn rejects_acl_less_or_remote_style_filesystems() {
            for (name, flags) in [
                ("NTFS", 0),
                ("FAT32", FILE_PERSISTENT_ACLS_MASK),
                ("exFAT", FILE_PERSISTENT_ACLS_MASK),
                ("SMB1", FILE_PERSISTENT_ACLS_MASK),
            ] {
                let error = inspect_filesystem(name, flags).expect_err("must be unsupported");
                assert!(
                    error.reason().contains("filesystem"),
                    "unexpected reason: {:?}",
                    error.reason()
                );
            }
        }

        #[test]
        fn accepts_only_affirmative_local_disk_device_evidence() {
            assert_eq!(inspect_device_evidence(FILE_DEVICE_DISK_VALUE, 0), Ok(()));
        }

        #[test]
        fn rejects_remote_or_non_disk_device_evidence() {
            for (device_type, characteristics) in [
                (0x0000_0014, 0), // FILE_DEVICE_NETWORK_FILE_SYSTEM
                (0x0000_0002, 0), // FILE_DEVICE_CD_ROM
                (
                    FILE_DEVICE_DISK_VALUE,
                    FILE_REMOTE_OR_REDIRECTED_CHARACTERISTICS,
                ),
                (0x0000_0000, 0), // unknown device type
                (0x0000_0014, FILE_REMOTE_OR_REDIRECTED_CHARACTERISTICS),
            ] {
                let error = inspect_device_evidence(device_type, characteristics)
                    .expect_err("ambiguous device evidence must be refused");
                assert!(
                    error.reason().contains("device"),
                    "unexpected reason: {:?}",
                    error.reason()
                );
            }
        }

        #[test]
        fn rejects_owner_that_is_not_the_account() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            let mut descriptor = facts(HandleKind::File, &aces);
            descriptor.owner_sid = ADMINISTRATORS_SID;
            assert_rejected(&descriptor, "owner SID");
        }

        #[test]
        fn rejects_empty_account_and_owner_sids() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            let mut descriptor = facts(HandleKind::File, &aces);
            descriptor.account_sid = &[];
            assert_rejected(&descriptor, "account SID");
            descriptor.account_sid = ACCOUNT_SID;
            descriptor.owner_sid = &[];
            assert_rejected(&descriptor, "owner SID");
        }

        #[test]
        fn rejects_absent_defaulted_or_unprotected_dacl() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            let mut descriptor = facts(HandleKind::File, &aces);
            descriptor.dacl_present = false;
            assert_rejected(&descriptor, "absent");
            descriptor.dacl_present = true;
            descriptor.dacl_defaulted = true;
            assert_rejected(&descriptor, "defaulted");
            descriptor.dacl_defaulted = false;
            descriptor.protected = false;
            assert_rejected(&descriptor, "not protected");
        }

        #[test]
        fn rejects_empty_dacl() {
            let aces: [AceFacts; 0] = [];
            assert_rejected(&facts(HandleKind::File, &aces), "empty");
            assert_rejected(&facts(HandleKind::Directory, &aces), "empty");
        }

        #[test]
        fn rejects_inherited_ace_even_for_an_approved_principal() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                INHERITED_ACE,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            assert_rejected(&facts(HandleKind::File, &aces), "inherited");
        }

        #[test]
        fn rejects_deny_audit_and_object_ace_types() {
            for ace_type in [1u8, 2, 5, 9, 11, 0x11] {
                let aces = [ace(ace_type, 0, FILE_ALL_ACCESS, ACCOUNT_SID)];
                assert_rejected(&facts(HandleKind::File, &aces), "non-allow");
            }
        }

        #[test]
        fn rejects_unknown_principals() {
            for sid in [
                EVERYONE_SID,
                // S-1-5-32-545, Builtin Users.
                &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0][..],
                // S-1-5-19, Local Service.
                &[1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0][..],
                // S-1-3-0, Creator Owner.
                &[1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0][..],
                // An otherwise well-formed but unapproved local SID.
                &[1, 1, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0][..],
            ] {
                let aces = [ace(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_ALL_ACCESS, sid)];
                assert_rejected(&facts(HandleKind::File, &aces), "principal");
            }
        }

        #[test]
        fn sid_total_length_is_fixed_eight_plus_four_per_subauthority() {
            assert_eq!(SID_FIXED_HEADER_LEN, 8);
            assert_eq!(sid_total_len(0), None);
            assert_eq!(sid_total_len(1), Some(12));
            assert_eq!(sid_total_len(2), Some(16));
            assert_eq!(sid_total_len(15), Some(68));
        }

        #[test]
        fn rejects_empty_or_oversized_sid() {
            let aces = [ace(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_ALL_ACCESS, &[])];
            assert_rejected(&facts(HandleKind::File, &aces), "SID length");

            // Revision plus authority with no subauthority is not an account SID.
            let no_subauthority = [1u8, 0, 0, 0, 0, 0, 0, 5];
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                FILE_ALL_ACCESS,
                &no_subauthority,
            )];
            assert_rejected(&facts(HandleKind::File, &aces), "SID length");

            let oversized = vec![1u8; MAX_SID_LEN + 1];
            let aces = [ace(ACCESS_ALLOWED_ACE_TYPE, 0, FILE_ALL_ACCESS, &oversized)];
            assert_rejected(&facts(HandleKind::File, &aces), "SID length");
        }

        #[test]
        fn rejects_zero_and_ambiguous_access_masks() {
            let zero = [ace(ACCESS_ALLOWED_ACE_TYPE, 0, 0, ACCOUNT_SID)];
            assert_rejected(&facts(HandleKind::File, &zero), "access mask");
            for mask in [
                0x0100_0000, // ACCESS_SYSTEM_SECURITY
                0x0200_0000, // MAXIMUM_ALLOWED
                0x8000_0000, // GENERIC_READ
                0x1000_0000, // GENERIC_ALL
                0x0020_0000, // outside the concrete FILE_ALL_ACCESS universe
            ] {
                let aces = [ace(ACCESS_ALLOWED_ACE_TYPE, 0, mask, ACCOUNT_SID)];
                assert_rejected(&facts(HandleKind::File, &aces), "rights");
            }
        }

        #[test]
        fn file_aces_may_not_carry_inheritance_flags() {
            for flags in [
                OBJECT_INHERIT_ACE,
                CONTAINER_INHERIT_ACE,
                NO_PROPAGATE_INHERIT_ACE,
                INHERIT_ONLY_ACE,
                INHERIT_ONLY_ACE | CONTAINER_INHERIT_ACE,
            ] {
                let aces = [ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    flags,
                    FILE_ALL_ACCESS,
                    ACCOUNT_SID,
                )];
                assert_rejected(&facts(HandleKind::File, &aces), "inheritance");
            }
        }

        #[test]
        fn directory_aces_may_carry_only_inheritance_flags() {
            let aces = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            assert_eq!(evaluate(&facts(HandleKind::Directory, &aces)), Ok(()));

            for flags in [INHERITED_ACE, INHERITED_ACE | OBJECT_INHERIT_ACE] {
                let aces = [ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    flags,
                    FILE_ALL_ACCESS,
                    ACCOUNT_SID,
                )];
                assert_rejected(&facts(HandleKind::Directory, &aces), "inherited");
            }
            for flags in [
                0x20u8, // CRITICAL_ACE_FLAG
                0x40,   // SUCCESSFUL_ACCESS_ACE_FLAG
                0x80,   // FAILED_ACCESS_ACE_FLAG
            ] {
                let aces = [ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    flags,
                    FILE_ALL_ACCESS,
                    ACCOUNT_SID,
                )];
                assert_rejected(&facts(HandleKind::Directory, &aces), "flags");
            }
            let inherit_only = [ace(
                ACCESS_ALLOWED_ACE_TYPE,
                INHERIT_ONLY_ACE | NO_PROPAGATE_INHERIT_ACE,
                FILE_ALL_ACCESS,
                ACCOUNT_SID,
            )];
            assert_rejected(
                &facts(HandleKind::Directory, &inherit_only),
                "inherit-only without propagation",
            );
        }

        #[test]
        fn well_known_sid_constants_are_windows_encoded() {
            // Revision 1, six-byte big-endian authority, little-endian subauths.
            assert_eq!(SYSTEM_SID[0], 1);
            assert_eq!(SYSTEM_SID[1], 1);
            assert_eq!(&SYSTEM_SID[2..8], &[0, 0, 0, 0, 0, 5]);
            assert_eq!(&SYSTEM_SID[8..12], &18u32.to_le_bytes());
            assert_eq!(ADMINISTRATORS_SID[0], 1);
            assert_eq!(ADMINISTRATORS_SID[1], 2);
            assert_eq!(&ADMINISTRATORS_SID[8..12], &32u32.to_le_bytes());
            assert_eq!(&ADMINISTRATORS_SID[12..16], &544u32.to_le_bytes());
        }
    }
}

#[cfg(windows)]
mod native {
    use super::HandleKind;
    use super::policy::{self, AceFacts, DaclFacts};
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::ptr::{null, null_mut, read_unaligned};
    use std::slice;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
        ERROR_INVALID_PARAMETER, ERROR_NO_TOKEN, ERROR_NONE_MAPPED, ERROR_NOT_SUPPORTED,
        ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CopySid, DACL_SECURITY_INFORMATION, GetLengthSid,
        GetSecurityDescriptorLength, GetSidIdentifierAuthority, GetSidSubAuthority,
        GetSidSubAuthorityCount, IsValidSid, LookupAccountSidW, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_DEFAULTED, SE_DACL_PRESENT, SE_DACL_PROTECTED,
        SE_SACL_PRESENT, SE_SELF_RELATIVE, SECURITY_DESCRIPTOR_RELATIVE, SidTypeUser, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FILE_ID_INFO, FILE_STANDARD_INFO, FILE_TYPE_DISK,
        FileAttributeTagInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx,
        GetFileType, GetVolumeInformationByHandleW,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    // `GetSecurityInfo` allocates the returned self-relative security
    // descriptor with LocalAlloc. LocalSize is the only exact allocation bound;
    // the Wdk/System-Memory windows-sys feature is not part of this crate, so
    // the stable kernel32 export is declared directly.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalSize(hmem: HLOCAL) -> usize;
    }

    // `FileFsDeviceInformation` is the documented affirmative device evidence
    // (MS-FSCC 2.5.10): the device type is FILE_DEVICE_DISK (7) or
    // FILE_DEVICE_CD_ROM (2), and the remote/redirected bits are SMB/CIFS
    // FILE_REMOTE_DEVICE (0x10), Terminal Services (0x1000), and WebDAV
    // (0x2000). The Wdk bindings are not enabled, so the stable ntdll
    // export/layout are declared directly. `IO_STATUS_BLOCK` is the windows-sys
    // layout already enabled by Win32_System_IO.
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryVolumeInformationFile(
            file_handle: HANDLE,
            io_status_block: *mut IO_STATUS_BLOCK,
            fs_information: *mut c_void,
            length: u32,
            fs_information_class: i32,
        ) -> i32;
    }

    /// `FILE_FS_DEVICE_INFORMATION` from the Windows SDK. `DeviceType` is a
    /// `DEVICE_TYPE` and `Characteristics` is a `ULONG`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileFsDeviceInformation {
        device_type: u32,
        characteristics: u32,
    }

    /// `FS_INFORMATION_CLASS.FileFsDeviceInformation`.
    const FILE_FS_DEVICE_INFORMATION_CLASS: i32 = 4;

    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct HandleIdentity {
        pub volume_serial_number: u64,
        pub file_id: u128,
        pub number_of_links: u32,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct TrustedHandle {
        kind: HandleKind,
        identity: HandleIdentity,
        account_sid: Vec<u8>,
        owner_sid: Vec<u8>,
    }

    impl TrustedHandle {
        #[must_use]
        pub fn kind(&self) -> HandleKind {
            self.kind
        }

        #[must_use]
        pub fn identity(&self) -> HandleIdentity {
            self.identity
        }

        #[must_use]
        pub fn account_sid(&self) -> &[u8] {
            &self.account_sid
        }

        #[must_use]
        pub fn owner_sid(&self) -> &[u8] {
            &self.owner_sid
        }

        /// Rerun the full native policy against `handle` and require it to
        /// name the same object and the same account/owner as this proof.
        ///
        /// The caller must pass the exact handle that will be used for the
        /// append (or a duplicate that references the same object identity).
        /// This intentionally re-queries everything instead of trusting a
        /// cached descriptor.
        pub fn revalidate(&self, handle: HANDLE) -> io::Result<()> {
            let again = validate_handle(handle, self.kind)?;
            if again.identity != self.identity {
                return Err(insecure("audit handle identity changed"));
            }
            if again.account_sid != self.account_sid || again.owner_sid != self.owner_sid {
                return Err(insecure("audit handle account or owner changed"));
            }
            Ok(())
        }
    }

    /// Validate an already-open regular data-file handle.
    ///
    /// The handle must have been opened with at least `READ_CONTROL`,
    /// `FILE_READ_ATTRIBUTES`, and `SYNCHRONIZE`, and with
    /// `FILE_FLAG_OPEN_REPARSE_POINT` so the final component is not followed.
    /// The handle must remain open while the proof is used for an append.
    pub fn validate_file(handle: HANDLE) -> io::Result<TrustedHandle> {
        validate_handle(handle, HandleKind::File)
    }

    /// Validate an already-open directory handle.
    ///
    /// The handle must have been opened with at least `READ_CONTROL`,
    /// `FILE_READ_ATTRIBUTES`, and `SYNCHRONIZE`, with
    /// `FILE_FLAG_BACKUP_SEMANTICS`, and with `FILE_FLAG_OPEN_REPARSE_POINT`.
    /// The handle must remain open while it is used to anchor a handle-relative
    /// create.
    pub fn validate_directory(handle: HANDLE) -> io::Result<TrustedHandle> {
        validate_handle(handle, HandleKind::Directory)
    }

    fn validate_handle(handle: HANDLE, kind: HandleKind) -> io::Result<TrustedHandle> {
        if handle.is_null() {
            return Err(invalid_input("audit handle is null"));
        }
        let account_sid = current_account_sid()?;
        let identity = inspect_object(handle, kind)?;
        ensure_local_persistent_acl_filesystem(handle)?;
        let RawSecurity {
            owner,
            dacl_present,
            dacl_defaulted,
            protected,
            aces,
        } = read_security_descriptor(handle)?;

        let facts = DaclFacts {
            kind,
            dacl_present,
            dacl_defaulted,
            protected,
            owner_sid: owner.as_bytes(),
            account_sid: &account_sid,
            aces: &aces,
        };
        policy::evaluate(&facts).map_err(|error| insecure(error.reason()))?;

        Ok(TrustedHandle {
            kind,
            identity,
            account_sid,
            owner_sid: owner.into_bytes(),
        })
    }

    fn inspect_object(handle: HANDLE, kind: HandleKind) -> io::Result<HandleIdentity> {
        if kind == HandleKind::File {
            let file_type = unsafe { GetFileType(handle) };
            if file_type != FILE_TYPE_DISK {
                return Err(insecure("handle is not a disk-backed file"));
            }
        }

        let standard = query_standard(handle)?;
        let attributes = query_attributes(handle)?;
        let facts = policy::ObjectFacts {
            kind,
            directory: standard.Directory,
            number_of_links: standard.NumberOfLinks,
            attributes: attributes.FileAttributes,
            reparse_tag: attributes.ReparseTag,
            delete_pending: standard.DeletePending,
            end_of_file: standard.EndOfFile,
            allocation_size: standard.AllocationSize,
        };
        policy::inspect_object(&facts).map_err(|error| insecure(error.reason()))?;

        let id = query_file_id(handle)?;
        Ok(HandleIdentity {
            volume_serial_number: id.VolumeSerialNumber,
            file_id: u128::from_le_bytes(id.FileId.Identifier),
            number_of_links: standard.NumberOfLinks,
        })
    }

    fn ensure_local_persistent_acl_filesystem(handle: HANDLE) -> io::Result<()> {
        let mut flags = 0u32;
        let mut filesystem = [0u16; 64];
        let result = unsafe {
            GetVolumeInformationByHandleW(
                handle,
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            )
        };
        if result == 0 {
            return Err(unsupported(format!(
                "cannot inspect the filesystem for the audit handle: {}",
                io::Error::last_os_error()
            )));
        }
        let length = filesystem
            .iter()
            .position(|code| *code == 0)
            .unwrap_or(filesystem.len());
        let name = String::from_utf16_lossy(&filesystem[..length]);
        policy::inspect_filesystem(&name, flags).map_err(|error| unsupported(error.reason()))?;

        let device = query_device_information(handle)?;
        policy::inspect_device_evidence(device.device_type, device.characteristics)
            .map_err(|error| unsupported(error.reason()))?;
        Ok(())
    }

    /// Ask the same handle for `FileFsDeviceInformation`. A successful call is
    /// affirmative evidence; every error, short write, unexpected device type,
    /// or remote characteristic is a refusal. In particular, an unsupported
    /// information-class error is never interpreted as "local".
    fn query_device_information(handle: HANDLE) -> io::Result<FileFsDeviceInformation> {
        let mut io_status = IO_STATUS_BLOCK::default();
        let mut information = FileFsDeviceInformation::default();
        let length = u32::try_from(size_of::<FileFsDeviceInformation>())
            .expect("FILE_FS_DEVICE_INFORMATION fits in a ULONG");
        let status = unsafe {
            NtQueryVolumeInformationFile(
                handle,
                &mut io_status,
                (&mut information as *mut FileFsDeviceInformation).cast::<c_void>(),
                length,
                FILE_FS_DEVICE_INFORMATION_CLASS,
            )
        };
        if status != 0 {
            return Err(unsupported(format!(
                "cannot verify the audit handle device type (NTSTATUS {status:#010x})"
            )));
        }
        let expected = size_of::<FileFsDeviceInformation>();
        if io_status.Information != expected {
            return Err(unsupported(format!(
                "FileFsDeviceInformation returned {} bytes, expected {expected}",
                io_status.Information
            )));
        }
        Ok(information)
    }

    fn query_standard(handle: HANDLE) -> io::Result<FILE_STANDARD_INFO> {
        let mut info = FILE_STANDARD_INFO::default();
        let result = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
                buffer_size::<FILE_STANDARD_INFO>(),
            )
        };
        if result == 0 {
            return Err(last_error("GetFileInformationByHandleEx(FileStandardInfo)"));
        }
        Ok(info)
    }

    fn query_attributes(handle: HANDLE) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        let result = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<c_void>(),
                buffer_size::<FILE_ATTRIBUTE_TAG_INFO>(),
            )
        };
        if result == 0 {
            return Err(last_error(
                "GetFileInformationByHandleEx(FileAttributeTagInfo)",
            ));
        }
        Ok(info)
    }

    fn query_file_id(handle: HANDLE) -> io::Result<FILE_ID_INFO> {
        let mut info = FILE_ID_INFO::default();
        let result = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast::<c_void>(),
                buffer_size::<FILE_ID_INFO>(),
            )
        };
        if result == 0 {
            return Err(last_error("GetFileInformationByHandleEx(FileIdInfo)"));
        }
        Ok(info)
    }

    fn buffer_size<T>() -> u32 {
        u32::try_from(size_of::<T>()).expect("fixed Windows structure fits in a DWORD")
    }

    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: this allocation was returned by GetSecurityInfo and
                // is freed exactly once here. LocalFree's return value only
                // reports failure to free; there is no recovery to attempt.
                unsafe {
                    LocalFree(self.0.cast::<c_void>() as HLOCAL);
                }
            }
        }
    }

    struct RawSecurity {
        owner: OwnedSid,
        dacl_present: bool,
        dacl_defaulted: bool,
        protected: bool,
        aces: Vec<AceFacts>,
    }

    fn read_security_descriptor(handle: HANDLE) -> io::Result<RawSecurity> {
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(win32_error_code("GetSecurityInfo", status));
        }
        if descriptor.is_null() {
            return Err(insecure(
                "GetSecurityInfo returned a null security descriptor",
            ));
        }
        let _descriptor = SecurityDescriptor(descriptor);

        // GetSecurityInfo allocates this descriptor with LocalAlloc and returns
        // it in self-relative form. LocalSize is the exact allocation bound;
        // every offset and structure range below is checked against it before
        // any native read. The logical extent from
        // GetSecurityDescriptorLength must fit inside that allocation.
        let base = descriptor.cast::<u8>();
        let base_addr = base as usize;
        let header_size = size_of::<SECURITY_DESCRIPTOR_RELATIVE>();
        let allocation = unsafe { LocalSize(descriptor as HLOCAL) };
        if allocation < header_size {
            return Err(insecure(
                "security descriptor allocation is smaller than its header",
            ));
        }

        let header: SECURITY_DESCRIPTOR_RELATIVE = unsafe { read_unaligned(base.cast()) };
        if u32::from(header.Revision) != SECURITY_DESCRIPTOR_REVISION {
            return Err(insecure("security descriptor revision is unsupported"));
        }
        if header.Control & SE_SELF_RELATIVE == 0 {
            return Err(insecure(
                "GetSecurityInfo did not return a self-relative descriptor",
            ));
        }

        let owner_offset = usize::try_from(header.Owner)
            .map_err(|_| insecure("security descriptor owner offset is too large"))?;
        let group_offset = usize::try_from(header.Group)
            .map_err(|_| insecure("security descriptor group offset is too large"))?;
        let sacl_offset = usize::try_from(header.Sacl)
            .map_err(|_| insecure("security descriptor SACL offset is too large"))?;
        let dacl_offset = usize::try_from(header.Dacl)
            .map_err(|_| insecure("security descriptor DACL offset is too large"))?;
        for (label, offset) in [
            ("owner", owner_offset),
            ("group", group_offset),
            ("SACL", sacl_offset),
            ("DACL", dacl_offset),
        ] {
            if offset == 0 {
                continue;
            }
            if offset < header_size || !offset.is_multiple_of(4) {
                return Err(insecure(format!(
                    "security descriptor {label} offset is invalid"
                )));
            }
            let minimum = offset
                .checked_add(8)
                .ok_or_else(|| insecure("security descriptor offset overflows"))?;
            if minimum > allocation {
                return Err(insecure(format!(
                    "security descriptor {label} lies outside its allocation"
                )));
            }
        }
        if owner_offset == 0 {
            return Err(insecure("security descriptor has no owner"));
        }
        let owner = parse_sid_at(base_addr, allocation, owner_offset, header_size, "owner")?;
        let owner_end = owner_offset
            .checked_add(owner.len())
            .ok_or_else(|| insecure("security descriptor owner end overflows"))?;

        let mut group_end = None;
        if group_offset != 0 {
            let group = parse_sid_at(base_addr, allocation, group_offset, header_size, "group")?;
            group_end = Some(
                group_offset
                    .checked_add(group.len())
                    .ok_or_else(|| insecure("security descriptor group end overflows"))?,
            );
        }

        let dacl_present = header.Control & SE_DACL_PRESENT != 0;
        if !dacl_present && dacl_offset != 0 {
            return Err(insecure(
                "security descriptor has a DACL offset without SE_DACL_PRESENT",
            ));
        }
        if sacl_offset != 0 && header.Control & SE_SACL_PRESENT == 0 {
            return Err(insecure(
                "security descriptor has a SACL offset without SE_SACL_PRESENT",
            ));
        }

        let (aces, dacl_end) = if dacl_present && dacl_offset != 0 {
            parse_dacl(base_addr, allocation, dacl_offset, header_size)?
        } else {
            (Vec::new(), header_size)
        };

        let mut sacl_end = None;
        if sacl_offset != 0 {
            let acl_header = size_of::<ACL>();
            let acl_min = sacl_offset
                .checked_add(acl_header)
                .ok_or_else(|| insecure("SACL offset overflows"))?;
            if acl_min > allocation {
                return Err(insecure("SACL header lies outside the descriptor"));
            }
            let acl_address = base_addr
                .checked_add(sacl_offset)
                .ok_or_else(|| insecure("SACL address overflows"))?;
            let acl: ACL = unsafe { read_unaligned(acl_address as *const ACL) };
            policy::check_acl_header_fields(acl.AclRevision, acl.Sbz1, acl.AclSize, acl.Sbz2)
                .map_err(|err| insecure(format!("SACL {err}")))?;
            let acl_size = usize::from(acl.AclSize);
            if acl_size < acl_header {
                return Err(insecure("SACL is smaller than its header"));
            }
            let acl_end_offset = sacl_offset
                .checked_add(acl_size)
                .ok_or_else(|| insecure("SACL end offset overflows"))?;
            if acl_end_offset > allocation {
                return Err(insecure("SACL extends past the descriptor allocation"));
            }
            // GetSecurityDescriptorLength may walk this ACL. Validate each
            // header/size within the bounded ACL even though the policy does
            // not consume SACL entries.
            let mut cursor = acl_min;
            for _ in 0..acl.AceCount {
                let header_end = cursor
                    .checked_add(size_of::<ACE_HEADER>())
                    .ok_or_else(|| insecure("SACL ACE header offset overflows"))?;
                if header_end > acl_end_offset {
                    return Err(insecure("SACL ACE header extends past the SACL"));
                }
                let ace_address = base_addr
                    .checked_add(cursor)
                    .ok_or_else(|| insecure("SACL ACE address overflows"))?;
                let ace: ACE_HEADER = unsafe { read_unaligned(ace_address as *const ACE_HEADER) };
                let size = usize::from(ace.AceSize);
                if size < size_of::<ACE_HEADER>() {
                    return Err(insecure("SACL ACE is smaller than its header"));
                }
                cursor = cursor
                    .checked_add(size)
                    .ok_or_else(|| insecure("SACL ACE end offset overflows"))?;
                if cursor > acl_end_offset {
                    return Err(insecure("SACL ACE extends past the SACL"));
                }
            }
            sacl_end = Some(acl_end_offset);
        }

        // Every structure that GetSecurityDescriptorLength may inspect has now
        // been bounded by the actual LocalAlloc size. Confirm the kernel's
        // logical extent fits that allocation, then re-check every end.
        let logical = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
        if logical < header_size || logical > allocation {
            return Err(insecure("security descriptor length is invalid"));
        }
        for (label, end) in [
            ("owner", owner_end),
            ("DACL", dacl_end),
            ("group", group_end.unwrap_or(header_size)),
            ("SACL", sacl_end.unwrap_or(header_size)),
        ] {
            if end > logical {
                return Err(insecure(format!(
                    "security descriptor {label} exceeds its logical extent"
                )));
            }
        }

        Ok(RawSecurity {
            owner,
            dacl_present,
            dacl_defaulted: header.Control & SE_DACL_DEFAULTED != 0,
            protected: header.Control & SE_DACL_PROTECTED != 0,
            aces,
        })
    }

    fn parse_sid_at(
        base: usize,
        allocation: usize,
        offset: usize,
        header_size: usize,
        what: &str,
    ) -> io::Result<OwnedSid> {
        if offset < header_size || !offset.is_multiple_of(4) {
            return Err(insecure(format!(
                "security descriptor {what} offset is invalid"
            )));
        }
        if offset >= allocation {
            return Err(insecure(format!(
                "security descriptor {what} lies outside its allocation"
            )));
        }
        let address = base
            .checked_add(offset)
            .ok_or_else(|| insecure("security descriptor SID address overflows"))?;
        let available = allocation - offset;
        OwnedSid::copy_from_bounded(address as PSID, available)
    }

    fn parse_dacl(
        base: usize,
        allocation: usize,
        offset: usize,
        header_size: usize,
    ) -> io::Result<(Vec<AceFacts>, usize)> {
        if offset < header_size || !offset.is_multiple_of(4) {
            return Err(insecure("security descriptor DACL offset is invalid"));
        }
        let acl_header = size_of::<ACL>();
        let acl_min = offset
            .checked_add(acl_header)
            .ok_or_else(|| insecure("DACL offset overflows"))?;
        if acl_min > allocation {
            return Err(insecure("DACL header lies outside the descriptor"));
        }
        let acl_address = base
            .checked_add(offset)
            .ok_or_else(|| insecure("DACL address overflows"))?;
        let acl: ACL = unsafe { read_unaligned(acl_address as *const ACL) };
        policy::check_acl_header_fields(acl.AclRevision, acl.Sbz1, acl.AclSize, acl.Sbz2)
            .map_err(|err| insecure(format!("DACL {err}")))?;
        let acl_size = usize::from(acl.AclSize);
        if acl_size < acl_header {
            return Err(insecure("DACL is smaller than its header"));
        }
        let acl_end_offset = offset
            .checked_add(acl_size)
            .ok_or_else(|| insecure("DACL end offset overflows"))?;
        if acl_end_offset > allocation {
            return Err(insecure("DACL extends past the descriptor allocation"));
        }

        let mut cursor = acl_min;
        let mut aces = Vec::with_capacity(usize::from(acl.AceCount));
        for _ in 0..acl.AceCount {
            let ace_header_end = cursor
                .checked_add(size_of::<ACE_HEADER>())
                .ok_or_else(|| insecure("DACL ACE header offset overflows"))?;
            if ace_header_end > acl_end_offset {
                return Err(insecure("DACL ACE header extends past the DACL"));
            }
            let ace_address = base
                .checked_add(cursor)
                .ok_or_else(|| insecure("DACL ACE address overflows"))?;
            let ace_header: ACE_HEADER =
                unsafe { read_unaligned(ace_address as *const ACE_HEADER) };
            let ace_size = usize::from(ace_header.AceSize);
            if ace_size < size_of::<ACE_HEADER>() {
                return Err(insecure("DACL ACE is smaller than its header"));
            }
            let next = cursor
                .checked_add(ace_size)
                .ok_or_else(|| insecure("DACL ACE end offset overflows"))?;
            if next > acl_end_offset {
                return Err(insecure("DACL ACE extends past the DACL"));
            }

            let mut mask = 0u32;
            let mut sid = Vec::new();
            if ace_header.AceType == policy::ACCESS_ALLOWED_ACE_TYPE {
                let fixed = size_of::<ACE_HEADER>() + size_of::<u32>();
                if ace_size < fixed + policy::MIN_SID_LEN {
                    return Err(insecure("DACL allow ACE is too small for its SID"));
                }
                mask = unsafe {
                    read_unaligned((ace_address + size_of::<ACE_HEADER>()) as *const u32)
                };
                let sid_offset = cursor
                    .checked_add(fixed)
                    .ok_or_else(|| insecure("DACL SID offset overflows"))?;
                let sid_address = base
                    .checked_add(sid_offset)
                    .ok_or_else(|| insecure("DACL SID address overflows"))?;
                let available = ace_size - fixed;
                let parsed = OwnedSid::copy_from_bounded(sid_address as PSID, available)?;
                if fixed + parsed.len() != ace_size {
                    return Err(insecure(
                        "DACL allow ACE has trailing or truncated SID bytes",
                    ));
                }
                sid = parsed.into_bytes();
            }

            aces.push(AceFacts {
                ace_type: ace_header.AceType,
                flags: ace_header.AceFlags,
                mask,
                sid,
            });
            cursor = next;
        }
        Ok((aces, acl_end_offset))
    }

    /// Owned SID bytes with 4-byte alignment for the Win32 SID layout.
    struct OwnedSid {
        words: Vec<u32>,
        len: usize,
    }

    impl OwnedSid {
        fn copy_from_bounded(psid: PSID, available: usize) -> io::Result<Self> {
            if psid.is_null() {
                return Err(insecure("SID pointer is null"));
            }
            if !(psid as usize).is_multiple_of(4) {
                return Err(insecure("SID pointer is not DWORD aligned"));
            }
            if available < policy::SID_FIXED_HEADER_LEN {
                return Err(insecure("SID storage is smaller than the fixed SID header"));
            }
            let revision = unsafe { read_unaligned(psid.cast::<u8>()) };
            let count = unsafe { read_unaligned(psid.cast::<u8>().add(1)) };
            if revision != 1 || count == 0 {
                return Err(insecure("SID revision or subauthority count is invalid"));
            }
            // A SID is exactly: revision/count/authority (8 bytes) followed by
            // `SubAuthorityCount` little-endian DWORDs.
            let len = policy::sid_total_len(count)
                .ok_or_else(|| insecure("SID subauthority count is invalid"))?;
            if !(policy::MIN_SID_LEN..=policy::MAX_SID_LEN).contains(&len) || len > available {
                return Err(insecure("SID length exceeds its fixed or available bound"));
            }
            let mut words = vec![0u32; len / 4];
            if unsafe { CopySid(len as u32, words.as_mut_ptr().cast::<c_void>(), psid) } == 0 {
                return Err(last_error("CopySid"));
            }
            let copied = words.as_mut_ptr().cast::<c_void>();
            if unsafe { IsValidSid(copied) } == 0 {
                return Err(insecure("SID is invalid"));
            }
            // Verify that the copied bytes have the documented total length.
            let copied_len = unsafe { GetLengthSid(copied) };
            if usize::try_from(copied_len).ok() != Some(len) {
                return Err(insecure("copied SID length is inconsistent"));
            }
            Ok(Self { words, len })
        }

        fn as_bytes(&self) -> &[u8] {
            // SAFETY: words is a live allocation of at least `len` bytes and
            // `len` was validated as a multiple of four.
            unsafe { slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
        }

        fn as_ptr(&self) -> PSID {
            self.words.as_ptr().cast_mut().cast::<c_void>()
        }

        fn len(&self) -> usize {
            self.len
        }

        fn into_bytes(self) -> Vec<u8> {
            self.as_bytes().to_vec()
        }
    }

    struct ProcessToken(HANDLE);

    /// The current handle's effective token: the thread token when the thread
    /// is impersonating, otherwise the process token. Using the effective token
    /// keeps the account identity aligned with the owner Windows assigns to
    /// objects created by the impersonated context.
    impl ProcessToken {
        fn open_effective() -> io::Result<Self> {
            let mut token: HANDLE = null_mut();
            let result = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
            if result != 0 {
                if token.is_null() {
                    return Err(insecure("OpenThreadToken returned a null handle"));
                }
                return Ok(Self(token));
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
                return Err(io::Error::new(
                    error.kind(),
                    format!("cannot open the current thread token: {error}"),
                ));
            }

            let result = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
            if result == 0 {
                return Err(last_error("OpenProcessToken"));
            }
            if token.is_null() {
                return Err(insecure("OpenProcessToken returned a null handle"));
            }
            Ok(Self(token))
        }
    }

    impl Drop for ProcessToken {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the token handle is uniquely owned by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn current_account_sid() -> io::Result<Vec<u8>> {
        let token = ProcessToken::open_effective()?;
        let mut needed = 0u32;
        let first = unsafe {
            windows_sys::Win32::Security::GetTokenInformation(
                token.0,
                TokenUser,
                null_mut(),
                0,
                &mut needed,
            )
        };
        if first == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(io::Error::other(format!(
                    "cannot size the effective token user information: {error}"
                )));
            }
        }
        if needed == 0 {
            return Err(insecure("effective token user information is empty"));
        }
        let words = usize::try_from(needed)
            .ok()
            .and_then(|bytes| bytes.checked_add(7))
            .map(|bytes| bytes / 8)
            .filter(|words| *words > 0)
            .ok_or_else(|| insecure("effective token user information size overflows"))?;
        let mut buffer = vec![0u64; words];
        let mut written = 0u32;
        let result = unsafe {
            windows_sys::Win32::Security::GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer_size_for_slice(&buffer),
                &mut written,
            )
        };
        if result == 0 {
            return Err(last_error("GetTokenInformation(TokenUser)"));
        }
        let written = usize::try_from(written)
            .map_err(|_| insecure("effective token user information length is too large"))?;
        let sid = token_user_sid(&buffer, written)?;

        reject_non_account_authority(&sid)?;
        ensure_resolvable_user(&sid)?;
        Ok(sid.into_bytes())
    }

    fn token_user_sid(buffer: &[u64], written: usize) -> io::Result<OwnedSid> {
        let capacity = buffer
            .len()
            .checked_mul(size_of::<u64>())
            .ok_or_else(|| insecure("effective token buffer size overflows"))?;
        if written == 0 || written > capacity {
            return Err(insecure(
                "effective token information is empty or exceeds its buffer",
            ));
        }
        if written < size_of::<TOKEN_USER>() {
            return Err(insecure(
                "effective token information is smaller than TOKEN_USER",
            ));
        }
        let base = buffer.as_ptr() as usize;
        let end = base
            .checked_add(written)
            .ok_or_else(|| insecure("effective token information range overflows"))?;
        let user: TOKEN_USER = unsafe { read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
        let sid_addr = user.User.Sid as usize;
        let minimum_sid_addr = base
            .checked_add(size_of::<TOKEN_USER>())
            .ok_or_else(|| insecure("effective token SID minimum address overflows"))?;
        if sid_addr < minimum_sid_addr || sid_addr >= end {
            return Err(insecure(
                "effective token SID pointer is outside the returned byte range",
            ));
        }
        if !sid_addr.is_multiple_of(4) {
            return Err(insecure("effective token SID pointer is not DWORD aligned"));
        }
        let available = end - sid_addr;
        OwnedSid::copy_from_bounded(user.User.Sid, available)
    }

    fn buffer_size_for_slice<T>(buffer: &[T]) -> u32 {
        let bytes = buffer.len().saturating_mul(size_of::<T>());
        u32::try_from(bytes).unwrap_or(u32::MAX)
    }

    fn reject_non_account_authority(sid: &OwnedSid) -> io::Result<()> {
        const NT_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 5];
        // Null (0), world (1), app-container/capability (15), and mandatory
        // label (16) authorities are never an interactive user account.
        const NON_ACCOUNT_AUTHORITIES: [[u8; 6]; 4] = [
            [0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 1],
            [0, 0, 0, 0, 0, 15],
            [0, 0, 0, 0, 0, 16],
        ];
        let authority_ptr = unsafe { GetSidIdentifierAuthority(sid.as_ptr()) };
        if authority_ptr.is_null() {
            return Err(insecure("cannot read the account SID authority"));
        }
        let authority = unsafe { (*authority_ptr).Value };
        if NON_ACCOUNT_AUTHORITIES.contains(&authority) {
            return Err(insecure(
                "effective token user SID is not a real account SID",
            ));
        }
        if authority != NT_AUTHORITY {
            return Ok(());
        }
        let count_ptr = unsafe { GetSidSubAuthorityCount(sid.as_ptr()) };
        if count_ptr.is_null() {
            return Err(insecure("cannot read the account SID subauthority count"));
        }
        let count = unsafe { *count_ptr };
        if count >= 2 {
            let first_ptr = unsafe { GetSidSubAuthority(sid.as_ptr(), 0) };
            if first_ptr.is_null() {
                return Err(insecure("cannot read the account SID subauthority"));
            }
            if unsafe { *first_ptr } == 5 {
                return Err(insecure(
                    "effective token user SID is a logon-session SID, not an account",
                ));
            }
        }
        Ok(())
    }

    fn ensure_resolvable_user(sid: &OwnedSid) -> io::Result<()> {
        let mut name_len = 0u32;
        let mut domain_len = 0u32;
        let mut sid_type = 0;
        let first = unsafe {
            LookupAccountSidW(
                null(),
                sid.as_ptr(),
                null_mut(),
                &mut name_len,
                null_mut(),
                &mut domain_len,
                &mut sid_type,
            )
        };
        if first == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(insecure(format!(
                    "effective token user SID is not resolvable: {error}"
                )));
            }
        }
        let mut name = vec![0u16; usize::try_from(name_len).unwrap_or(0).max(1)];
        let mut domain = vec![0u16; usize::try_from(domain_len).unwrap_or(0).max(1)];
        let result = unsafe {
            LookupAccountSidW(
                null(),
                sid.as_ptr(),
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut sid_type,
            )
        };
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NONE_MAPPED as i32) {
                return Err(insecure(
                    "effective token user SID is not mapped to an account",
                ));
            }
            return Err(insecure(format!(
                "cannot resolve the effective token user SID: {error}"
            )));
        }
        if sid_type != SidTypeUser {
            return Err(insecure(
                "effective token user SID is not a user account SID",
            ));
        }
        Ok(())
    }

    fn insecure(reason: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, reason.into())
    }

    fn unsupported(reason: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, reason.into())
    }

    fn invalid_input(reason: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, reason.into())
    }

    fn last_error(context: &str) -> io::Error {
        let source = io::Error::last_os_error();
        let kind = match source
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
        {
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED) => {
                io::ErrorKind::Unsupported
            }
            _ => source.kind(),
        };
        io::Error::new(kind, format!("{context}: {source}"))
    }

    fn win32_error_code(context: &str, code: u32) -> io::Error {
        let source = io::Error::from_raw_os_error(code as i32);
        let kind = match code {
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED => {
                io::ErrorKind::Unsupported
            }
            ERROR_INVALID_PARAMETER => io::ErrorKind::InvalidInput,
            _ => source.kind(),
        };
        io::Error::new(kind, format!("{context}: {source}"))
    }

    // These layouts are native Win32 ABI contracts, not Rust-only shapes.
    // Compile-time checks catch a windows-sys ABI change without a live host.
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<FILE_ID_INFO>() == 24);
        assert!(size_of::<FILE_STANDARD_INFO>() == 24);
        assert!(size_of::<FILE_ATTRIBUTE_TAG_INFO>() == 8);
        assert!(size_of::<ACL>() == 8);
        assert!(size_of::<ACCESS_ALLOWED_ACE>() == 12);
        assert!(size_of::<SECURITY_DESCRIPTOR_RELATIVE>() == 20);
        assert!(size_of::<FileFsDeviceInformation>() == 8);
        assert!(size_of::<IO_STATUS_BLOCK>() == 16);
    };

    /// Native fixtures. ACL variants are installed by pathname only to build
    /// synthetic test objects; production validation above is exclusively
    /// handle-based and never consults a path.
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs::{self, File, OpenOptions};
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
        use windows_sys::Win32::Security::{
            ACL_REVISION, AddAccessAllowedAceEx, AddAccessDeniedAceEx, CreateWellKnownSid,
            InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
            UNPROTECTED_DACL_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
            WinWorldSid,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            READ_CONTROL, SYNCHRONIZE,
        };

        static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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
                    "ferun-audit-windows-test-{}-{}",
                    std::process::id(),
                    TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                );
                let path = base.join(unique);
                fs::create_dir(&path).expect("create synthetic audit test directory");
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

        struct AlignedSid {
            words: Vec<u32>,
            len: usize,
        }

        impl AlignedSid {
            fn well_known(kind: i32) -> Self {
                let mut words = vec![0u32; (SECURITY_MAX_SID_SIZE as usize) / 4];
                let mut len = SECURITY_MAX_SID_SIZE;
                let result = unsafe {
                    CreateWellKnownSid(
                        kind,
                        null_mut(),
                        words.as_mut_ptr().cast::<c_void>(),
                        &mut len,
                    )
                };
                assert_ne!(
                    result,
                    0,
                    "CreateWellKnownSid: {}",
                    io::Error::last_os_error()
                );
                Self {
                    words,
                    len: len as usize,
                }
            }

            fn from_bytes(bytes: &[u8]) -> Self {
                assert!(
                    bytes.len().is_multiple_of(4) && bytes.len() <= SECURITY_MAX_SID_SIZE as usize
                );
                let mut words = vec![0u32; bytes.len() / 4];
                for (index, chunk) in bytes.chunks_exact(4).enumerate() {
                    words[index] = u32::from_le_bytes(chunk.try_into().unwrap());
                }
                Self {
                    words,
                    len: bytes.len(),
                }
            }

            fn ptr(&self) -> PSID {
                self.words.as_ptr().cast_mut().cast::<c_void>()
            }

            fn len(&self) -> usize {
                self.len
            }

            fn bytes(&self) -> &[u8] {
                unsafe { slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
            }
        }

        struct AclBuffer {
            words: Vec<u32>,
        }

        impl AclBuffer {
            fn new() -> Self {
                let mut words = vec![0u32; 256];
                let result = unsafe {
                    InitializeAcl(
                        words.as_mut_ptr().cast::<ACL>(),
                        buffer_size_for_slice(&words),
                        ACL_REVISION,
                    )
                };
                assert_ne!(result, 0, "InitializeAcl: {}", io::Error::last_os_error());
                Self { words }
            }

            fn acl(&self) -> *const ACL {
                self.words.as_ptr().cast::<ACL>()
            }

            fn acl_mut(&mut self) -> *mut ACL {
                self.words.as_mut_ptr().cast::<ACL>()
            }

            fn add_allow(&mut self, flags: u32, mask: u32, sid: &AlignedSid) {
                let result = unsafe {
                    AddAccessAllowedAceEx(self.acl_mut(), ACL_REVISION, flags, mask, sid.ptr())
                };
                assert_ne!(
                    result,
                    0,
                    "AddAccessAllowedAceEx: {}",
                    io::Error::last_os_error()
                );
            }

            fn add_deny(&mut self, mask: u32, sid: &AlignedSid) {
                let result = unsafe {
                    AddAccessDeniedAceEx(self.acl_mut(), ACL_REVISION, 0, mask, sid.ptr())
                };
                assert_ne!(
                    result,
                    0,
                    "AddAccessDeniedAceEx: {}",
                    io::Error::last_os_error()
                );
            }
        }

        fn wide(path: &Path) -> Vec<u16> {
            use std::os::windows::ffi::OsStrExt;
            path.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        }

        fn apply_security(
            path: &Path,
            owner: &AlignedSid,
            acl: Option<&AclBuffer>,
            protected: bool,
        ) {
            let dacl_flag = if protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            let status = unsafe {
                SetNamedSecurityInfoW(
                    wide(path).as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | dacl_flag,
                    owner.ptr(),
                    null_mut(),
                    acl.map_or(null(), AclBuffer::acl),
                    null_mut(),
                )
            };
            assert_eq!(
                status,
                ERROR_SUCCESS,
                "SetNamedSecurityInfoW: {}",
                io::Error::from_raw_os_error(status as i32)
            );
        }

        fn private_acl(account: &AlignedSid) -> AclBuffer {
            let mut acl = AclBuffer::new();
            acl.add_allow(0, FILE_ALL_ACCESS, account);
            acl.add_allow(
                0,
                FILE_ALL_ACCESS,
                &AlignedSid::well_known(WinLocalSystemSid),
            );
            acl.add_allow(
                0,
                FILE_ALL_ACCESS,
                &AlignedSid::well_known(WinBuiltinAdministratorsSid),
            );
            acl
        }

        fn open_file_handle(path: &Path) -> File {
            let mut options = OpenOptions::new();
            options
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            options.open(path).expect("open synthetic audit file")
        }

        fn open_directory_handle(path: &Path) -> File {
            let mut options = OpenOptions::new();
            options
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            options.open(path).expect("open synthetic audit directory")
        }

        fn account_sid() -> AlignedSid {
            AlignedSid::from_bytes(&current_account_sid().expect("current account SID"))
        }

        #[test]
        fn current_account_sid_is_a_real_resolvable_user() {
            current_account_sid().expect("the test process must have a user account SID");
        }

        #[test]
        fn sid_total_length_uses_eight_byte_fixed_header() {
            let sid = AlignedSid::well_known(WinBuiltinAdministratorsSid);
            let parsed = OwnedSid::copy_from_bounded(sid.ptr(), sid.len())
                .expect("well-known SID must fit its own byte length");
            assert_eq!(parsed.len(), sid.len());
            assert_eq!(parsed.as_bytes(), sid.bytes());
        }

        #[test]
        fn sid_parser_rejects_misaligned_and_truncated_storage() {
            let sid = AlignedSid::well_known(WinBuiltinAdministratorsSid);

            let misaligned = unsafe { sid.ptr().cast::<u8>().add(1) }.cast::<c_void>();
            assert!(
                OwnedSid::copy_from_bounded(misaligned, sid.len()).is_err(),
                "a non-DWORD-aligned SID pointer must be refused"
            );

            assert!(
                OwnedSid::copy_from_bounded(sid.ptr(), sid.len() - 1).is_err(),
                "a truncated SID range must be refused"
            );
        }

        #[test]
        fn token_sid_parser_requires_pointer_inside_returned_range() {
            use std::ptr::{copy_nonoverlapping, write_unaligned};
            use windows_sys::Win32::Security::SID_AND_ATTRIBUTES;

            let sid = AlignedSid::well_known(WinBuiltinAdministratorsSid);
            let mut words = vec![0u64; 16];
            let base = words.as_ptr() as usize;
            let sid_offset = 64usize;
            unsafe {
                copy_nonoverlapping(
                    sid.bytes().as_ptr(),
                    words.as_mut_ptr().cast::<u8>().add(sid_offset),
                    sid.len(),
                );
            }
            let valid = TOKEN_USER {
                User: SID_AND_ATTRIBUTES {
                    Sid: (base + sid_offset) as PSID,
                    Attributes: 0,
                },
            };
            unsafe {
                write_unaligned(words.as_mut_ptr().cast::<TOKEN_USER>(), valid);
            }
            let parsed = token_user_sid(&words, sid_offset + sid.len())
                .expect("in-range token SID must parse");
            assert_eq!(parsed.as_bytes(), sid.bytes());

            let outside = TOKEN_USER {
                User: SID_AND_ATTRIBUTES {
                    Sid: (base + words.len() * size_of::<u64>() + 16) as PSID,
                    Attributes: 0,
                },
            };
            unsafe {
                write_unaligned(words.as_mut_ptr().cast::<TOKEN_USER>(), outside);
            }
            assert!(
                token_user_sid(&words, sid_offset + sid.len()).is_err(),
                "a SID pointer outside the returned range must be refused"
            );

            let into_header = TOKEN_USER {
                User: SID_AND_ATTRIBUTES {
                    Sid: base as PSID,
                    Attributes: 0,
                },
            };
            unsafe {
                write_unaligned(words.as_mut_ptr().cast::<TOKEN_USER>(), into_header);
            }
            assert!(
                token_user_sid(&words, sid_offset + sid.len()).is_err(),
                "a SID pointer before TOKEN_USER must be refused"
            );

            let truncated_offset = words.len() * size_of::<u64>() - 8;
            unsafe {
                *((base + truncated_offset) as *mut u8) = 1;
                *((base + truncated_offset + 1) as *mut u8) = 2;
            }
            let truncated = TOKEN_USER {
                User: SID_AND_ATTRIBUTES {
                    Sid: (base + truncated_offset) as PSID,
                    Attributes: 0,
                },
            };
            unsafe {
                write_unaligned(words.as_mut_ptr().cast::<TOKEN_USER>(), truncated);
            }
            assert!(
                token_user_sid(&words, words.len() * size_of::<u64>()).is_err(),
                "a SID whose claimed length exceeds the returned range must be refused"
            );
        }

        #[test]
        fn get_security_info_returns_self_relative_descriptor() {
            use windows_sys::Win32::Security::GetSecurityDescriptorControl;

            let dir = TestDir::new();
            let path = dir.path().join("audit.jsonl");
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            let status = unsafe {
                GetSecurityInfo(
                    handle.as_raw_handle() as HANDLE,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut descriptor,
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            assert!(!descriptor.is_null());
            let mut control = 0u16;
            let mut revision = 0u32;
            assert_ne!(
                unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) },
                0
            );
            assert_eq!(revision, SECURITY_DESCRIPTOR_REVISION);
            assert_ne!(
                control & SE_SELF_RELATIVE,
                0,
                "GetSecurityInfo must return a self-relative descriptor"
            );
            unsafe {
                LocalFree(descriptor as HLOCAL);
            }
        }

        #[test]
        fn self_relative_dacl_parser_rejects_truncated_and_inconsistent_ranges() {
            use std::ptr::write_unaligned;

            let mut words = vec![0u64; 32];
            let base = words.as_mut_ptr() as usize;
            let acl_offset = 32usize;
            let ace_offset = acl_offset + size_of::<ACL>();
            let header_size = size_of::<SECURITY_DESCRIPTOR_RELATIVE>();
            let actor_sid = policy::ADMINISTRATORS_SID;
            let ace_size = size_of::<ACE_HEADER>() + size_of::<u32>() + actor_sid.len();
            let acl_size = size_of::<ACL>() + ace_size;
            unsafe {
                write_unaligned(
                    (base + acl_offset) as *mut ACL,
                    ACL {
                        AclRevision: 2,
                        Sbz1: 0,
                        AclSize: acl_size as u16,
                        AceCount: 1,
                        Sbz2: 0,
                    },
                );
                write_unaligned(
                    (base + ace_offset) as *mut ACE_HEADER,
                    ACE_HEADER {
                        AceType: policy::ACCESS_ALLOWED_ACE_TYPE,
                        AceFlags: 0,
                        AceSize: ace_size as u16,
                    },
                );
                write_unaligned(
                    (base + ace_offset + size_of::<ACE_HEADER>()) as *mut u32,
                    FILE_ALL_ACCESS,
                );
                std::ptr::copy_nonoverlapping(
                    actor_sid.as_ptr(),
                    (base + ace_offset + size_of::<ACE_HEADER>() + size_of::<u32>()) as *mut u8,
                    actor_sid.len(),
                );
            }
            let logical = acl_offset + acl_size;
            let (parsed, dacl_end) = parse_dacl(
                base,
                words.len() * size_of::<u64>(),
                acl_offset,
                header_size,
            )
            .expect("well-formed self-relative DACL");
            assert_eq!(dacl_end, logical);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].sid, actor_sid);
            assert_eq!(parsed[0].mask, FILE_ALL_ACCESS);

            // A truncated allocation must be refused.
            assert!(parse_dacl(base, logical - 1, acl_offset, header_size).is_err());

            // An ACL size that does not contain the declared ACE is refused.
            unsafe {
                write_unaligned(
                    (base + acl_offset) as *mut ACL,
                    ACL {
                        AclRevision: 2,
                        Sbz1: 0,
                        AclSize: (acl_size - 1) as u16,
                        AceCount: 1,
                        Sbz2: 0,
                    },
                );
            }
            assert!(
                parse_dacl(
                    base,
                    words.len() * size_of::<u64>(),
                    acl_offset,
                    header_size
                )
                .is_err()
            );

            // A SID whose claimed total length exceeds its ACE is refused.
            unsafe {
                write_unaligned(
                    (base + acl_offset) as *mut ACL,
                    ACL {
                        AclRevision: 2,
                        Sbz1: 0,
                        AclSize: acl_size as u16,
                        AceCount: 1,
                        Sbz2: 0,
                    },
                );
                write_unaligned(
                    (base + ace_offset + size_of::<ACE_HEADER>() + size_of::<u32>() + 1) as *mut u8,
                    15,
                );
            }
            assert!(
                parse_dacl(
                    base,
                    words.len() * size_of::<u64>(),
                    acl_offset,
                    header_size
                )
                .is_err()
            );
        }

        #[test]
        fn device_information_proves_local_disk_filesystem() {
            let dir = TestDir::new();
            let path = dir.path().join("audit.jsonl");
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            let device = query_device_information(handle.as_raw_handle() as HANDLE)
                .expect("same-handle device information");
            assert_eq!(device.device_type, policy::FILE_DEVICE_DISK_VALUE);
            assert_eq!(
                device.characteristics & policy::FILE_REMOTE_OR_REDIRECTED_CHARACTERISTICS,
                0
            );
        }

        #[test]
        fn accepts_private_protected_file() {
            let dir = TestDir::new();
            let path = dir.path().join("audit.jsonl");
            let account = account_sid();
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            apply_security(&path, &account, Some(&private_acl(&account)), true);
            let trusted = validate_file(handle.as_raw_handle() as HANDLE).expect("private file");
            assert_eq!(trusted.kind(), HandleKind::File);
            assert_eq!(trusted.account_sid(), account.bytes());
            trusted
                .revalidate(handle.as_raw_handle() as HANDLE)
                .expect("same handle revalidates");
        }

        #[test]
        fn rejects_null_dacl_and_empty_dacl() {
            let dir = TestDir::new();
            let account = account_sid();

            let null_path = dir.path().join("null.jsonl");
            fs::write(&null_path, b"").unwrap();
            let null_handle = open_file_handle(&null_path);
            apply_security(&null_path, &account, None, false);
            let error = validate_file(null_handle.as_raw_handle() as HANDLE)
                .expect_err("null DACL must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");

            let empty_path = dir.path().join("empty.jsonl");
            fs::write(&empty_path, b"").unwrap();
            let empty_handle = open_file_handle(&empty_path);
            let empty = AclBuffer::new();
            apply_security(&empty_path, &account, Some(&empty), true);
            let error = validate_file(empty_handle.as_raw_handle() as HANDLE)
                .expect_err("empty DACL must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }

        #[test]
        fn rejects_unprotected_dacl() {
            let dir = TestDir::new();
            let account = account_sid();
            let path = dir.path().join("audit.jsonl");
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            let acl = private_acl(&account);
            apply_security(&path, &account, Some(&acl), false);
            let error = validate_file(handle.as_raw_handle() as HANDLE)
                .expect_err("unprotected DACL must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert!(
                error.to_string().contains("not protected"),
                "unexpected error: {error}"
            );
        }

        #[test]
        fn rejects_unknown_principal_in_protected_dacl() {
            let dir = TestDir::new();
            let account = account_sid();
            let path = dir.path().join("audit.jsonl");
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            let mut acl = private_acl(&account);
            acl.add_allow(0, FILE_ALL_ACCESS, &AlignedSid::well_known(WinWorldSid));
            apply_security(&path, &account, Some(&acl), true);
            let error = validate_file(handle.as_raw_handle() as HANDLE)
                .expect_err("Everyone ACE must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert!(
                error.to_string().contains("principal"),
                "unexpected error: {error}"
            );
        }

        #[test]
        fn rejects_deny_ace_and_empty_mask() {
            let dir = TestDir::new();
            let account = account_sid();

            let deny_path = dir.path().join("deny.jsonl");
            fs::write(&deny_path, b"").unwrap();
            let deny_handle = open_file_handle(&deny_path);
            let mut deny_acl = private_acl(&account);
            deny_acl.add_deny(FILE_ALL_ACCESS, &AlignedSid::well_known(WinWorldSid));
            apply_security(&deny_path, &account, Some(&deny_acl), true);
            let error = validate_file(deny_handle.as_raw_handle() as HANDLE)
                .expect_err("deny ACE must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");

            let zero_path = dir.path().join("zero.jsonl");
            fs::write(&zero_path, b"").unwrap();
            let zero_handle = open_file_handle(&zero_path);
            let mut zero_acl = private_acl(&account);
            zero_acl.add_allow(0, 0, &account);
            apply_security(&zero_path, &account, Some(&zero_acl), true);
            let error = validate_file(zero_handle.as_raw_handle() as HANDLE)
                .expect_err("zero mask must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }

        #[test]
        fn rejects_multi_link_file() {
            let dir = TestDir::new();
            let account = account_sid();
            let path = dir.path().join("audit.jsonl");
            let link = dir.path().join("audit-link.jsonl");
            fs::write(&path, b"").unwrap();
            let handle = open_file_handle(&path);
            apply_security(&path, &account, Some(&private_acl(&account)), true);
            if let Err(error) = fs::hard_link(&path, &link) {
                eprintln!("LIMITATION: hard link fixture unavailable: {error}");
                return;
            }
            let error =
                validate_file(handle.as_raw_handle() as HANDLE).expect_err("multi-link file");
            assert!(
                error.to_string().contains("single-link"),
                "unexpected error: {error}"
            );
        }

        #[test]
        fn rejects_final_reparse_point() {
            use std::os::windows::fs::symlink_file;

            let dir = TestDir::new();
            let target = dir.path().join("target.jsonl");
            let link = dir.path().join("link.jsonl");
            fs::write(&target, b"").unwrap();
            if let Err(error) = symlink_file(&target, &link) {
                eprintln!("LIMITATION: file symlink fixture unavailable: {error}");
                return;
            }
            let mut options = OpenOptions::new();
            options
                .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
            let handle = options.open(&link).expect("open reparse point itself");
            let error = validate_file(handle.as_raw_handle() as HANDLE)
                .expect_err("reparse point must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }

        #[test]
        fn accepts_private_directory_and_rejects_world_directory() {
            let dir = TestDir::new();
            let account = account_sid();
            let state = dir.path().join("state");
            fs::create_dir(&state).unwrap();
            let handle = open_directory_handle(&state);
            let mut acl = private_acl(&account);
            acl.add_allow(
                0x03,
                FILE_ALL_ACCESS,
                &AlignedSid::well_known(WinBuiltinAdministratorsSid),
            );
            apply_security(&state, &account, Some(&acl), true);
            let trusted =
                validate_directory(handle.as_raw_handle() as HANDLE).expect("private directory");
            assert_eq!(trusted.kind(), HandleKind::Directory);

            let world = dir.path().join("world");
            fs::create_dir(&world).unwrap();
            let world_handle = open_directory_handle(&world);
            let mut world_acl = private_acl(&account);
            world_acl.add_allow(0, FILE_ALL_ACCESS, &AlignedSid::well_known(WinWorldSid));
            apply_security(&world, &account, Some(&world_acl), true);
            let error = validate_directory(world_handle.as_raw_handle() as HANDLE)
                .expect_err("world-accessible directory must be refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }
    }
}

#[cfg(windows)]
pub use native::{HandleIdentity, TrustedHandle, validate_directory, validate_file};
