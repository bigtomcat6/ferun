//! Pure, byte-preserving Cargo profile edits for slim debuginfo.
//!
//! The managed block is exactly the public PR5 heredoc, including its final
//! LF, and its SHA-256 is pinned by [`MANAGED_BLOCK_SHA256`]. Existing bytes are
//! never reformatted: the block is appended after the last existing byte and
//! removal deletes only the exact receipt sequence. A file without a final
//! newline keeps that property. Existing effective `profile.dev` settings are
//! refused rather than merged, so Ferun never silently changes a user profile.
//! The caller owns all filesystem reads and writes.

use super::sha256;

/// Opening sentinel of the managed block.
pub const BEGIN_MARKER: &str = "# >>> ferun-managed slim-debuginfo v1 begin >>>";
/// Closing sentinel of the managed block.
pub const END_MARKER: &str = "# <<< ferun-managed slim-debuginfo v1 end <<<";

/// Exact managed block from the public PR5 scenario heredoc (LF newlines).
pub const MANAGED_BLOCK: &[u8] = b"# >>> ferun-managed slim-debuginfo v1 begin >>>\n\
[profile.dev]\n\
debug = \"line-tables-only\"\n\
\n\
[profile.dev.package.\"*\"]\n\
debug = false\n\
# <<< ferun-managed slim-debuginfo v1 end <<<\n";

/// SHA-256 of [`MANAGED_BLOCK`]; pinned by the shared contract.
pub const MANAGED_BLOCK_SHA256: &str =
    "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24";

const RESERVED_MARKER_TOKEN: &str = "ferun-managed slim-debuginfo v1";

/// Exact bytes added by an install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileReceipt {
    /// Complete appended sequence, including any separator before the block.
    pub inserted: Vec<u8>,
    /// Whether install started from no file at all.
    pub original_was_absent: bool,
}

/// A planned install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    /// Complete replacement contents.
    pub contents: Vec<u8>,
    /// Receipt required for exact removal.
    pub receipt: ProfileReceipt,
}

/// A planned uninstall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Complete replacement contents.
    pub contents: Vec<u8>,
    /// True only when the exact no-file state is restored.
    pub file_absent_after: bool,
}

/// A refused profile edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    InvalidUtf8,
    InvalidToml(String),
    ConflictingProfileDev,
    MarkerConflict,
    MalformedMarkers,
    InvalidReceipt,
    MissingBlock,
    BlockModified,
    RemovalWouldInvalidateToml,
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUtf8 => write!(f, "Cargo config is not UTF-8"),
            Self::InvalidToml(message) => write!(f, "invalid Cargo config TOML: {message}"),
            Self::ConflictingProfileDev => write!(
                f,
                "refusing to edit an existing effective profile.dev table; \
                 remove it or rerun with --no-slim-debuginfo"
            ),
            Self::MarkerConflict => write!(f, "ferun slim-debuginfo block is already present"),
            Self::MalformedMarkers => {
                write!(
                    f,
                    "ferun slim-debuginfo markers are malformed or duplicated"
                )
            }
            Self::InvalidReceipt => write!(f, "receipt does not describe the ferun-managed block"),
            Self::MissingBlock => write!(f, "ferun slim-debuginfo block is not present"),
            Self::BlockModified => write!(
                f,
                "ferun slim-debuginfo block was modified; leaving user edits untouched"
            ),
            Self::RemovalWouldInvalidateToml => write!(
                f,
                "removing the ferun slim-debuginfo block would leave invalid TOML"
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

/// Verify the pinned public block itself.
pub fn verify_public_block() -> bool {
    sha256::digest_hex(MANAGED_BLOCK) == MANAGED_BLOCK_SHA256
}

/// Plan the default slim-debuginfo edit.
pub fn install_slim_debuginfo(original: Option<&[u8]>) -> Result<InstallPlan, ProfileError> {
    let original_was_absent = original.is_none();
    let original = original.unwrap_or(&[]);
    let text = std::str::from_utf8(original).map_err(|_| ProfileError::InvalidUtf8)?;

    match scan_markers(text) {
        MarkerScan::None => {}
        MarkerScan::Exact => return Err(ProfileError::MarkerConflict),
        MarkerScan::Malformed => return Err(ProfileError::MalformedMarkers),
    }

    let value = parse_toml(original)?;
    refuse_existing_profile_dev(&value)?;

    let mut inserted = insertion_prefix(original);
    inserted.extend_from_slice(MANAGED_BLOCK);

    let mut contents = Vec::with_capacity(original.len() + inserted.len());
    contents.extend_from_slice(original);
    contents.extend_from_slice(&inserted);
    parse_toml(&contents)?;

    Ok(InstallPlan {
        contents,
        receipt: ProfileReceipt {
            inserted,
            original_was_absent,
        },
    })
}

/// Plan removal of the exact block described by `receipt`.
pub fn uninstall_slim_debuginfo(
    current: &[u8],
    receipt: &ProfileReceipt,
) -> Result<UninstallPlan, ProfileError> {
    validate_receipt(receipt)?;
    let text = std::str::from_utf8(current).map_err(|_| ProfileError::InvalidUtf8)?;
    let markers = scan_markers(text);
    if markers == MarkerScan::Malformed {
        return Err(ProfileError::MalformedMarkers);
    }
    parse_toml(current)?;
    if markers == MarkerScan::None {
        return Err(ProfileError::MissingBlock);
    }

    let start = find_subslice(current, &receipt.inserted).ok_or(ProfileError::BlockModified)?;
    let end = start + receipt.inserted.len();
    let mut contents = Vec::with_capacity(current.len() - receipt.inserted.len());
    contents.extend_from_slice(&current[..start]);
    contents.extend_from_slice(&current[end..]);

    if parse_toml(&contents).is_err() {
        return Err(ProfileError::RemovalWouldInvalidateToml);
    }

    Ok(UninstallPlan {
        file_absent_after: receipt.original_was_absent && contents.is_empty(),
        contents,
    })
}

/// Bytes that terminate an unterminated final line and separate the document
/// from the pinned LF block. An empty or already separated file needs none.
fn insertion_prefix(original: &[u8]) -> Vec<u8> {
    if original.is_empty() {
        return Vec::new();
    }
    if original.ends_with(b"\n\n") || original.ends_with(b"\r\n\r\n") {
        Vec::new()
    } else if original.ends_with(b"\n") {
        b"\n".to_vec()
    } else {
        b"\n\n".to_vec()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerScan {
    None,
    Exact,
    Malformed,
}

fn scan_markers(text: &str) -> MarkerScan {
    let mut begins = 0usize;
    let mut ends = 0usize;
    let mut begin_position = None;
    let mut end_position = None;
    let mut malformed = false;

    for (position, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line == BEGIN_MARKER {
            begins += 1;
            begin_position.get_or_insert(position);
        } else if line == END_MARKER {
            ends += 1;
            end_position.get_or_insert(position);
        } else if line.contains(RESERVED_MARKER_TOKEN) {
            malformed = true;
        }
    }

    let has_marker_text = malformed || begins > 0 || ends > 0;
    let exact = !malformed
        && begins == 1
        && ends == 1
        && matches!((begin_position, end_position), (Some(begin), Some(end)) if begin < end);

    if exact {
        MarkerScan::Exact
    } else if has_marker_text {
        MarkerScan::Malformed
    } else {
        MarkerScan::None
    }
}

fn parse_toml(bytes: &[u8]) -> Result<toml::Value, ProfileError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProfileError::InvalidUtf8)?;
    toml::from_str(text).map_err(|error| ProfileError::InvalidToml(error.to_string()))
}

fn refuse_existing_profile_dev(value: &toml::Value) -> Result<(), ProfileError> {
    let Some(profile) = value.get("profile") else {
        return Ok(());
    };
    let profile = profile
        .as_table()
        .ok_or(ProfileError::ConflictingProfileDev)?;
    if profile.contains_key("dev") {
        return Err(ProfileError::ConflictingProfileDev);
    }
    Ok(())
}

fn validate_receipt(receipt: &ProfileReceipt) -> Result<(), ProfileError> {
    if receipt.inserted.is_empty() {
        return Err(ProfileError::InvalidReceipt);
    }
    let text = std::str::from_utf8(&receipt.inserted).map_err(|_| ProfileError::InvalidReceipt)?;
    if scan_markers(text) != MarkerScan::Exact {
        return Err(ProfileError::InvalidReceipt);
    }
    for prefixes in 0..=2usize {
        let mut expected = vec![b'\n'; prefixes];
        expected.extend_from_slice(MANAGED_BLOCK);
        if receipt.inserted == expected {
            if receipt.original_was_absent && prefixes != 0 {
                continue;
            }
            return Ok(());
        }
    }
    Err(ProfileError::InvalidReceipt)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_block_hash_is_exact() {
        assert!(verify_public_block());
        assert_eq!(sha256::digest_hex(MANAGED_BLOCK), MANAGED_BLOCK_SHA256);
    }

    #[test]
    fn absent_file_creates_exact_public_bytes_and_round_trips() {
        let plan = install_slim_debuginfo(None).unwrap();
        assert_eq!(plan.contents, MANAGED_BLOCK);
        assert!(plan.receipt.original_was_absent);
        let removed = uninstall_slim_debuginfo(&plan.contents, &plan.receipt).unwrap();
        assert!(removed.contents.is_empty());
        assert!(removed.file_absent_after);
    }

    #[test]
    fn existing_key_comments_and_missing_final_newline_are_preserved() {
        let original =
            b"[net]\noffline = true\n# keep this\n[profile.release]\nstrip = \"debuginfo\"";
        let plan = install_slim_debuginfo(Some(original)).unwrap();
        assert!(plan.contents.starts_with(original));
        assert!(plan.contents.ends_with(MANAGED_BLOCK));
        let value: toml::Value =
            toml::from_str(std::str::from_utf8(&plan.contents).unwrap()).unwrap();
        assert_eq!(value["net"]["offline"].as_bool(), Some(true));
        assert_eq!(
            value["profile"]["dev"]["debug"].as_str(),
            Some("line-tables-only")
        );
        let removed = uninstall_slim_debuginfo(&plan.contents, &plan.receipt).unwrap();
        assert_eq!(removed.contents, original);
    }

    #[test]
    fn existing_profile_dev_is_refused_without_trampling() {
        let original = b"[profile.dev]\nopt-level = 1\n";
        assert_eq!(
            install_slim_debuginfo(Some(original)).unwrap_err(),
            ProfileError::ConflictingProfileDev
        );
        let package_only = b"[profile.dev.package.foo]\ndebug = true\n";
        assert_eq!(
            install_slim_debuginfo(Some(package_only)).unwrap_err(),
            ProfileError::ConflictingProfileDev
        );
    }

    #[test]
    fn modified_block_is_drift() {
        let plan = install_slim_debuginfo(None).unwrap();
        let mut changed = plan.contents.clone();
        let index = find_subslice(&changed, b"debug = false").unwrap();
        changed[index] = b't';
        assert_eq!(
            uninstall_slim_debuginfo(&changed, &plan.receipt).unwrap_err(),
            ProfileError::BlockModified
        );
    }
}
