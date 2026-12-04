//! Pure, byte-preserving Cargo profile edits for slim debuginfo.
//!
//! Ferun's default `--slim-debuginfo` behavior is a Cargo config edit:
//!
//! ```toml
//! [profile.dev]
//! debug = "line-tables-only"
//!
//! [profile.dev.package."*"]
//! debug = false
//! ```
//!
//! This module only plans bytes. It never reads or writes the filesystem and
//! never consults environment variables. The caller decides whether slim
//! debuginfo is requested (it must not call [`install_slim_debuginfo`] for
//! `--no-slim-debuginfo`), hands in the current file bytes, and commits the
//! returned bytes together with the returned receipt.
//!
//! The edit is appended after the last byte of the existing file, so no
//! existing line is reformatted. The inserted block is wrapped in exact comment
//! sentinels and uses the file's existing newline style at the append boundary
//! (its majority style when there is no final newline). A file without a final
//! newline keeps that property. Removal is byte-identical and receipt-backed:
//! it only succeeds while the exact inserted bytes are still present. Any edit
//! inside the managed block is reported as drift and leaves the current bytes
//! untouched.

/// Opening sentinel of the managed block.
pub const BEGIN_MARKER: &str = "# >>> ferun-managed slim-debuginfo v1 begin >>>";
/// Closing sentinel of the managed block.
pub const END_MARKER: &str = "# <<< ferun-managed slim-debuginfo v1 end <<<";

/// The reserved marker text. Any occurrence outside the exact two sentinel
/// lines is treated as a malformed or duplicated marker.
const RESERVED_MARKER_TOKEN: &str = "ferun-managed slim-debuginfo v1";

/// The exact bytes added by a previous install.
///
/// Removing [`Self::inserted`] from the post-install file restores the
/// pre-install bytes exactly, including line endings and the presence or
/// absence of a final newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileReceipt {
    /// Exact byte sequence appended by [`install_slim_debuginfo`].
    pub inserted: Vec<u8>,
    /// Whether install started from no file at all. When true, a successful
    /// uninstall that leaves the file empty may delete the file.
    pub original_was_absent: bool,
}

/// A planned install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    /// Complete replacement contents of the Cargo config file.
    pub contents: Vec<u8>,
    /// Receipt required for a later byte-identical removal.
    pub receipt: ProfileReceipt,
}

/// A planned uninstall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Complete replacement contents of the Cargo config file.
    pub contents: Vec<u8>,
    /// True only when the uninstall restored the exact no-file state. The
    /// caller may delete the file rather than write empty contents.
    pub file_absent_after: bool,
}

/// A refused or impossible profile edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The config is not UTF-8, which Cargo config files must be.
    InvalidUtf8,
    /// The existing config is not valid TOML.
    InvalidToml(String),
    /// An existing effective `profile.dev` table would make the edit ambiguous.
    ConflictingProfileDev,
    /// The managed block or its sentinel text is already present.
    MarkerConflict,
    /// Sentinel text is present but does not form exactly one ordered block.
    MalformedMarkers,
    /// The receipt does not describe this module's exact managed block.
    InvalidReceipt,
    /// No managed block was found for uninstall.
    MissingBlock,
    /// The managed block no longer matches the receipt byte-for-byte.
    BlockModified,
    /// Removing the block would leave invalid TOML.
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
            Self::MarkerConflict => {
                write!(f, "ferun slim-debuginfo block is already present")
            }
            Self::MalformedMarkers => {
                write!(
                    f,
                    "ferun slim-debuginfo markers are malformed or duplicated"
                )
            }
            Self::InvalidReceipt => {
                write!(f, "receipt does not describe the ferun-managed block")
            }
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

/// Plan the default slim-debuginfo edit.
///
/// `original` is `None` when there is no Cargo config file, `Some(&[])` when a
/// zero-byte file exists. The returned plan never mutates anything.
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

    let newline = Newline::detect(original);
    let mut inserted = insertion_prefix(original, newline);
    inserted.extend_from_slice(&managed_block(newline));

    let mut contents = Vec::with_capacity(original.len() + inserted.len());
    contents.extend_from_slice(original);
    contents.extend_from_slice(&inserted);
    // The append is contiguous and the pre-existing bytes are untouched, so
    // this only protects against an internal block-formatting regression.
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
///
/// The current bytes are only accepted when the complete receipt sequence is
/// present exactly once and no user edit changed it.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Newline {
    Lf,
    Crlf,
}

impl Newline {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }

    /// Prefer the newline at the append boundary. With no final newline, use
    /// the majority style so CRLF files stay CRLF.
    fn detect(bytes: &[u8]) -> Self {
        if bytes.ends_with(b"\r\n") {
            return Self::Crlf;
        }
        if bytes.ends_with(b"\n") {
            return Self::Lf;
        }

        let mut lf = 0u64;
        let mut crlf = 0u64;
        for (index, byte) in bytes.iter().enumerate() {
            if *byte == b'\n' {
                if index > 0 && bytes[index - 1] == b'\r' {
                    crlf += 1;
                } else {
                    lf += 1;
                }
            }
        }
        if crlf > lf { Self::Crlf } else { Self::Lf }
    }
}

fn managed_block(newline: Newline) -> Vec<u8> {
    let nl = newline.as_str();
    format!(
        "{BEGIN_MARKER}{nl}\
         [profile.dev]{nl}\
         debug = \"line-tables-only\"{nl}\
         {nl}\
         [profile.dev.package.\"*\"]{nl}\
         debug = false{nl}\
         {END_MARKER}{nl}"
    )
    .into_bytes()
}

/// Bytes that terminate any unterminated final line and separate the existing
/// document from the marker block. The block itself supplies its final newline.
fn insertion_prefix(original: &[u8], newline: Newline) -> Vec<u8> {
    if original.is_empty() {
        return Vec::new();
    }
    let nl = newline.as_str().as_bytes();
    let mut twice = Vec::with_capacity(nl.len() * 2);
    twice.extend_from_slice(nl);
    twice.extend_from_slice(nl);

    if original.ends_with(nl) {
        if original.ends_with(&twice) {
            Vec::new()
        } else {
            nl.to_vec()
        }
    } else {
        twice
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerScan {
    None,
    Exact,
    Malformed,
}

/// Only exact line equality recognizes a sentinel. Any other line that
/// mentions the reserved token is refused as malformed, so a typo or a
/// marker-shaped TOML string can never be mistaken for an owned block.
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

/// Refuse any effective `profile.dev` table, including implicit parents of
/// `profile.dev.package.*` and every dotted-key spelling. Appending another
/// `[profile.dev]` header would either duplicate that table or make precedence
/// ambiguous, so this module does not merge into existing profile settings.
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

/// Validate that a receipt is exactly one of the sequences this module emits.
/// This prevents a corrupted receipt from authorizing deletion of user bytes.
fn validate_receipt(receipt: &ProfileReceipt) -> Result<(), ProfileError> {
    if receipt.inserted.is_empty() {
        return Err(ProfileError::InvalidReceipt);
    }
    let text = std::str::from_utf8(&receipt.inserted).map_err(|_| ProfileError::InvalidReceipt)?;
    if scan_markers(text) != MarkerScan::Exact {
        return Err(ProfileError::InvalidReceipt);
    }

    for newline in [Newline::Lf, Newline::Crlf] {
        let block = managed_block(newline);
        if receipt.inserted == block {
            if receipt.original_was_absent && newline != Newline::Lf {
                continue;
            }
            return Ok(());
        }
        if receipt.original_was_absent {
            continue;
        }

        let nl = newline.as_str().as_bytes();
        for repetitions in 1..=2 {
            let mut expected = Vec::with_capacity(nl.len() * repetitions + block.len());
            for _ in 0..repetitions {
                expected.extend_from_slice(nl);
            }
            expected.extend_from_slice(&block);
            if receipt.inserted == expected {
                return Ok(());
            }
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
    use std::str::FromStr;

    fn managed_block(newline: &str, terminal_newline: bool) -> Vec<u8> {
        let end = if terminal_newline { newline } else { "" };
        format!(
            "{BEGIN_MARKER}{newline}\
             [profile.dev]{newline}\
             debug = \"line-tables-only\"{newline}\
             {newline}\
             [profile.dev.package.\"*\"]{newline}\
             debug = false{newline}\
             {END_MARKER}{end}"
        )
        .into_bytes()
    }

    fn install(original: &[u8]) -> InstallPlan {
        install_slim_debuginfo(Some(original)).expect("install should be planned")
    }

    fn uninstall(current: &[u8], receipt: &ProfileReceipt) -> UninstallPlan {
        uninstall_slim_debuginfo(current, receipt).expect("uninstall should be planned")
    }

    fn parse(bytes: &[u8]) -> toml::Value {
        let text = std::str::from_utf8(bytes).expect("UTF-8");
        toml::Value::from_str(text).expect("valid TOML")
    }

    fn assert_slim_debuginfo(bytes: &[u8]) {
        let value = parse(bytes);
        assert_eq!(
            value["profile"]["dev"]["debug"].as_str(),
            Some("line-tables-only")
        );
        assert_eq!(
            value["profile"]["dev"]["package"]["*"]["debug"].as_bool(),
            Some(false)
        );
    }

    fn assert_crlf_only(bytes: &[u8]) {
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'\r' => {
                    assert_eq!(bytes.get(index + 1), Some(&b'\n'), "bare CR at {index}");
                    index += 2;
                }
                b'\n' => panic!("bare LF at {index}"),
                _ => index += 1,
            }
        }
    }

    fn replace_once(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
        let text = std::str::from_utf8(bytes).expect("UTF-8");
        assert_eq!(text.matches(from).count(), 1, "unique replacement target");
        text.replace(from, to).into_bytes()
    }

    #[test]
    fn install_without_a_file_creates_the_exact_block_and_round_trips() {
        let plan = install_slim_debuginfo(None).expect("no-file install");
        assert!(plan.receipt.original_was_absent);
        assert_eq!(plan.contents, managed_block("\n", true));
        assert_eq!(plan.receipt.inserted, plan.contents);
        assert_slim_debuginfo(&plan.contents);

        let removed = uninstall(&plan.contents, &plan.receipt);
        assert_eq!(removed.contents, b"");
        assert!(removed.file_absent_after);
    }

    #[test]
    fn install_preserves_unrelated_sections_and_round_trips() {
        let original = b"[build]\nrustflags = [\"-C\", \"debuginfo=0\"]\n\n[net]\noffline = true\n";
        let plan = install(original);
        assert_eq!(
            plan.contents,
            [
                original.as_slice(),
                b"\n",
                managed_block("\n", true).as_slice()
            ]
            .concat()
        );
        assert_eq!(
            plan.contents
                .strip_prefix(original)
                .expect("original prefix"),
            plan.receipt.inserted.as_slice()
        );
        assert_slim_debuginfo(&plan.contents);
        assert_eq!(uninstall(&plan.contents, &plan.receipt).contents, original);
    }

    #[test]
    fn install_preserves_crlf_and_a_missing_final_newline() {
        let original = b"[build]\r\nrustflags = []";
        let plan = install(original);
        let inserted = plan
            .contents
            .strip_prefix(original)
            .expect("original prefix");
        assert_eq!(
            inserted,
            [
                b"\r\n\r\n".as_slice(),
                managed_block("\r\n", true).as_slice()
            ]
            .concat()
        );
        assert_crlf_only(inserted);
        assert_eq!(original.last(), Some(&b']'), "fixture has no final newline");
        assert_slim_debuginfo(&plan.contents);

        let removed = uninstall(&plan.contents, &plan.receipt);
        assert_eq!(removed.contents, original);
        assert!(!removed.file_absent_after);
    }

    #[test]
    fn install_preserves_lf_and_a_missing_final_newline() {
        let original = b"[build]\nrustflags = []";
        let plan = install(original);
        let inserted = plan
            .contents
            .strip_prefix(original)
            .expect("original prefix");
        assert_eq!(
            inserted,
            [b"\n\n".as_slice(), managed_block("\n", true).as_slice()].concat()
        );
        assert_eq!(uninstall(&plan.contents, &plan.receipt).contents, original);
    }

    #[test]
    fn install_preserves_crlf_with_a_final_newline() {
        let original = b"[net]\r\noffline = true\r\n";
        let plan = install(original);
        let inserted = plan
            .contents
            .strip_prefix(original)
            .expect("original prefix");
        assert_eq!(
            inserted,
            [b"\r\n".as_slice(), managed_block("\r\n", true).as_slice()].concat()
        );
        assert_crlf_only(inserted);
        assert_eq!(uninstall(&plan.contents, &plan.receipt).contents, original);
    }

    #[test]
    fn install_does_not_add_a_second_blank_separator() {
        let original = b"[net]\noffline = true\n\n";
        let plan = install(original);
        assert_eq!(
            plan.contents,
            [original.as_slice(), managed_block("\n", true).as_slice()].concat()
        );
        assert_eq!(uninstall(&plan.contents, &plan.receipt).contents, original);
    }

    #[test]
    fn install_from_an_existing_empty_file_does_not_mark_it_absent() {
        let plan = install(b"");
        assert!(!plan.receipt.original_was_absent);
        assert_eq!(plan.contents, managed_block("\n", true));
        let removed = uninstall(&plan.contents, &plan.receipt);
        assert_eq!(removed.contents, b"");
        assert!(!removed.file_absent_after);
    }

    #[test]
    fn install_round_trips_supported_file_shapes() {
        let cases: [&[u8]; 10] = [
            b"",
            b"   ",
            b"a = 1",
            b"a = 1\n",
            b"a = 1\n\n",
            b"# comment",
            b"# comment\n",
            b"[profile.release]\nlto = true\n",
            b"[net]\r\noffline = true",
            b"[net]\r\noffline = true\r\n",
        ];
        for original in cases {
            let plan = install(original);
            assert_slim_debuginfo(&plan.contents);
            let removed = uninstall(&plan.contents, &plan.receipt);
            assert_eq!(
                removed.contents,
                original,
                "round trip for {:?}",
                String::from_utf8_lossy(original)
            );
            assert!(!removed.file_absent_after);
        }
    }

    #[test]
    fn install_refuses_all_effective_profile_dev_forms() {
        let cases = [
            "[profile.dev]\nopt-level = 1\n",
            "profile.dev.debug = \"full\"\n",
            "[profile]\ndev = { debug = \"full\" }\n",
            "[profile.dev.package.foo]\ndebug = false\n",
            "profile.dev.package.\"*\" = { debug = false }\n",
            "profile = \"not a table\"\n",
        ];
        for original in cases {
            assert_eq!(
                install_slim_debuginfo(Some(original.as_bytes())).unwrap_err(),
                ProfileError::ConflictingProfileDev,
                "case: {original}"
            );
        }
    }

    #[test]
    fn install_allows_unrelated_profiles_and_substring_lookalikes() {
        let original = "\
[profile.release]
debug = \"line-tables-only\"
lto = true
# [profile.dev]
# debug = \"line-tables-only\"
";
        let plan = install(original.as_bytes());
        let value = parse(&plan.contents);
        assert_eq!(value["profile"]["release"]["lto"].as_bool(), Some(true));
        assert_eq!(
            value["profile"]["release"]["debug"].as_str(),
            Some("line-tables-only")
        );
        assert_eq!(
            value["profile"]["dev"]["debug"].as_str(),
            Some("line-tables-only")
        );
        assert_eq!(
            uninstall(&plan.contents, &plan.receipt).contents,
            original.as_bytes()
        );
    }

    #[test]
    fn install_refuses_invalid_toml_and_invalid_utf8() {
        assert!(matches!(
            install_slim_debuginfo(Some(b"[build\n")),
            Err(ProfileError::InvalidToml(_))
        ));
        assert_eq!(
            install_slim_debuginfo(Some(b"[build]\nname = \"\xff\"\n")).unwrap_err(),
            ProfileError::InvalidUtf8
        );
    }

    #[test]
    fn install_refuses_existing_and_malformed_markers() {
        let existing = managed_block("\n", true);
        assert_eq!(
            install_slim_debuginfo(Some(&existing)).unwrap_err(),
            ProfileError::MarkerConflict
        );
        assert_eq!(
            install_slim_debuginfo(Some(&managed_block("\r\n", true))).unwrap_err(),
            ProfileError::MarkerConflict
        );

        let only_begin = format!("{BEGIN_MARKER}\n");
        assert_eq!(
            install_slim_debuginfo(Some(only_begin.as_bytes())).unwrap_err(),
            ProfileError::MalformedMarkers
        );

        let duplicated = [existing.as_slice(), existing.as_slice()].concat();
        assert_eq!(
            install_slim_debuginfo(Some(&duplicated)).unwrap_err(),
            ProfileError::MalformedMarkers
        );

        let suffixed = format!("{BEGIN_MARKER} copied\n{END_MARKER}\n");
        assert_eq!(
            install_slim_debuginfo(Some(suffixed.as_bytes())).unwrap_err(),
            ProfileError::MalformedMarkers
        );

        let reserved_in_comment = format!("# note about {RESERVED_MARKER_TOKEN}\n");
        assert_eq!(
            install_slim_debuginfo(Some(reserved_in_comment.as_bytes())).unwrap_err(),
            ProfileError::MalformedMarkers
        );
    }

    #[test]
    fn uninstall_detects_a_modified_marked_block() {
        let original = b"[net]\noffline = true\n";
        let plan = install(original);
        let modified = replace_once(&plan.contents, "debug = false", "debug = true");
        assert_eq!(
            uninstall_slim_debuginfo(&modified, &plan.receipt).unwrap_err(),
            ProfileError::BlockModified
        );

        let marker_changed = replace_once(&plan.contents, "begin >>>", "BEGIN >>>");
        assert_eq!(
            uninstall_slim_debuginfo(&marker_changed, &plan.receipt).unwrap_err(),
            ProfileError::MalformedMarkers
        );

        assert_eq!(
            uninstall_slim_debuginfo(original, &plan.receipt).unwrap_err(),
            ProfileError::MissingBlock
        );
    }

    #[test]
    fn uninstall_rejects_forged_or_empty_receipts() {
        let plan = install_slim_debuginfo(None).unwrap();
        let forged = ProfileReceipt {
            inserted: b"not the managed block\n".to_vec(),
            original_was_absent: false,
        };
        assert_eq!(
            uninstall_slim_debuginfo(&plan.contents, &forged).unwrap_err(),
            ProfileError::InvalidReceipt
        );

        let empty = ProfileReceipt {
            inserted: Vec::new(),
            original_was_absent: true,
        };
        assert_eq!(
            uninstall_slim_debuginfo(&plan.contents, &empty).unwrap_err(),
            ProfileError::InvalidReceipt
        );

        let absent_with_prefix = ProfileReceipt {
            inserted: [b"\n".as_slice(), managed_block("\n", true).as_slice()].concat(),
            original_was_absent: true,
        };
        assert_eq!(
            uninstall_slim_debuginfo(&plan.contents, &absent_with_prefix).unwrap_err(),
            ProfileError::InvalidReceipt
        );
    }

    #[test]
    fn uninstall_removes_only_the_block_and_preserves_unrelated_edits() {
        let original = b"[net]\noffline = true\n";
        let plan = install(original);
        let prefix = b"# user heading\n";
        let suffix = b"\n[build]\nrustflags = []\n";
        let current = [
            prefix.as_slice(),
            plan.contents.as_slice(),
            suffix.as_slice(),
        ]
        .concat();

        let removed = uninstall(&current, &plan.receipt);
        let expected = [prefix.as_slice(), original.as_slice(), suffix.as_slice()].concat();
        assert_eq!(removed.contents, expected);
        assert!(!removed.file_absent_after);
        parse(&removed.contents);
    }

    #[test]
    fn uninstall_after_created_file_keeps_user_content() {
        let plan = install_slim_debuginfo(None).unwrap();
        let current = [plan.contents.as_slice(), b"# user note\n"].concat();
        let removed = uninstall(&current, &plan.receipt);
        assert_eq!(removed.contents, b"# user note\n");
        assert!(!removed.file_absent_after);
    }

    #[test]
    fn uninstall_refuses_invalid_current_toml_with_an_exact_block() {
        let original = b"[net]\noffline = true\n";
        let plan = install(original);
        let current = [plan.contents.as_slice(), b"broken = [\n"].concat();
        assert!(matches!(
            uninstall_slim_debuginfo(&current, &plan.receipt),
            Err(ProfileError::InvalidToml(_))
        ));
    }
}
