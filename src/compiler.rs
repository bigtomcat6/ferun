//! Exact rustc fingerprint token used by Cargo's fingerprint JSON.
//!
//! Cargo hashes its selected compiler's exact `rustc -vV` output with
//! `rustc-stable-hash 0.1.2`. That version's `StableSipHasher128` is
//! SipHash-1-3-128 with zero keys. `Hasher::finish` folds the two 64-bit
//! halves as `low.wrapping_mul(3).wrapping_add(high)`. The input is a
//! `&String`, so Rust's `Hash for str` append `0xff` after the UTF-8 bytes.
//!
//! The token is evidence written by Cargo itself into each fingerprint JSON
//! as an integer `rustc` field. Ferun does not infer a compiler generation
//! from paths, directory names, modification times, or missing reference
//! edges.

// Windows has no native compiler identity path in this slice; keep the
// resolver pieces compiled for the shared structs but not falsely live.
#![cfg_attr(windows, allow(dead_code))]

use crate::cargo_scope::EnvironmentSnapshot;
use crate::cargo_scope::FileStamp;
use serde_json::Value;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_RUSTC_OUTPUT_BYTES: usize = 8 * 1024;

/// One exact compiler selected for the trusted Cargo invocation.
#[derive(Debug, Clone)]
pub(crate) struct CompilerEvidence {
    /// Canonical executable that Cargo hashes as its compiler.
    pub path: PathBuf,
    /// Identity observed when the token was computed.
    pub stamp: FileStamp,
    /// Exact fingerprint token Cargo writes into its fingerprint JSON.
    pub token: u64,
}

/// The raw RFC-style SipHash-1-3-128 core used by rustc-stable-hash 0.1.2.
///
/// Cargo's stable-hash wrapper uses fixed zero keys.
pub(crate) fn siphash13_128(message: &[u8]) -> (u64, u64) {
    siphash13_128_with_keys(message, 0, 0)
}

fn siphash13_128_with_keys(message: &[u8], key0: u64, key1: u64) -> (u64, u64) {
    let mut v0 = key0 ^ 0x736f_6d65_7073_6575_u64;
    let mut v1 = key1 ^ (0x646f_7261_6e64_6f6d_u64 ^ 0xee);
    let mut v2 = key0 ^ 0x6c79_6765_6e65_7261_u64;
    let mut v3 = key1 ^ 0x7465_6462_7974_6573_u64;
    let full_words = message.len() / 8;
    for index in 0..full_words {
        let start = index * 8;
        let word = u64::from_le_bytes(message[start..start + 8].try_into().expect("eight bytes"));
        v3 ^= word;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= word;
    }
    let tail = &message[full_words * 8..];
    let mut final_word = (message.len() as u64) << 56;
    for (index, byte) in tail.iter().enumerate() {
        final_word |= u64::from(*byte) << (index * 8);
    }
    v3 ^= final_word;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= final_word;
    v2 ^= 0xee;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    let low = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xdd;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    let high = v0 ^ v1 ^ v2 ^ v3;
    (low, high)
}

fn round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v2 = v2.wrapping_add(*v3);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v1);
    *v0 = v0.wrapping_add(*v3);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.rotate_left(32);
}

/// Cargo's exact `rustc` fingerprint token for one raw `rustc -vV` transcript.
#[must_use]
pub(crate) fn fingerprint_token(verbose_version: &[u8]) -> u64 {
    let (low, high) = siphash13_128(&[verbose_version, &[0xff]].concat());
    low.wrapping_mul(3).wrapping_add(high)
}

/// Parse Cargo's integer `rustc` field from one fingerprint JSON document.
///
/// Any non-integer value is uncertainty, not a guessed token.
#[must_use]
pub(crate) fn fingerprint_rustc(value: &Value) -> Option<u64> {
    value.get("rustc").and_then(Value::as_u64)
}

/// Format one token as Cargo's lowercase, non-padded 16-hex spelling in the
/// fingerprint file names. (The JSON field itself is an integer.)
#[must_use]
pub(crate) fn fingerprint_hex(token: u64) -> String {
    format!("{token:016x}")
}

/// Resolve the exact compiler Cargo would execute for one trusted invocation.
///
/// Selection is deliberately narrow:
/// * an absolute non-empty `RUSTC` override wins, matching Cargo;
/// * a rustup proxy Cargo is resolved with the seed's trusted `rustup which`
///   resolver (same worktree pin, same environment, private empty CARGO_HOME);
/// * otherwise only the concrete sibling `rustc` of the named Cargo executable
///   is accepted.
///
/// Wrapper and Cargo-build compiler overrides are refused here because this
/// evidence must describe the compiler Cargo fingerprints, not an unobserved
/// wrapper chain. The refusal only vetoes the new rustc-group rule; it does not
/// widen or narrow any existing GC eligibility.
#[cfg(unix)]
pub(crate) fn resolve_compiler(
    cargo: &Path,
    _cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<CompilerEvidence, String> {
    for key in [
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ] {
        if environment.get(key).is_some_and(|value| !value.is_empty()) {
            return Err(format!(
                "compiler override {key} is set; Cargo's fingerprinted compiler is not provable"
            ));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let scratch = RustupScratch::create()?;
        let selection = crate::seed::rustup_proxy::resolve_selection(
            cargo,
            _cwd,
            environment,
            &scratch.cargo_home,
        )?;
        if let Some(selection) = selection {
            let rustc = selection.rustc.ok_or_else(|| {
                "rustup selected no implicit rustc for the trusted Cargo".to_owned()
            })?;
            return compiler_from_path(&rustc.path);
        }
    }

    let rustc = if let Some(value) = environment.get("RUSTC") {
        if value.is_empty() {
            return Err("RUSTC is set but empty".to_owned());
        }
        PathBuf::from(value)
    } else {
        let parent = cargo
            .parent()
            .ok_or_else(|| format!("Cargo {} has no parent directory", cargo.display()))?;
        parent.join("rustc")
    };
    compiler_from_path(&rustc)
}

#[cfg(not(unix))]
pub(crate) fn resolve_compiler(
    _cargo: &Path,
    _cwd: &Path,
    _environment: &EnvironmentSnapshot,
) -> Result<CompilerEvidence, String> {
    Err("native compiler identity is unavailable on this platform".to_owned())
}

fn compiler_from_path(path: &Path) -> Result<CompilerEvidence, String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "compiler path must be absolute and normalized: {}",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|error| format!("cannot resolve compiler {}: {error}", path.display()))?;
    let stamp = FileStamp::of_file(&canonical)
        .map_err(|error| format!("cannot stamp compiler {}: {error}", canonical.display()))?;
    let verbose = rustc_verbose_version(&canonical)?;
    let token = fingerprint_token(&verbose);
    Ok(CompilerEvidence {
        path: canonical,
        stamp,
        token,
    })
}

fn rustc_verbose_version(rustc: &Path) -> Result<Vec<u8>, String> {
    let output = Command::new(rustc)
        .arg("-vV")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("cannot run {} -vV: {error}", rustc.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} -vV failed ({}): {}",
            rustc.display(),
            output.status,
            truncate(&output.stderr)
        ));
    }
    if output.stdout.len() > MAX_RUSTC_OUTPUT_BYTES {
        return Err(format!(
            "{} -vV output exceeds {MAX_RUSTC_OUTPUT_BYTES} bytes",
            rustc.display()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.starts_with("rustc ") {
        return Err(format!(
            "{} -vV did not identify rustc: {}",
            rustc.display(),
            truncate(&output.stdout)
        ));
    }
    Ok(output.stdout)
}

/// Re-observe the exact selected compiler and token, without inferring a
/// different compiler from the current task.
pub(crate) fn revalidate_compiler(
    evidence: &CompilerEvidence,
    cargo: &Path,
    cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<(), String> {
    let current = resolve_compiler(cargo, cwd, environment)?;
    if current.path != evidence.path {
        return Err(format!(
            "selected compiler changed from {} to {}",
            evidence.path.display(),
            current.path.display()
        ));
    }
    if current.stamp != evidence.stamp {
        return Err(format!(
            "compiler {} identity changed since planning",
            evidence.path.display()
        ));
    }
    if current.token != evidence.token {
        return Err(format!(
            "compiler fingerprint token changed from {} to {}",
            fingerprint_hex(evidence.token),
            fingerprint_hex(current.token)
        ));
    }
    Ok(())
}

fn truncate(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).into_owned()
}

/// A private empty `CARGO_HOME` for the trusted rustup resolver.
///
/// The resolver never receives the observed Cargo home. This mirrors the seed
/// resolver's isolation without moving or changing seed behavior.
#[cfg(target_os = "macos")]
struct RustupScratch {
    root: PathBuf,
    cargo_home: PathBuf,
}

#[cfg(target_os = "macos")]
impl RustupScratch {
    fn create() -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let parent = std::env::temp_dir();
        let root = parent.join(format!(
            "ferun-gc-compiler-resolution-{}-{nanos}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&root).map_err(|error| {
            format!(
                "cannot create compiler resolution scratch {}: {error}",
                root.display()
            )
        })?;
        let cargo_home = root.join("cargo-home");
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        if let Err(error) = builder.create(&cargo_home) {
            let _ = fs::remove_dir_all(&root);
            return Err(format!(
                "cannot create compiler resolution CARGO_HOME {}: {error}",
                cargo_home.display()
            ));
        }
        Ok(Self { root, cargo_home })
    }
}

#[cfg(target_os = "macos")]
impl Drop for RustupScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTED_RUSTC_1_100_1: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/rustc-vV-1.100.1.txt"
    ));
    const HOSTED_RUSTC_1_100_0: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/rustc-vV-1.100.0.txt"
    ));
    const HOSTED_FINGERPRINT_OLD: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-old-debug-bin-probe.json"
    ));
    const HOSTED_FINGERPRINT_NEW: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-new-debug-lib-probe.json"
    ));

    /// Parse Cargo's integer `rustc` field from one genuine fingerprint JSON
    /// captured by the G4 probe. Observed values are printed on mismatch.
    fn hosted_fingerprint_token(text: &str) -> u64 {
        let value: Value = serde_json::from_str(text).unwrap_or_else(|error| {
            panic!("cannot parse captured fingerprint JSON: {error}\nobserved JSON:\n{text}")
        });
        fingerprint_rustc(&value).unwrap_or_else(|| {
            panic!("captured fingerprint JSON has no integer rustc token:\n{text}")
        })
    }

    #[test]
    fn siphash13_128_matches_reference_vectors() {
        let k0 = 0x0706_0504_0302_0100;
        let k1 = 0x0f0e_0d0c_0b0a_0908;
        assert_eq!(
            siphash13_128_with_keys(b"", k0, k1),
            (0xbea5_8827_b2bc_7ee7, 0x0130_30dd_6adb_62fd),
            "observed SipHash-1-3 empty-key vector"
        );
        assert_eq!(
            siphash13_128_with_keys(&[0], k0, k1),
            (0xa8ed_d360_0437_6ffc, 0x63f0_2f2b_cc73_055e),
            "observed SipHash-1-3 one-byte vector"
        );
        // rustc-stable-hash and Cargo both use zero keys. The two hosted raw
        // transcripts below are the genuine parser samples under test.
        assert_eq!(
            fingerprint_hex(fingerprint_token(HOSTED_RUSTC_1_100_0)),
            "c9d45a740415dd00"
        );
        assert_eq!(
            fingerprint_hex(fingerprint_token(HOSTED_RUSTC_1_100_1)),
            "d01ec555e4aca906"
        );
    }

    #[test]
    fn hosted_rustc_transcripts_produce_the_captured_decimal_tokens() {
        assert_eq!(
            fingerprint_token(HOSTED_RUSTC_1_100_0),
            14543348551017422080,
            "expected captured 1.100.0 token; observed raw transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_100_0)
        );
        assert_eq!(
            fingerprint_token(HOSTED_RUSTC_1_100_1),
            14996640781889743110,
            "expected captured 1.100.1 token; observed raw transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_100_1)
        );
    }

    #[test]
    fn raw_rustc_transcripts_reproduce_cargos_captured_fingerprint_json() {
        let old = hosted_fingerprint_token(HOSTED_FINGERPRINT_OLD);
        let new = hosted_fingerprint_token(HOSTED_FINGERPRINT_NEW);
        assert_eq!(
            fingerprint_token(HOSTED_RUSTC_1_100_0),
            old,
            "Cargo's captured 1.100.0 rustc token differs from the recomputed value; observed \
             raw transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_100_0)
        );
        assert_eq!(
            fingerprint_token(HOSTED_RUSTC_1_100_1),
            new,
            "Cargo's captured 1.100.1 rustc token differs from the recomputed value; observed \
             raw transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_100_1)
        );
        assert_ne!(
            old, new,
            "the hosted 1.100.0 and 1.100.1 compiler tokens must differ; observed \
             {old} and {new}"
        );
    }

    #[test]
    fn token_changes_with_trailing_newline_but_is_not_normalized() {
        let raw = fingerprint_token(HOSTED_RUSTC_1_100_1);
        let stripped = fingerprint_token(
            HOSTED_RUSTC_1_100_1
                .strip_suffix(b"\n")
                .expect("captured transcript ends with newline"),
        );
        assert_ne!(raw, stripped);
        assert_eq!(
            fingerprint_hex(stripped),
            "fc9a8d7b5e8ab57a",
            "observed stripped transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_100_1)
        );
    }

    #[test]
    fn fingerprint_json_rustc_is_an_integer_token_only() {
        let value: Value =
            serde_json::from_str(r#"{"rustc":14543348551017422080,"deps":[]}"#).unwrap();
        assert_eq!(
            fingerprint_rustc(&value),
            Some(14543348551017422080),
            "observed JSON: {value}"
        );
        for text in [
            r#"{"rustc":"14543348551017422080"}"#,
            r#"{"rustc":-1}"#,
            r#"{"rustc":null}"#,
            r#"{"deps":[]}"#,
        ] {
            let value: Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                fingerprint_rustc(&value),
                None,
                "non-integer rustc must be uncertainty; observed JSON: {text}"
            );
        }
    }
}
