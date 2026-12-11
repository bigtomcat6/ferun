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
//!
//! # Trust boundary
//!
//! The token is only meaningful when it names the compiler Cargo actually
//! selected for this producer. Cargo can redirect that selection through
//! `build.rustc`/`build.rustc-wrapper` in any effective config file, a
//! `rustc`/`rustc-wrapper` `[env]` entry (`force`/`relative`), or a
//! `RUSTC`/`RUSTC_WRAPPER` environment override, and it can cache a stale
//! probe in `.rustc_info.json`. Cargo's own fingerprint workflow executes
//! the wrapper to query the compiler, so deriving evidence may run an
//! executable named by config. This module therefore never inspects or
//! executes a compiler before [`crate::cargo_scope::ScopeProof::ahead_of`]
//! proves the live binding is a strict extension of the metadata proof, and
//! it requires a trusted, explicit compiler pin and no usable cache. The result is
//! evidence for the new obsolete-rustc-unit rule only: any failure here
//! disables that rule and leaves every pre-existing GC eligibility untouched.

// Windows has no native compiler identity path in this slice; keep the
// resolver pieces compiled for the shared structs but not falsely live.
#![cfg_attr(windows, allow(dead_code))]

use crate::cargo_scope::{FileStamp, ScopeProof};
use serde_json::Value;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};

const MAX_RUSTC_OUTPUT_BYTES: usize = 8 * 1024;

/// The exact trusted compiler evidence for one observed producer.
#[derive(Debug, Clone)]
pub(crate) struct CompilerEvidence {
    /// Canonical executable Cargo hashes as its compiler.
    pub path: PathBuf,
    /// Identity observed when the token was computed and rechecked twice.
    pub stamp: FileStamp,
    /// Exact fingerprint token Cargo writes into its fingerprint JSON.
    pub token: u64,
    /// Exact scope binding this evidence extends. Synthetic tests that only
    /// exercise planning token grouping may omit it.
    pub bridge: Option<ScopeProof>,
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

/// Recheck the carried compiler evidence at a mutation boundary.
///
/// Recheck the carried selection and native identity without executing again.
#[cfg(unix)]
pub(crate) fn revalidate_compiler(evidence: &CompilerEvidence) -> Result<(), String> {
    let bridge = evidence
        .bridge
        .as_ref()
        .ok_or_else(|| "compiler evidence carries no live scope bridge".to_owned())?;
    let (path, stamp) = compiler_identity(bridge)?;
    if path != evidence.path || stamp != evidence.stamp {
        return Err(format!(
            "compiler {} identity changed since planning",
            evidence.path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn revalidate_compiler(_evidence: &CompilerEvidence) -> Result<(), String> {
    Err("native compiler identity is unavailable on this platform".to_owned())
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

/// Prove and bind the exact compiler Cargo would execute for one trusted
/// invocation, strictly after the metadata proof.
///
/// Order is part of the safety argument:
/// 1. the live binding must be a strict extension of the already-verified
///    metadata proof (`ScopeProof::ahead_of`);
/// 2. every producer redirect Ferun cannot bind (wrapper/env/`build.rustc`)
///    is refused before any compiler process exists;
/// 3. only then is the exact compiler resolved, stamped, and queried.
///
/// Every failure here returns `Err` and the caller disables only the new
/// obsolete-rustc-unit rule.
#[cfg(unix)]
pub(crate) fn bind_compiler(
    proof: &ScopeProof,
    target_identity: crate::cargo_scope::DirectoryIdentity,
) -> Result<CompilerEvidence, String> {
    if proof.build_directory_identity() != target_identity
        || proof.target_directory_identity() != target_identity
        || proof.target_root_identity() != target_identity
    {
        return Err("metadata proof target/build identity is not the checked target".to_owned());
    }
    let (path, stamp) = compiler_identity(proof)?;
    let token = fingerprint_token(&rustc_verbose_version(&path, proof)?);
    if compiler_identity(proof)? != (path.clone(), stamp) {
        return Err(format!(
            "compiler {} changed during the query",
            path.display()
        ));
    }
    Ok(CompilerEvidence {
        path,
        stamp,
        token,
        bridge: Some(proof.clone()),
    })
}

#[cfg(not(unix))]
pub(crate) fn bind_compiler(
    _proof: &ScopeProof,
    _target_identity: crate::cargo_scope::DirectoryIdentity,
) -> Result<CompilerEvidence, String> {
    Err("native compiler identity is unavailable on this platform".to_owned())
}

/// Refuse Cargo config or environment that can redirect the fingerprinted
/// compiler without an exact binding Ferun can observe.
#[cfg(unix)]
fn refuse_unprovable_producer(binding: &ScopeProof) -> Result<(), String> {
    for key in [
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ] {
        if binding.environment().get(key).is_some() {
            return Err(format!(
                "environment {key} can change the fingerprinted compiler and is not exactly bound"
            ));
        }
    }
    // The bound config digest includes every cargo-home and ancestor config
    // already read by the proof. Those bytes are rechecked byte-for-byte by
    // `ahead_of`; the remaining unbound redirect is an `[env]` table or a
    // `build.rustc`/wrapper key, which cannot be distinguished after digesting.
    // Refuse any config that carries an executable selection at all.
    for (path, bytes) in binding.config_bytes().map_err(|error| error.to_string())? {
        let config_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "config" || name == "config.toml");
        if !config_name
            && !path
                .ancestors()
                .any(|ancestor| ancestor.file_name().is_some_and(|name| name == ".cargo"))
        {
            continue;
        }
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            format!("Cargo config {} is not UTF-8 TOML: {error}", path.display())
        })?;
        let value: toml::Value = toml::from_str(text)
            .map_err(|error| format!("Cargo config {} is not TOML: {error}", path.display()))?;
        let Some(table) = value.as_table() else {
            return Err(format!(
                "Cargo config {} is not a TOML table",
                path.display()
            ));
        };
        if let Some(build) = table.get("build").and_then(toml::Value::as_table) {
            for key in ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
                if build.contains_key(key) {
                    return Err(format!(
                        "Cargo config {} sets build.{key}; the fingerprinted compiler is not \
                         exactly bound",
                        path.display()
                    ));
                }
            }
        }
        if table
            .get("env")
            .is_some_and(|env| env.as_table().is_none_or(|env| !env.is_empty()))
        {
            return Err(format!(
                "Cargo config {} can alter the compiler probe through [env]",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Concrete Cargo can use a different PATH compiler. The sibling is only
/// selected when the observed producer explicitly pins it with RUSTC.
#[cfg(unix)]
fn compiler_identity(proof: &ScopeProof) -> Result<(PathBuf, FileStamp), String> {
    proof.ahead_of().map_err(|error| {
        format!(
            "live Cargo binding changed: {error} ({})",
            error.reason_code()
        )
    })?;
    let env = proof.environment();
    if proof.invocation().observed_from_ambient()
        && !env
            .iter()
            .eq(crate::cargo_scope::EnvironmentSnapshot::observe().iter())
    {
        return Err("ambient compiler environment changed".to_owned());
    }
    if env.iter().any(|(key, _)| {
        let key = key.to_string_lossy();
        key.starts_with("DYLD_") || key.starts_with("LD_")
    }) {
        return Err("compiler dynamic-loader environment is not proven".to_owned());
    }
    refuse_unprovable_producer(proof)?;
    let cargo = proof.invocation().program();
    let rustc = cargo.with_file_name("rustc");
    if rustc.to_str().is_none() || env.get("RUSTC") != Some(rustc.as_os_str()) {
        return Err(
            "G4 requires RUSTC to explicitly name the absolute concrete Cargo sibling".to_owned(),
        );
    }
    // A matching arbitrary cache entry does not prove the successful -vV
    // result for Cargo's exact command key. Never use that cache as evidence.
    if env.get("CARGO_CACHE_RUSTC_INFO") != Some(std::ffi::OsStr::new("0")) {
        match fs::symlink_metadata(proof.build_directory().join(".rustc_info.json")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("Cargo probe cache may be used; set CARGO_CACHE_RUSTC_INFO=0 for the trusted producer".to_owned()),
        }
    }
    trusted_native_tool(cargo)?;
    let stamp = trusted_native_tool(&rustc)?;
    Ok((rustc, stamp))
}

#[cfg(unix)]
fn trusted_native_tool(path: &Path) -> Result<FileStamp, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    for component in path.ancestors() {
        let meta = fs::symlink_metadata(component)
            .map_err(|error| format!("{}: {error}", component.display()))?;
        if (meta.uid() != 0 && meta.uid() != unsafe { libc::geteuid() })
            || meta.mode() & 0o022 != 0
            || if component == path {
                !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o111 == 0
            } else {
                !meta.is_dir()
            }
        {
            return Err(format!(
                "untrusted compiler tool path component {}",
                component.display()
            ));
        }
        #[cfg(target_os = "macos")]
        crate::install::check_acl(component).map_err(|error| error.to_string())?;
    }
    let stamp = FileStamp::of_file(path).map_err(|error| error.to_string())?;
    let mut magic = [0; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .map_err(|error| error.to_string())?;
    if !matches!(
        &magic,
        b"\x7fELF" | b"\xcf\xfa\xed\xfe" | b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf"
    ) {
        return Err(format!(
            "{} is not a supported native executable",
            path.display()
        ));
    }
    Ok(stamp)
}

/// Run the exact compiler `-vV` once. The caller requires an unchanged stamp
/// before and after this process.
#[cfg(unix)]
fn rustc_verbose_version(rustc: &Path, proof: &ScopeProof) -> Result<Vec<u8>, String> {
    let output = Command::new(rustc)
        .env_clear()
        .envs(proof.environment().iter())
        .env(
            "CARGO",
            proof
                .environment()
                .get("CARGO")
                .unwrap_or(proof.invocation().program().as_os_str()),
        )
        .current_dir(proof.invocation().cwd())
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
    let text = std::str::from_utf8(&output.stdout).map_err(|error| error.to_string())?;
    if !text.starts_with("rustc ") {
        return Err(format!(
            "{} -vV did not identify rustc: {}",
            rustc.display(),
            truncate(&output.stdout)
        ));
    }
    Ok(output.stdout)
}

fn truncate(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).into_owned()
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
    const HOSTED_RUSTC_1_99_0: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/rustc-vV-1.99.0.txt"
    ));
    const HOSTED_FINGERPRINT_LEGACY: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-legacy-1.99.0-bin-probe.json"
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
    fn legacy_1_99_token_is_genuine_but_not_a_modern_group_sample() {
        let legacy = fingerprint_token(HOSTED_RUSTC_1_99_0);
        assert_eq!(
            fingerprint_hex(legacy),
            "fb221fdafc173051",
            "observed legacy transcript:\n{}",
            String::from_utf8_lossy(HOSTED_RUSTC_1_99_0)
        );
        assert_eq!(
            hosted_fingerprint_token(HOSTED_FINGERPRINT_LEGACY),
            legacy,
            "legacy JSON token must equal the raw transcript token; observed JSON:\n{}",
            HOSTED_FINGERPRINT_LEGACY
        );
        assert_ne!(
            legacy,
            fingerprint_token(HOSTED_RUSTC_1_100_0),
            "the 1.99.0 legacy token is not the modern 1.100.0 token"
        );
        assert_ne!(
            legacy,
            fingerprint_token(HOSTED_RUSTC_1_100_1),
            "the 1.99.0 legacy token is not the modern 1.100.1 token"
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
