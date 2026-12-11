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
//! it refuses every producer redirect it cannot bind exactly. The result is
//! evidence for the new obsolete-rustc-unit rule only: any failure here
//! disables that rule and leaves every pre-existing GC eligibility untouched.

// Windows has no native compiler identity path in this slice; keep the
// resolver pieces compiled for the shared structs but not falsely live.
#![cfg_attr(windows, allow(dead_code))]

use crate::cargo_scope::{FileStamp, ScopeProof};
use serde_json::Value;
#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::path::{Component, Path};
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
/// This re-runs the already-verified metadata-only binding (`ahead_of`) and
/// re-observes the exact compiler identity and transcript. It never resolves a
/// different compiler from the current task and never runs Cargo.
#[cfg(unix)]
pub(crate) fn revalidate_compiler(evidence: &CompilerEvidence) -> Result<(), String> {
    let bridge = evidence
        .bridge
        .as_ref()
        .ok_or_else(|| "compiler evidence carries no live scope bridge".to_owned())?;
    bridge.ahead_of().map_err(|error| {
        format!(
            "live Cargo binding changed since compiler evidence: {error} ({})",
            error.reason_code()
        )
    })?;
    let (stamp, verbose, token) = probe_compiler(&evidence.path)?;
    if stamp != evidence.stamp {
        return Err(format!(
            "compiler {} identity changed since planning",
            evidence.path.display()
        ));
    }
    if token != evidence.token {
        return Err(format!(
            "compiler fingerprint token changed from {} to {}",
            fingerprint_hex(evidence.token),
            fingerprint_hex(token)
        ));
    }
    observe_cache(bridge, &verbose)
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
    proof.ahead_of().map_err(|error| {
        format!(
            "live Cargo binding is not proven ahead of the metadata proof: {error} ({})",
            error.reason_code()
        )
    })?;
    refuse_unprovable_producer(proof)?;
    let path = resolve_compiler_path(proof)?;
    let (stamp, verbose, token) = probe_compiler(&path)?;
    observe_cache(proof, &verbose)?;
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
        "CARGO_CACHE_RUSTC_INFO",
    ] {
        if binding
            .environment()
            .get(key)
            .is_some_and(|value| !value.is_empty())
        {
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
    for (path, bytes) in binding.config_bytes() {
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
        if let Some(env) = table.get("env").and_then(toml::Value::as_table) {
            for key in ["RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
                if env.contains_key(key) {
                    return Err(format!(
                        "Cargo config {} sets [env] {key}; the fingerprinted compiler is not \
                         exactly bound",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Resolve the concrete compiler path without running anything.
#[cfg(unix)]
fn resolve_compiler_path(binding: &ScopeProof) -> Result<PathBuf, String> {
    if let Some(value) = binding.environment().get("RUSTC") {
        if value.is_empty() {
            return Err("RUSTC is set but empty".to_owned());
        }
        return Ok(PathBuf::from(value));
    }

    #[cfg(target_os = "macos")]
    {
        let scratch = RustupScratch::create()?;
        let selection = crate::seed::rustup_proxy::resolve_selection(
            binding.invocation().program(),
            binding.invocation().cwd(),
            binding.environment(),
            &scratch.cargo_home,
        )?;
        if let Some(selection) = selection {
            let rustc = selection.rustc.ok_or_else(|| {
                "rustup selected no implicit rustc for the trusted Cargo".to_owned()
            })?;
            return Ok(rustc.path);
        }
    }

    let parent = binding.invocation().program().parent().ok_or_else(|| {
        format!(
            "Cargo {} has no parent directory",
            binding.invocation().program().display()
        )
    })?;
    Ok(parent.join("rustc"))
}

/// Query the exact compiler twice, requiring one stable identity and one exact
/// `rustc -vV` transcript.
#[cfg(unix)]
fn probe_compiler(path: &Path) -> Result<(FileStamp, Vec<u8>, u64), String> {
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
    let before = FileStamp::of_file(&canonical)
        .map_err(|error| format!("cannot stamp compiler {}: {error}", canonical.display()))?;
    let verbose = rustc_verbose_version(&canonical)?;
    let after = FileStamp::of_file(&canonical)
        .map_err(|error| format!("cannot re-stamp compiler {}: {error}", canonical.display()))?;
    if before != after {
        return Err(format!(
            "compiler {} changed while it was queried",
            canonical.display()
        ));
    }
    let token = fingerprint_token(&verbose);
    Ok((after, verbose, token))
}

/// The live `Cargo build` probe cache must already fingerprint the exact
/// compiler, and the cache may carry no cached `rustc -vV` outputs.
///
/// A matching `rustc_fingerprint` is Cargo's own proof that a later build
/// would reuse its metadata-fingerprint key. A different value makes Cargo run
/// the compiler (`-vV`, `--print=cfg`), rebuild the fingerprint key from a
/// commit hash, and rewrite this cache before any unit byte is checked. The
/// planned units then describe a compiler Cargo was not using at plan time.
///
/// The per-key `outputs` cannot be re-encoded without Cargo's original `rustc`
/// words, so any cached output is uncertainty for this rule; an unexpected
/// successful probe would also change `successes`.
#[cfg(unix)]
fn observe_cache(proof: &ScopeProof, verbose: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(verbose)
        .map_err(|error| format!("compiler -vV output is not UTF-8: {error}"))?;
    let stable_hash = cargo_stable_hash_string(text);
    let path = proof.build_directory().join(".rustc_info.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // No cache means Cargo will probe the exact compiler next time and
            // derive its unit key from that probe; there is no stale key.
            return Ok(());
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect Cargo probe cache {}: {error}",
                path.display()
            ));
        }
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(format!(
            "Cargo probe cache {} is not a regular file",
            path.display()
        ));
    }
    let bytes = fs::read(&path)
        .map_err(|error| format!("cannot read Cargo probe cache {}: {error}", path.display()))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot parse Cargo probe cache {}: {error}", path.display()))?;
    let cached = value
        .get("rustc_fingerprint")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            format!(
                "Cargo probe cache {} has no rustc_fingerprint",
                path.display()
            )
        })?;
    if cached != stable_hash {
        return Err(format!(
            "Cargo probe cache {} fingerprints a different compiler ({} != {}); Cargo would \
             re-probe and rewrite it before planning units",
            path.display(),
            fingerprint_hex(cached),
            fingerprint_hex(stable_hash)
        ));
    }
    let outputs = value
        .get("outputs")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("Cargo probe cache {} has no outputs map", path.display()))?;
    if !outputs.is_empty() {
        // The per-argv keys cannot be re-encoded without Cargo's exact word
        // list, but one output must carry the exact compiler transcript that
        // matches the fingerprint key. The remaining cfg output cannot change
        // the token this rule relies on.
        let transcript = text.trim_end_matches('\n');
        let exact = outputs.values().any(|output| {
            output
                .get("stdout")
                .and_then(Value::as_str)
                .is_some_and(|stdout| stdout.trim_end_matches('\n') == transcript)
        });
        if !exact {
            return Err(format!(
                "Cargo probe cache {} carries {} compiler probes but none matches the exact \
                 rustc -vV transcript",
                path.display(),
                outputs.len()
            ));
        }
    }
    if value.get("successes").and_then(Value::as_object).is_none() {
        return Err(format!(
            "Cargo probe cache {} has no successes map",
            path.display()
        ));
    }
    Ok(())
}

/// Cargo's raw `rustc_stable_hash` of a string: the same stable hash with the
/// `str` suffix, without the fingerprint field's `3*low + high` fold.
#[cfg(unix)]
fn cargo_stable_hash_string(text: &str) -> u64 {
    let (low, _high) = siphash13_128(&[text.as_bytes(), &[0xff]].concat());
    low
}

/// Run the exact compiler `-vV` once. The caller requires an unchanged stamp
/// before and after this process.
#[cfg(unix)]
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
