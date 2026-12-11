//! Exact stable Cargo release admission.
//!
//! This module is the single authority for every cargo-version gate in Ferun:
//! the seed/package-inventory gate, the `cargo_scope` workspace scope proof,
//! the GC lock-first scope path, and the dedupe/build-space fixture discovery
//! that chooses a supported modern producer. A Cargo binary is admitted only
//! when its own `cargo <version> ...` identity line names one of the exact
//! supported stable releases below. There is deliberately no range match, no
//! `>=` comparison, and no prerelease/beta admission. Every refusal names the
//! observed version and the supported list.

/// Exact stable Cargo release versions whose modern whole-unit layout Ferun
/// supports.
///
/// Add a release only after its hosted fixtures and regressions pass. Beta and
/// release-candidate spellings are never entries here.
///
/// `1.101.0` is the next scheduled stable release; it was added after the
/// beta/1.100.1 hosted matrix passed, and its own hosted recheck is tracked for
/// after the stable publication. `1.100.1` remains the captured baseline used
/// by every checked-in hosted fixture.
pub const SUPPORTED_STABLE_CARGO_VERSIONS: &[&str] = &["1.100.1", "1.101.0"];

/// Return the `cargo --version` identity token (for example `1.100.1` or
/// `1.101.0-beta.5`) from real Cargo stdout.
///
/// Only Cargo's own `cargo <semver> ...` identity line is accepted; the exact
/// spelling is preserved so admission is an exact string comparison and the
/// observed value can be reported verbatim on refusal.
#[must_use]
pub fn cargo_identity_version(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let version = text.strip_prefix("cargo ")?.split_whitespace().next()?;
    (!version.is_empty()).then(|| version.to_owned())
}

/// Whether `version` is one of the exact supported stable Cargo releases.
#[must_use]
pub fn is_supported_cargo_version(version: &str) -> bool {
    SUPPORTED_STABLE_CARGO_VERSIONS.contains(&version)
}

/// Render the supported stable Cargo list for diagnostics.
#[must_use]
pub fn supported_cargo_versions() -> String {
    SUPPORTED_STABLE_CARGO_VERSIONS.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_list_refuses_beta_and_unknown_stable_spellings() {
        for supported in SUPPORTED_STABLE_CARGO_VERSIONS {
            assert!(
                is_supported_cargo_version(supported),
                "{supported} must be admitted"
            );
        }
        assert!(is_supported_cargo_version("1.100.1"));
        for refused in [
            "1.100.0",
            "1.100.1-beta.1",
            "9.9.9-beta.5",
            "1.101.1",
            "1.102.0",
            "cargo 1.100.1 (3acc79c0c 2026-11-05)",
            "",
        ] {
            assert!(
                !is_supported_cargo_version(refused),
                "{refused} must not be admitted by exact stable equality"
            );
        }
        assert_eq!(
            cargo_identity_version(b"cargo 1.101.0-beta.5 (111443f3d 2026-11-05)\n").as_deref(),
            Some("1.101.0-beta.5")
        );
        assert_eq!(
            cargo_identity_version(b"cargo 1.100.1 (3acc79c0c 2026-11-05)\n").as_deref(),
            Some("1.100.1")
        );
        assert_eq!(cargo_identity_version(b"not-cargo\n"), None);
        assert_eq!(cargo_identity_version(b"cargo\n"), None);
        assert_eq!(
            cargo_identity_version(b"cargo 1.100.1"),
            Some("1.100.1".into())
        );
        assert_eq!(
            supported_cargo_versions(),
            SUPPORTED_STABLE_CARGO_VERSIONS.join(", ")
        );
    }
}
