//! Ferun is an experimental Rust build and storage toolchain.
//!
//! This crate is the v0.1.0 bootstrap package. It intentionally exposes no
//! build-tool functionality yet. See the repository README for the intended
//! scope and current status.

/// Returns the crate version reported by Cargo at build time.
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_matches_package_version() {
        assert_eq!(crate::version(), env!("CARGO_PKG_VERSION"));
    }
}
