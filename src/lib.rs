//! Ferun build-space inspection, conservative GC, and physical deduplication.
//!
//! This crate is the v0.1 implementation surface for the build-space manager.
//! Public modules are intentionally small and versioned so other Ferun workers
//! can depend on stable types (audit schema, report schema, inventory shapes)
//! without coupling to CLI parsing or platform backends that are not yet
//! integrated.

pub mod audit;
pub mod audit_state;
pub mod cargo_scope;
pub mod cargo_version;
pub mod cli;
pub mod clone_backend;
mod compiler;
pub mod config;
pub mod dedupe;
pub mod du;
pub mod gc;
pub mod hash;
pub mod install;
pub(crate) mod inventory;
pub mod lock;
mod loose_archiver;
mod loose_macho;
pub mod report;
pub mod roots;
#[cfg(target_os = "macos")]
pub mod seed;
pub mod util;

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
