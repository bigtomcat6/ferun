//! Ordinary library target consumed by the binary and by integration tests.

/// Returns a value that combines a normal path dependency with a proc-macro
/// expansion, so a fresh build genuinely exercises both artifact kinds.
#[must_use]
pub fn app_value() -> u64 {
 u64::from(fixture_lib::meaning()) + fixture_macros::answer!()
}

/// Third commit: second stable constant so binaries from different commits
/// can be distinguished at runtime.
#[must_use]
pub fn commit_tag() -> &'static str {
 "v0.1-commit-3"
}