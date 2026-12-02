//! A tiny ordinary library with a real build script.
//!
//! The `include!` below is important: Ferun's space manager must treat the
//! generated file as a build artifact, not as user source, and a dedupe or GC
//! decision must not invalidate Cargo's fingerprint for this crate.

include!(concat!(env!("OUT_DIR"), "/generated.rs"));

/// A stable value used by the binary and its integration test.
#[must_use]
pub fn meaning() -> u32 {
 42
}

/// Exposes the build-script output so tests can prove the generated file was
/// compiled in, not merely written to disk.
#[must_use]
pub fn generated_token() -> &'static str {
 GENERATED_TOKEN
}

/// Second commit adds this helper to change the build fingerprint.
#[must_use]
pub fn version_tag() -> &'static str {
 "v0.1-commit-2"
}

/// Panics from a stable source location. The macOS regression test uses the
/// resulting backtrace (and an LLDB breakpoint) to prove that debug
/// information survived removing a temporary object-file candidate.
#[must_use]
pub fn panic_from_fixture() -> ! {
 panic!("ferun-fixture-panic-marker");
}

#[cfg(test)]
mod tests {
 #[test]
 fn generated_source_was_included() {
 assert_eq!(crate::generated_token(), "ferun-fixture-generated-v1");
 }

 #[test]
 fn version_tag_is_set() {
 assert_eq!(crate::version_tag(), "v0.1-commit-2");
 }
}