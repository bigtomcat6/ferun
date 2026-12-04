//! Shared helpers for the Ferun build-space integration tests.
//!
//! These modules intentionally avoid external dependencies so the test binary
//! stays fast to link and does not pull in a second JSON parser or filesystem
//! walker. They are purpose-built for the assertions this suite needs: real
//! byte comparisons, real metadata, real process handshakes, and tolerant
//! JSON extraction from CLI stdout.
//!
//! Several helpers are only used by platform-gated tests (for example the
//! native clone/audit evidence on Unix and the Linux `FIDEDUPERANGE` worker).
//! On Windows those helpers are compiled but intentionally unused; the CLI
//! trial refuses Windows apply, so the platform module's own tests own that
//! coverage.
#![cfg_attr(windows, allow(dead_code))]

pub mod build_ops;
pub mod cow;
pub mod ferun;
pub mod fixture;
pub mod fsutil;
pub mod json;
#[cfg(target_os = "linux")]
pub mod linux_worker;
pub mod process;
pub mod report;
