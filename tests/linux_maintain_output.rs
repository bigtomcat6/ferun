//! Linux keeps the complete `ferun.maintenance/v1` default output.
//!
//! The macOS default path emits a compact summary and publishes the complete
//! report privately; Linux must keep its original full report on stdout and its
//! complete `ferun maintain:` diagnostic on stderr, and never create the macOS
//! private report directory. A malformed inputs file is rejected before any
//! child, scheduler, apply, or Cargo runs, so this regression is deterministic
//! and needs no host tooling.

#![cfg(not(target_os = "macos"))]

use std::fs;
use std::process::Command;

#[test]
fn default_maintain_keeps_the_full_report_contract_on_linux() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(home.join(".local/state")).unwrap();
    let inputs = dir.path().join("inputs.json");
    fs::write(&inputs, "{}").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ferun"))
        .env_clear()
        .env("HOME", &home)
        .arg("maintain")
        .arg("--inputs")
        .arg(&inputs)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "malformed inputs must exit non-zero: {output:#?}"
    );
    assert!(
        output.stdout.is_empty(),
        "an incomplete run must not print a partial report on stdout"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ferun maintain:"),
        "Linux keeps the full diagnostic prefix: {stderr}"
    );
    assert!(
        !stderr.contains("ferun.maintenance.summary/v1"),
        "the macOS compact summary must not appear on Linux: {stderr}"
    );
    assert!(
        !home.join(".local/state/ferun/maintenance-reports").exists(),
        "Linux never creates the macOS private report directory"
    );
}
