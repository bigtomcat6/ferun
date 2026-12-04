//! Integration test that resolves its data at runtime.
//!
//! `CARGO_MANIFEST_DIR` is deliberately used instead of `include_str!`: a test
//! that only embeds bytes cannot detect a tool that moves or deletes files in
//! the package directory. A dedupe pass must leave this file readable and must
//! not rewrite it to a link or clone that changes observable metadata
//! unexpectedly.

use std::path::Path;

#[test]
fn data_file_is_found_relative_to_cargo_manifest_dir() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/fixture.txt");
    let contents = std::fs::read_to_string(&data)
        .unwrap_or_else(|error| panic!("read {}: {error}", data.display()));
    assert_eq!(contents.trim(), "ferun-fixture-data-v1");
}

#[test]
fn app_value_combines_dependency_and_proc_macro() {
    assert_eq!(fixture_app::app_value(), 84);
}
