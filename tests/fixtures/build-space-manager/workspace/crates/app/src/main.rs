//! Ordinary binary target. The build-space tests run it to verify that a
//! dedupe/GC decision did not corrupt or remove a linked executable.

fn main() {
    if std::env::var_os("FIXTURE_PANIC").is_some() {
        fixture_lib::panic_from_fixture();
    }
    let expected = u64::from(fixture_lib::meaning()) + fixture_macros::answer!();
    let actual = fixture_app::app_value();
    assert_eq!(u64::from(expected), actual);
    println!("fixture-app-ok value={actual}");
}
