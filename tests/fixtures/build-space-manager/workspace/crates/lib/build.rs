// Build script with two jobs:
//
// 1. Emit deterministic, byte-identical files under OUT_DIR. These are real
//    Cargo build-script outputs, so they are valid dedupe candidates when the
//    same source tree is built in several worktrees.
// 2. Provide an opt-in handshake used by the concurrency test. When
//    FIXTURE_HANDSHAKE_DIR is set, the script announces that Cargo has entered
//    the build-script phase and waits for a release file. The test uses that
//    signal (never a sleep) to prove that Ferun notices the Cargo lock and
//    returns instead of blocking behind the build.
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn main() {
    if let Some(dir) = env::var_os("FIXTURE_HANDSHAKE_DIR") {
        run_handshake(PathBuf::from(dir));
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo always sets OUT_DIR"));
    fs::create_dir_all(&out_dir).expect("create OUT_DIR");

    // The generated source is included with include! from lib.rs. Keeping the
    // text deterministic makes it byte-identical across worktrees.
    fs::write(
        out_dir.join("generated.rs"),
        "pub const GENERATED_TOKEN: &str = \"ferun-fixture-generated-v1\";\n",
    )
    .expect("write generated.rs");

    // A non-Rust build-script artifact. It is intentionally stable so a dedupe
    // run can prove that arbitrary OUT_DIR files are handled, not only object
    // files and rlibs.
    fs::write(
        out_dir.join("build-output.txt"),
        "ferun fixture deterministic build output v1\n",
    )
    .expect("write build-output.txt");

    // A real build-script artifact above Ferun's 16 KiB dedupe floor. Every
    // worktree produces identical bytes, which gives the dedupe tests a
    // guaranteed cross-worktree candidate even when compiler objects embed
    // worktree-specific paths in debug information.
    let mut large = Vec::with_capacity(96 * 1024);
    while large.len() < 96 * 1024 {
        large.extend_from_slice(b"ferun-fixture-large-build-output-v1\n");
    }
    large.truncate(96 * 1024);
    fs::write(out_dir.join("large-output.bin"), &large).expect("write large-output.bin");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=FIXTURE_HANDSHAKE_DIR");
}

fn run_handshake(dir: PathBuf) {
    fs::create_dir_all(&dir).expect("create handshake directory");

    // Use create_new so a stale marker from a previous failed run cannot make
    // this build look started before it actually is.
    let started = dir.join("build-started");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&started)
    {
        Ok(mut file) => {
            use std::io::Write;
            writeln!(file, "pid={}", std::process::id()).expect("write build-started");
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("create build-started marker: {error}"),
    }

    let release = dir.join("release");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !release.exists() {
        if Instant::now() >= deadline {
            panic!(
                "fixture build script waited 120s for {}; the test harness did not release it",
                release.display()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
