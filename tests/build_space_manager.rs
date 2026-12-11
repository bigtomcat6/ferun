//! Integration tests for the Ferun build-space manager.
//!
//! These tests are deliberately end-to-end: they create a real Cargo
//! workspace, initialize Git, add three worktrees at different commits, run
//! native Cargo to produce real artifacts (build script, proc macro, rlib,
//! codegen objects, integration test output), and then exercise the
//! provisional CLI:
//!
//! ```text
//! ferun {du,gc,dedupe} [PATH ...] [--json] [--config FILE]
//! mutation flags: --apply --audit FILE
//! ```
//!
//! A test that cannot run because the product does not implement the command
//! yet is reported as a hard failure. Nothing is silently marked as passed.
//! Platform limitations (for example no CoW on ext4) are asserted explicitly:
//! dedupe must report the limitation and leave every candidate untouched.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::time::Duration;

#[cfg(not(windows))]
use support::build_ops;
#[cfg(not(windows))]
use support::cow;
#[cfg(not(windows))]
use support::cow::CowExpectation;
use support::ferun::Ferun;
use support::fixture::Fixture;
use support::fsutil;
#[cfg(not(windows))]
use support::json;
use support::json::Json;
#[cfg(not(windows))]
use support::process;
#[cfg(not(windows))]
use support::report::{self, Audit};

#[cfg(not(windows))]
const CARGO_TIMEOUT: Duration = Duration::from_secs(600);

const HOSTED_CARGO_VERSION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/hosted-output/macos-26.6.1/cargo-version.txt"
));
#[cfg(not(windows))]
const HOSTED_BUILD_MESSAGES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/hosted-output/macos-26.6.1/cargo-build-messages.jsonl"
));

#[test]
fn shared_cargo_version_parser_accepts_actual_hosted_output() {
    assert_eq!(
        support::fixture::cargo_version_text(HOSTED_CARGO_VERSION),
        Some((1, 100, 1)),
        "observed hosted cargo --version output: {HOSTED_CARGO_VERSION:?}"
    );
}

#[test]
fn shared_modern_cargo_selection_uses_the_exact_stable_product_list() {
    assert!(
        ferun::cargo_version::is_supported_cargo_version("1.100.1"),
        "the hosted baseline must stay in the exact stable list"
    );
    for refused in ["1.100.0", "1.101.1", "9.9.9-beta.5"] {
        assert!(
            !ferun::cargo_version::is_supported_cargo_version(refused),
            "{refused} must not be admitted by the shared build-space selection"
        );
    }
}

#[cfg(not(windows))]
#[test]
fn shared_cargo_artifact_parser_accepts_actual_hosted_output() {
    let artifacts = support::process::parse_cargo_artifacts(HOSTED_BUILD_MESSAGES);
    assert_eq!(
        artifacts.len(),
        4,
        "observed hosted cargo --message-format=json output:\n{HOSTED_BUILD_MESSAGES}"
    );
    assert_eq!(
        artifacts[0].package_id,
        "registry+https://github.com/rust-lang/crates.io-index#itoa@1.0.11"
    );
    assert_eq!(artifacts[0].target_name, "itoa");
    assert!(!artifacts[0].fresh);
    assert_eq!(artifacts[0].filenames.len(), 2);
    assert_eq!(artifacts[2].target_name, "build-script-build");
    assert_eq!(
        artifacts[2].filenames,
        vec![PathBuf::from(
            "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-0/target/debug/build/leptos/b19275efc7d272d1/out/build_script_build"
        )]
    );
    assert_eq!(artifacts[3].target_name, "leptos");
}

// ---------------------------------------------------------------------------
// du: read-only inventory on a real three-worktree build
// ---------------------------------------------------------------------------

#[test]
fn du_reports_real_workspace_and_creates_nothing() {
    let fixture = fixture("du-readonly");
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));

    let target_roots = target_roots(&fixture);
    let before = fsutil::snapshot_many(&target_roots);
    let before_listing = directory_listing(&fixture.root);

    let ferun = Ferun::new();
    let report = ferun.du(&fixture, &fixture.worktrees, Some(&fixture.config));

    let after = fsutil::snapshot_many(&target_roots);
    assert_eq!(
        before, after,
        "ferun du must not create, modify, or delete any file in target directories"
    );
    assert_eq!(
        before_listing,
        directory_listing(&fixture.root),
        "ferun du must not create an audit log, lock, cache, or other path"
    );

    assert_eq!(
        report.get("schema").and_then(Json::as_str),
        Some("ferun.report/v1"),
        "unexpected report schema:\n{}",
        report.to_pretty_string()
    );
    assert_eq!(
        report.get("command").and_then(Json::as_str),
        Some("du"),
        "du must identify itself in the report"
    );
    assert_eq!(
        report.get("mode").and_then(Json::as_str),
        Some("dry-run"),
        "du is always read-only"
    );

    let layouts = report
        .get("layouts")
        .and_then(Json::as_array)
        .unwrap_or_else(|| {
            panic!(
                "du report has no `layouts` array:\n{}",
                report.to_pretty_string()
            )
        });
    assert!(
        layouts.len() >= fixture.worktrees.len(),
        "expected at least one layout per worktree, found {}:\n{}",
        layouts.len(),
        report.to_pretty_string()
    );
    for layout in layouts {
        assert_eq!(
            layout.get("known").and_then(Json::as_bool),
            Some(true),
            "fixture target must be a recognized Cargo layout: {}",
            layout.to_pretty_string()
        );
    }

    let files = report
        .get("files")
        .and_then(Json::as_array)
        .unwrap_or_else(|| panic!("du report has no `files` array"));
    let known = report
        .get("totals")
        .and_then(|totals| totals.get("known"))
        .unwrap_or_else(|| panic!("du report has no totals.known"));
    let known_items = known.get("items").and_then(Json::as_u64).unwrap_or(0);
    let known_bytes = known
        .get("bytes")
        .and_then(Json::as_u64)
        .unwrap_or_else(|| panic!("du report totals.known.bytes is missing"));
    assert!(known_items > 0, "du must count real files");
    assert!(known_bytes > 0, "du must count real bytes");
    assert_eq!(
        known_items,
        files.len() as u64,
        "known file count must match the unique physical files in `files`"
    );

    // Every counted artifact must actually exist. A report that invents paths
    // is worse than no report.
    for file in files {
        let path = file
            .get("path")
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("file entry without path: {}", file.to_pretty_string()));
        assert!(
            Path::new(path).is_file(),
            "du reported a file that does not exist: {path}"
        );
        let bytes = file
            .get("bytes")
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("file entry without bytes: {path}"));
        assert!(bytes > 0, "du reported zero bytes for {path}");
    }

    assert_known_worktree_markers(&report, &fixture);
}

#[test]
fn du_detects_cross_worktree_build_output_duplicates() {
    let fixture = fixture("du-duplicates");
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));

    let ferun = Ferun::new();
    let report = ferun.du(&fixture, &fixture.worktrees, None);
    let recoverable = report
        .get("recoverable")
        .unwrap_or_else(|| panic!("du report has no `recoverable` section"));
    let candidate_files = recoverable
        .get("candidate_files")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let candidate_bytes = recoverable
        .get("candidate_bytes")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    assert!(
        candidate_files >= 2,
        "expected at least two duplicate artifact files across worktrees, got {candidate_files}:\n{}",
        report.to_pretty_string()
    );
    assert!(
        candidate_bytes > 0,
        "recoverable candidate bytes must be non-zero when files are duplicated"
    );

    // Confirm the product's claim against independent hashing of the real
    // build-script output. The 96 KiB deterministic file is above the floor.
    let large_files = fixture
        .worktrees
        .iter()
        .map(|worktree| find_build_output(worktree, "large-output.bin"))
        .collect::<Vec<_>>();
    for path in &large_files {
        assert!(
            path.is_file(),
            "expected build-script output {} to exist",
            path.display()
        );
    }
    let first = fsutil::file_meta(&large_files[0]).expect("stat first large output");
    for path in &large_files[1..] {
        let meta = fsutil::file_meta(path).expect("stat large output");
        assert_eq!(first.digest, meta.digest, "large build outputs must match");
        assert_eq!(first.len, meta.len);
    }
    assert!(
        large_files.iter().all(|path| {
            fsutil::file_meta(path)
                .map(|meta| meta.len >= 16 * 1024)
                .unwrap_or(false)
        }),
        "duplicate candidate must clear the 16 KiB dedupe floor"
    );

    // Recoverable counters must never be folded into the storage total.
    let known = report
        .get("totals")
        .and_then(|totals| totals.get("known"))
        .and_then(|known| known.get("bytes"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let reclaimable = recoverable
        .get("reclaimable_bytes")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    assert!(
        reclaimable <= known,
        "reclaimable bytes ({reclaimable}) cannot exceed known bytes ({known})"
    );
}

#[test]
fn du_honors_idle_and_stale_configuration() {
    let fixture = fixture("du-config");
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));

    // Rewrite the config with explicit, valid values. Both spellings (integer
    // and "Nd") are accepted by the documented config parser.
    fixture
        .write_config("idle_days = 2\nstale_days = \"3d\"\n")
        .expect("write config");
    let ferun = Ferun::new();
    let report = ferun.du(&fixture, &fixture.worktrees, Some(&fixture.config));
    let summary = report
        .get("config")
        .unwrap_or_else(|| panic!("du report has no effective `config` section"));
    assert_eq!(
        summary.get("idle_days").and_then(Json::as_u64),
        Some(2),
        "effective idle_days must be reported"
    );
    assert_eq!(
        summary.get("stale_days").and_then(Json::as_u64),
        Some(3),
        "effective stale_days must be reported"
    );

    // With a zero stale threshold, freshly built targets are not stale.
    fixture
        .write_config("idle_days = 0\nstale_days = 3650\n")
        .expect("write config");
    let report = ferun.du(&fixture, &fixture.worktrees, Some(&fixture.config));
    for layout in report
        .get("layouts")
        .and_then(Json::as_array)
        .expect("layouts")
    {
        assert_eq!(
            layout.get("stale").and_then(Json::as_bool),
            Some(false),
            "a target built moments ago must not be stale at 3650 days: {}",
            layout.to_pretty_string()
        );
    }
}

// ---------------------------------------------------------------------------
// dedupe: dry-run, apply, and byte/metadata preservation
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
#[test]
fn dedupe_dry_run_plans_without_changing_bytes_or_metadata() {
    let Some(fixture) = legacy_fixture("dedupe-dry-run") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);
    let expectation = cow::expectation(&fixture.root);

    let roots = target_roots(&fixture);
    let before = fsutil::snapshot_many(&target_roots(&fixture));
    let ferun = Ferun::new();
    let report = ferun.dedupe(&fixture, &roots, false, None, Some(&fixture.config));
    let after = fsutil::snapshot_many(&target_roots(&fixture));

    assert_eq!(
        before, after,
        "dedupe without --apply must not change any file, including mtime and link count"
    );
    assert_eq!(
        report.get("mode").and_then(Json::as_str),
        Some("dry-run"),
        "dedupe without --apply must report dry-run"
    );

    let planned = report
        .get("totals")
        .and_then(|totals| totals.get("planned"))
        .unwrap_or_else(|| panic!("dedupe report has no totals.planned"));
    let planned_items = planned.get("items").and_then(Json::as_u64).unwrap_or(0);
    if expectation.is_yes() {
        assert!(
            planned_items > 0,
            "a CoW-capable fixture must produce a non-empty dedupe plan:\n{}",
            report.to_pretty_string()
        );
    } else if expectation.is_no() {
        assert_eq!(
            planned_items,
            0,
            "a non-CoW filesystem must not plan clones:\n{}",
            report.to_pretty_string()
        );
    } else {
        panic!(
            "FERUN_FIXTURE_EXPECT_COW=yes but the live CoW probe failed on {}; \
             fix the fixture filesystem instead of accepting a false pass",
            cow::filesystem_description(&fixture.root)
        );
    }
    assert_eq!(
        report.get("complete").and_then(Json::as_bool),
        Some(true),
        "a read-only plan must be complete:\n{}",
        report.to_pretty_string()
    );
}

#[cfg(not(windows))]
#[test]
fn dedupe_apply_replaces_a_real_duplicate_and_preserves_metadata() {
    let Some(fixture) = legacy_fixture("dedupe-apply") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);
    let expectation = cow::expectation(&fixture.root);
    let roots = target_roots(&fixture);
    if !expectation.is_yes() {
        let before = fsutil::snapshot_many(&roots);
        let ferun = Ferun::new();
        let report = ferun.dedupe(
            &fixture,
            &roots,
            true,
            Some(&fixture.audit("dedupe-unsupported")),
            Some(&fixture.config),
        );
        let after = fsutil::snapshot_many(&roots);
        assert_eq!(
            before, after,
            "dedupe on a non-CoW filesystem must not change any artifact"
        );
        assert_unsupported_apply(&fixture, &report, expectation);
        return;
    }
    let capability = cow::native_capability_evidence(&fixture.root)
        .unwrap_or_else(|error| panic!("native capability evidence required: {error}"));
    eprintln!("dedupe fixture capability: {capability}");

    // Select a concrete byte-identical build-script candidate and capture its
    // metadata before Ferun runs. The assertions below are about this exact
    // file, not a summary count.
    let (source, destination) = select_dedupe_candidate(&fixture);
    let before_source = fsutil::file_meta(&source).expect("stat source");
    let before_destination = fsutil::file_meta(&destination).expect("stat destination");
    let before_bytes = fs::read(&destination).expect("read destination bytes");
    assert_eq!(
        fs::read(&source).expect("read source bytes"),
        before_bytes,
        "fixture candidate must be byte-identical before dedupe"
    );
    if cfg!(unix) {
        assert_ne!(
            before_source.inode, before_destination.inode,
            "dedupe candidate must start as two separate inodes"
        );
    }

    let audit = fixture.audit("dedupe-apply");
    let ferun = Ferun::new();
    let report = ferun.dedupe(&fixture, &roots, true, Some(&audit), Some(&fixture.config));

    assert_eq!(
        report.get("mode").and_then(Json::as_str),
        Some("apply"),
        "dedupe --apply must report apply mode"
    );
    assert_eq!(
        report.get("complete").and_then(Json::as_bool),
        Some(true),
        "dedupe --apply must complete on a CoW fixture:\n{}",
        report.to_pretty_string()
    );

    let after_source = fsutil::file_meta(&source).expect("stat source after");
    let after_destination = fsutil::file_meta(&destination).expect("stat destination after");
    assert_eq!(
        after_destination.digest, before_destination.digest,
        "dedupe must preserve destination content byte-for-byte"
    );
    assert_eq!(
        after_destination.len, before_destination.len,
        "dedupe must preserve destination length"
    );
    assert_eq!(
        after_destination.mtime(),
        before_destination.mtime(),
        "dedupe must preserve destination mtime"
    );
    assert_eq!(
        after_destination.mode, before_destination.mode,
        "dedupe must preserve destination permissions"
    );
    assert_eq!(
        after_destination.nlink, 1,
        "dedupe uses a CoW clone, not a hard link, so nlink must stay 1"
    );
    // Platform-specific inode identity: macOS replaces the destination with a
    // staged clone via renameat, so a real replacement yields a new inode;
    // Linux shares extents in place with FIDEDUPERANGE (same inode). The
    // candidate selector above ensures the chosen destination is actually in
    // Ferun's plan (single-link, build/deps artifact), so inode preservation
    // would mean the promised replacement did not happen.
    #[cfg(target_os = "macos")]
    assert_ne!(
        after_destination.inode, before_destination.inode,
        "the macOS staged clone must be a real replacement, not an unchanged inode"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        after_destination.inode, before_destination.inode,
        "Linux FIDEDUPERANGE shares extents in place and must preserve the destination inode"
    );
    assert_eq!(
        after_source.nlink, 1,
        "the source must remain an independent single-link file"
    );
    assert_eq!(
        after_source.digest, before_source.digest,
        "dedupe must not change source content"
    );

    // Positive dedupe evidence: a successful logical audit record with the
    // destination's length is stronger than "the bytes did not change". On
    // Linux, `filefrag` shared-extent evidence is required when the tool is
    // available; unavailable evidence is printed explicitly, never counted as
    // a silent pass.
    let audit = Audit::read(&audit).expect("read dedupe audit");
    let audited_bytes = audit
        .successful_clone_bytes(&destination)
        .unwrap_or_else(|| {
            panic!(
                "dedupe must emit a successful dedupe-clone audit record for {}\naudit:\n{}",
                destination.display(),
                audit.raw
            )
        });
    assert_eq!(
        audited_bytes, before_destination.len,
        "audit logical bytes must equal the deduplicated destination length"
    );
    // The product may choose any byte-identical member of the duplicate group
    // as the clone source. Require that the recorded source is real, is not
    // the destination itself, and carries exactly the destination's original
    // bytes; do not assume the fixture's first-listed pair member was chosen.
    let recorded_source = audit
        .successful_clone_source(&destination)
        .unwrap_or_else(|| {
            panic!(
                "dedupe audit must name the actual clone source for {}\naudit:\n{}",
                destination.display(),
                audit.raw
            )
        });
    assert!(
        !fsutil::same_path(&recorded_source, &destination),
        "dedupe audit must not claim the destination cloned itself: {}\naudit:\n{}",
        recorded_source.display(),
        audit.raw
    );
    let recorded_source_meta = fsutil::file_meta(&recorded_source).unwrap_or_else(|error| {
        panic!(
            "dedupe audit names a source that is not a readable file: {}: {error}\naudit:\n{}",
            recorded_source.display(),
            audit.raw
        )
    });
    assert_eq!(
        recorded_source_meta.digest,
        before_destination.digest,
        "dedupe audit source {} must be byte-identical to the original destination",
        recorded_source.display()
    );
    assert_eq!(
        recorded_source_meta.len,
        before_destination.len,
        "dedupe audit source {} must have the destination's original length",
        recorded_source.display()
    );
    #[cfg(target_os = "linux")]
    match fsutil::shared_extent_evidence(&destination) {
        Some(true) => eprintln!("dedupe fixture reports shared extents via filefrag"),
        Some(false) => panic!(
            "dedupe audit reported success but filefrag found no shared extent for {}",
            destination.display()
        ),
        None => eprintln!(
            "LIMITATION: filefrag is unavailable; relying on the successful audit record and \
             native reflink capability evidence"
        ),
    }

    // Prove contents are still isolated: writing to the clone's destination
    // must not alter the actual recorded source after CoW.
    fs::write(&destination, b"ferun-cow-isolation-probe").expect("write probe");
    assert_eq!(
        fs::read(&recorded_source).expect("read recorded source"),
        before_bytes,
        "writing the deduped destination must not change the recorded clone source {}; \
         this proves the filesystem used real copy-on-write",
        recorded_source.display()
    );
    // Restore the candidate so the following Cargo checks see the original.
    fs::write(&destination, &before_bytes).expect("restore destination");
    fsutil::set_mtime_exact(
        &destination,
        before_destination.mtime_secs,
        before_destination.mtime_nanos,
    )
    .expect("restore destination mtime");

    let evicted = report
        .get("totals")
        .and_then(|totals| totals.get("evicted"))
        .unwrap_or_else(|| panic!("dedupe report has no totals.evicted"));
    let evicted_items = evicted.get("items").and_then(Json::as_u64).unwrap_or(0);
    assert!(
        evicted_items > 0,
        "dedupe --apply on a CoW filesystem must report a completed replacement:\n{}",
        report.to_pretty_string()
    );
    assert!(
        audit.has_action("dedupe") || audit.has_action("clone"),
        "audit must record a dedupe/clone action, got {:?}\naudit:\n{}",
        audit.actions(),
        audit.raw
    );

    // A real build must remain fresh: Cargo's fingerprints were not
    // invalidated by the metadata-preserving replacement.
    assert_cargo_remains_fresh(&fixture);
}

// ---------------------------------------------------------------------------
// gc: dry-run, eviction evidence, and real stale units
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
#[test]
fn gc_dry_run_never_removes_and_apply_reports_truthful_evictions() {
    let Some(fixture) = legacy_fixture("gc-apply") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);

    // Create a real stale unit using a different rustc fingerprint, then
    // restore the normal build. The stale artifacts stay on disk.
    let stale = build_ops::create_stale_units(&fixture, &fixture.main)
        .unwrap_or_else(|error| panic!("create stale units: {error}"));

    let before_dry = fsutil::snapshot_many(&target_roots(&fixture));
    let ferun = Ferun::new();
    let apply_roots = target_roots(&fixture);
    let dry = ferun.gc(
        &fixture,
        &target_roots(&fixture),
        false,
        None,
        Some(&fixture.config),
        &[],
    );
    let after_dry = fsutil::snapshot_many(&target_roots(&fixture));
    assert_eq!(
        before_dry, after_dry,
        "gc without --apply must not remove or modify files"
    );
    assert_eq!(
        dry.get("mode").and_then(Json::as_str),
        Some("dry-run"),
        "gc without --apply must report dry-run"
    );

    let planned = dry
        .get("totals")
        .and_then(|totals| totals.get("planned"))
        .unwrap_or_else(|| panic!("gc report has no totals.planned"));
    let planned_items = planned.get("items").and_then(Json::as_u64).unwrap_or(0);
    let decided = !stale.files.is_empty() || !stale.incremental_dirs.is_empty();
    if decided {
        assert!(
            planned_items > 0,
            "gc must plan eviction of the real stale units it just detected:\n{}",
            dry.to_pretty_string()
        );
    }

    let audit = fixture.audit("gc-apply");
    let apply = ferun.gc(
        &fixture,
        &apply_roots,
        true,
        Some(&audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        apply.get("complete").and_then(Json::as_bool),
        Some(true),
        "gc --apply must complete:\n{}",
        apply.to_pretty_string()
    );

    let after_apply = fsutil::snapshot_many(&target_roots(&fixture));
    let removed = fsutil::removed_paths(&before_dry, &after_apply);
    let evicted = apply
        .get("totals")
        .and_then(|totals| totals.get("evicted"))
        .unwrap_or_else(|| panic!("gc report has no totals.evicted"));
    let evicted_items = evicted.get("items").and_then(Json::as_u64).unwrap_or(0);
    if decided {
        assert!(
            evicted_items > 0,
            "gc --apply must report the stale eviction it actually performed:\n{}",
            apply.to_pretty_string()
        );
        assert!(
            evicted_items as usize <= removed.len(),
            "evicted operation count ({evicted_items}) cannot exceed the files actually removed ({})",
            removed.len()
        );
        assert!(
            !removed.is_empty(),
            "gc reported evictions but the filesystem shows no removed paths"
        );

        let audit = Audit::read(&audit).expect("read gc audit");
        for path in &removed {
            assert!(
                audit.mentions_or_ancestor(path),
                "every removed path must be attributed in the audit log: {}\naudit:\n{}",
                path.display(),
                audit.raw
            );
            assert!(
                audit.has_action("evict")
                    || audit.has_action("remove")
                    || audit.has_action("cleanup"),
                "audit must record a real attempted eviction action for {}\naudit:\n{}",
                path.display(),
                audit.raw
            );
        }
        for stale_file in &stale.files {
            if !stale_file.exists() {
                assert!(
                    audit.mentions(stale_file),
                    "audit must attribute removal of stale unit {}",
                    stale_file.display()
                );
            }
        }
        for directory in &stale.incremental_dirs {
            if !directory.exists() {
                assert!(
                    audit.mentions(directory),
                    "audit must attribute removal of stale incremental directory {}",
                    directory.display()
                );
            }
        }
    } else {
        assert_eq!(
            removed.len(),
            0,
            "gc must not remove anything when it had no auditable stale unit"
        );
    }

    // A real build after GC must be fresh and correct. This distinguishes a
    // legitimate eviction of unreferenced state from damage to live outputs.
    assert_cargo_remains_fresh(&fixture);
    for worktree in &fixture.worktrees {
        let output = fixture
            .run_app(worktree, &[])
            .unwrap_or_else(|error| panic!("run fixture app in {}: {error}", worktree.display()));
        assert!(
            output.status.success(),
            "fixture binary must still run after gc --apply in {}:\n{}",
            worktree.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("fixture-app-ok"),
            "fixture binary output changed after gc --apply"
        );
    }
}

#[cfg(not(windows))]
#[test]
fn gc_attributes_every_recompile_and_distinguishes_incremental_limits() {
    let Some(fixture) = legacy_fixture("gc-recompile") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);

    // Warm state before the GC run so any `Compiling` line afterwards is a
    // genuine invalidation, not first-time noise.
    let stale = build_ops::create_stale_units(&fixture, &fixture.main)
        .unwrap_or_else(|error| panic!("create stale units: {error}"));
    let ferun = Ferun::new();
    let audit = fixture.audit("gc-recompile");
    let apply = ferun.gc(
        &fixture,
        &target_roots(&fixture),
        true,
        Some(&audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        apply.get("complete").and_then(Json::as_bool),
        Some(true),
        "gc --apply must complete:\n{}",
        apply.to_pretty_string()
    );

    // Run Cargo with JSON messages and check freshness. Every non-fresh
    // artifact must be defensible in the report: it belongs to a worktree the
    // report says was touched, and the report must have attributed the
    // corresponding unit. If a recompile happens with no attribution, the
    // test fails even though the build succeeds.
    for worktree in &fixture.worktrees {
        let artifacts = run_cargo_build_json(&fixture, worktree)
            .unwrap_or_else(|error| panic!("cargo build --message-format=json: {error}"));
        let not_fresh = artifacts
            .iter()
            .filter(|artifact| !artifact.fresh)
            .map(|artifact| format!("{} ({})", artifact.target_name, artifact.package_id))
            .collect::<Vec<_>>();
        if not_fresh.is_empty() {
            continue;
        }
        let justified = recompile_justified_by_gc(&apply, worktree);
        assert!(
            justified,
            "Cargo recompiled {} in {} after gc --apply, but the GC report does not attribute \
             any eviction to that worktree.\nartifacts:\n{:?}\nreport:\n{}",
            not_fresh.len(),
            worktree.display(),
            not_fresh,
            apply.to_pretty_string()
        );
    }

    // Incremental-only limits must be explicit, not a silent pass. When the
    // fixture created incremental directories, GC may remove them; if it did,
    // it must have audited them. It must never claim to have removed compiler
    // incremental state that it left on disk.
    let audit = Audit::read(&audit).expect("read gc audit");
    for directory in &stale.incremental_dirs {
        let still_there = directory.is_dir();
        let audited = audit.mentions(directory);
        assert!(
            still_there || audited,
            "an incremental directory that GC removed must be audited: {}",
            directory.display()
        );
        if !still_there {
            assert!(
                audit.raw.to_ascii_lowercase().contains("incremental")
                    || audit.has_action("evict")
                    || audit.has_action("remove"),
                "removing incremental state must be identified as such in the audit"
            );
        }
    }

    // Correctness after eviction: the binary still runs and reports its
    // expected value.
    for worktree in &fixture.worktrees {
        let output = fixture
            .run_app(worktree, &[])
            .unwrap_or_else(|error| panic!("run fixture app in {}: {error}", worktree.display()));
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("fixture-app-ok"),
            "fixture app must still run after gc --apply:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(not(windows))]
#[test]
fn gc_incremental_only_eviction_is_real_and_outputs_fresh() {
    let Some(fixture) = legacy_fixture("gc-incremental-only") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);
    let stale = build_ops::create_stale_units(&fixture, &fixture.main)
        .unwrap_or_else(|error| panic!("create stale units: {error}"));
    assert!(
        !stale.incremental_dirs.is_empty(),
        "fixture did not produce a real Cargo incremental directory to evict"
    );

    let before = fsutil::snapshot_many(&target_roots(&fixture));
    let ferun = Ferun::new();
    let audit = fixture.audit("gc-incremental-only");
    let report = ferun.gc(
        &fixture,
        &target_roots(&fixture),
        true,
        Some(&audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        report.get("complete").and_then(Json::as_bool),
        Some(true),
        "incremental-only gc must complete:\n{}",
        report.to_pretty_string()
    );
    let after = fsutil::snapshot_many(&target_roots(&fixture));
    let removed = fsutil::removed_paths(&before, &after);
    let audit = Audit::read(&audit).expect("read incremental-only audit");
    let mut evicted_dirs = 0;
    for directory in &stale.incremental_dirs {
        if directory.exists() {
            continue;
        }
        evicted_dirs += 1;
        assert!(
            audit.mentions_or_ancestor(directory),
            "removed incremental directory must be audited: {}",
            directory.display()
        );
    }
    assert!(
        evicted_dirs > 0,
        "gc --apply must really remove at least one stale incremental directory; \
         before/after removed entries: {:?}\nreport:\n{}",
        removed,
        report.to_pretty_string()
    );
    assert!(
        audit.raw.to_ascii_lowercase().contains("incremental") || audit.has_action("evict"),
        "incremental eviction must be distinguishable in the audit:\n{}",
        audit.raw
    );

    // All live outputs must still be fresh. This is stronger than merely
    // allowing Cargo to absorb an eviction into a rebuild.
    assert_cargo_remains_fresh(&fixture);
    for worktree in &fixture.worktrees {
        let output = fixture
            .run_app(worktree, &[])
            .unwrap_or_else(|error| panic!("run fixture app in {}: {error}", worktree.display()));
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("fixture-app-ok"),
            "fixture app must run after incremental-only eviction:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// concurrency: Ferun must not block behind an active Cargo build
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
#[test]
fn gc_apply_skips_while_a_real_cargo_build_holds_the_lock() {
    let fixture = fixture("concurrent-lock");
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));

    // Force a real build-script execution in a fresh profile so Cargo holds
    // its profile lock. The build script announces that it is running; no
    // sleep is used as an oracle.
    let probe_target = fixture.main.join("target-concurrent");
    let handshake = fixture.handshake_dir.join("cargo-build");
    let started = handshake.join("build-started");
    let release = handshake.join("release");
    let _ = fs::remove_dir_all(&handshake);

    let stdout_log = fixture.log("cargo-concurrent.stdout");
    let stderr_log = fixture.log("cargo-concurrent.stderr");
    let mut child = fixture
        .cargo_spawn(
            &fixture.main,
            &[
                "build",
                "--workspace",
                "--all-targets",
                "--offline",
                "--target-dir",
                probe_target.to_str().expect("UTF-8 path"),
            ],
            &[(
                "FIXTURE_HANDSHAKE_DIR".to_owned(),
                handshake.display().to_string(),
            )],
            &stdout_log,
            &stderr_log,
        )
        .unwrap_or_else(|error| panic!("spawn cargo build: {error}"));

    let started_after =
        process::wait_for_file(&started, Duration::from_secs(60)).unwrap_or_else(|error| {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "cargo build never entered the build script: {error}\nstderr:\n{}",
                fs::read_to_string(&stderr_log).unwrap_or_default()
            );
        });
    assert!(
        started_after < Duration::from_secs(60),
        "build handshake arrived too late to be a useful concurrency oracle"
    );

    // While Cargo holds target-concurrent's lock, Ferun must return quickly
    // with an explicit lock/skip result. It must not wait for the lock and
    // must not remove the profile being built. Cargo may continue compiling
    // unrelated units while the build script waits, so the invariant is the
    // report plus a successful post-build, not a byte-identical snapshot.
    let ferun = Ferun::new();
    let audit = fixture.audit("concurrent-gc");
    let ferun_stdout = fixture.log("ferun-concurrent.stdout");
    let ferun_stderr = fixture.log("ferun-concurrent.stderr");
    let command_start = std::time::Instant::now();
    let ferun_args = [
        "gc".to_owned(),
        "--json".to_owned(),
        "--apply".to_owned(),
        "--audit".to_owned(),
        audit.display().to_string(),
        "--config".to_owned(),
        fixture.config.display().to_string(),
        probe_target.display().to_string(),
    ];
    let ferun_arg_refs = ferun_args.iter().map(String::as_str).collect::<Vec<_>>();
    let mut ferun_child = process::spawn_with_log(
        &ferun.program,
        &ferun_arg_refs,
        &fixture.main,
        &fixture.base_env(),
        &ferun_stdout,
        &ferun_stderr,
    )
    .unwrap_or_else(|error| panic!("spawn ferun gc during build: {error}"));

    // Poll for completion, but bound the wait. If Ferun blocks on Cargo's
    // lock, release Cargo so the test can report a useful failure instead of
    // deadlocking.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut ferun_status = None;
    while std::time::Instant::now() < deadline {
        match ferun_child.try_wait() {
            Ok(Some(status)) => {
                ferun_status = Some(status);
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(error) => panic!("wait for ferun during concurrent build: {error}"),
        }
    }
    let elapsed = command_start.elapsed();
    if ferun_status.is_none() {
        fs::write(&release, b"release\n").expect("write handshake release");
        let _ = process::wait_child_with_timeout(&mut child, CARGO_TIMEOUT);
        let _ = ferun_child.kill();
        let _ = ferun_child.wait();
        panic!(
            "ferun gc --apply did not return within {elapsed:?} while Cargo held the lock; \
             it must not block.\ncargo stderr:\n{}",
            fs::read_to_string(&stderr_log).unwrap_or_default()
        );
    }
    let _ = ferun_child.wait();
    fs::write(&release, b"release\n").expect("write handshake release");
    let cargo_status = process::wait_child_with_timeout(&mut child, CARGO_TIMEOUT)
        .unwrap_or_else(|error| panic!("wait for concurrent cargo build: {error}"));
    assert!(
        cargo_status.success(),
        "concurrent cargo build failed:\nstdout:\n{}\nstderr:\n{}",
        fs::read_to_string(&stdout_log).unwrap_or_default(),
        fs::read_to_string(&stderr_log).unwrap_or_default()
    );

    // No sleep-only oracle: the handshake file exists, so Cargo really was
    // inside the build. Ferun must have returned before release.
    assert!(
        elapsed < Duration::from_secs(20),
        "ferun gc --apply took {elapsed:?} while Cargo held the lock; it must not block"
    );
    assert!(
        fs::read_to_string(&stderr_log)
            .unwrap_or_default()
            .lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "concurrent build did not compile anything; the lock handshake would be meaningless"
    );

    let ferun_stdout_text = fs::read_to_string(&ferun_stdout).unwrap_or_default();
    let ferun_stderr_text = fs::read_to_string(&ferun_stderr).unwrap_or_default();
    let report = json::extract(&ferun_stdout_text).unwrap_or_else(|error| {
        panic!(
            "ferun gc during an active build did not emit JSON: {error}\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
            ferun_status,
            ferun_stdout_text,
            ferun_stderr_text
        )
    });
    let skipped = report
        .get("totals")
        .and_then(|totals| totals.get("skipped"))
        .and_then(|skipped| skipped.get("items"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let evicted = report
        .get("totals")
        .and_then(|totals| totals.get("evicted"))
        .and_then(|evicted| evicted.get("items"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let text = format!("{ferun_stdout_text}{ferun_stderr_text}").to_ascii_lowercase();
    assert!(
        skipped > 0 || text.contains("lock") || text.contains("busy") || text.contains("skip"),
        "Ferun must report the busy Cargo lock instead of silently doing nothing:\nstdout:\n{}\nstderr:\n{}",
        ferun_stdout_text,
        ferun_stderr_text
    );
    assert_eq!(
        evicted,
        0,
        "Ferun must not evict from a locked profile:\n{}",
        report.to_pretty_string()
    );

    // The build that Ferun was told to skip must finish cleanly and the target
    // must still be usable. A second build must be warm, proving Ferun did not
    // invalidate the live profile.
    let warm = fixture
        .cargo(
            &fixture.main,
            &[
                "build",
                "--workspace",
                "--all-targets",
                "--offline",
                "--target-dir",
                probe_target.to_str().expect("UTF-8 path"),
            ],
            &[],
        )
        .unwrap_or_else(|error| panic!("warm build after ferun: {error}"));
    assert!(
        warm.status.success(),
        "warm build after concurrent ferun failed:\n{}",
        String::from_utf8_lossy(&warm.stderr)
    );
}

// ---------------------------------------------------------------------------
// interruption: kill during macOS dedupe staging, then clean up next time
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[test]
fn external_sigkill_after_real_macos_staging_is_cleaned_up() {
    use std::collections::BTreeSet;

    let Some(fixture) = legacy_fixture("macos-kill") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);
    let expectation = cow::expectation(&fixture.root);
    let roots = target_roots(&fixture);
    if !expectation.is_yes() {
        let before = fsutil::snapshot_many(&roots);
        let ferun = Ferun::new();
        let report = ferun.dedupe(
            &fixture,
            &roots,
            true,
            Some(&fixture.audit("macos-kill-unsupported")),
            Some(&fixture.config),
        );
        let after = fsutil::snapshot_many(&roots);
        assert_eq!(
            before, after,
            "dedupe on a non-CoW filesystem must not change any artifact"
        );
        assert_unsupported_apply(&fixture, &report, expectation);
        return;
    }

    // A real, large duplicate group gives the backend a long enough staging
    // window to observe. The backend clones, then compares exact bytes; the
    // test kills only after a staged clone and its record are both present.
    const LARGE: usize = 128 * 1024 * 1024;
    let large = fixture
        .worktrees
        .iter()
        .map(|worktree| build_ops::add_large_duplicate(worktree, LARGE))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|error| panic!("create large duplicate group: {error}"));
    let expected = fsutil::file_meta(&large[0]).expect("stat large duplicate");
    assert_eq!(expected.len as usize, LARGE);
    for path in &large {
        let meta = fsutil::file_meta(path).expect("stat large duplicate");
        assert_eq!(meta.digest, expected.digest, "large duplicates must match");
    }
    let mut watch_dirs = large
        .iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect::<Vec<_>>();
    // The backend may place a private same-volume transaction directory beside
    // the destination or under the profile/target root. Watch all of them so a
    // backend naming change cannot hide the real transaction from the test.
    for worktree in &fixture.worktrees {
        watch_dirs.push(worktree.join("target/debug"));
        watch_dirs.push(worktree.join("target"));
    }
    watch_dirs.sort();
    watch_dirs.dedup();
    let baseline: BTreeSet<PathBuf> = watch_dirs
        .iter()
        .flat_map(|dir| fsutil::walk_entries(dir))
        .collect();
    let audit = fixture.audit("macos-real-kill");
    let ferun = Ferun::new();
    let mut args = vec![
        "dedupe".to_owned(),
        "--json".to_owned(),
        "--apply".to_owned(),
        "--audit".to_owned(),
        audit.display().to_string(),
        "--config".to_owned(),
        fixture.config.display().to_string(),
    ];
    args.extend(roots.iter().map(|root| root.display().to_string()));
    let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
    let stdout_log = fixture.log("macos-kill.stdout");
    let stderr_log = fixture.log("macos-kill.stderr");
    let mut child = process::spawn_with_log(
        &ferun.program,
        &arg_refs,
        &fixture.main,
        &fixture.base_env(),
        &stdout_log,
        &stderr_log,
    )
    .unwrap_or_else(|error| panic!("spawn dedupe for real kill: {error}"));

    // Wait for the backend's real transaction state: a staged clone with the
    // destination's full size plus the transaction record. Never signal a
    // process whose identity record is not yet visible.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let (staged, residue) = loop {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "dedupe did not expose an observable recorded staging transaction within 120s\nstdout:\n{}\nstderr:\n{}",
                fs::read_to_string(&stdout_log).unwrap_or_default(),
                fs::read_to_string(&stderr_log).unwrap_or_default()
            );
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = child.wait();
                panic!(
                    "dedupe exited with {status} before the test could kill it \
                     after recorded staging\nstdout:\n{}\nstderr:\n{}",
                    fs::read_to_string(&stdout_log).unwrap_or_default(),
                    fs::read_to_string(&stderr_log).unwrap_or_default()
                );
            }
            Ok(None) => {}
            Err(error) => panic!("wait for dedupe: {error}"),
        }

        let new = new_entries(&watch_dirs, &baseline);
        let staged = new.iter().find(|path| {
            path.is_file()
                && fs::metadata(path)
                    .map(|meta| meta.len() == expected.len)
                    .unwrap_or(false)
        });
        // A record/marker is a second, smaller file in the transaction. For
        // the current APFS backend the record must say `state staged` and
        // carry `staged-id`; a `pending` record means identity is not yet
        // confirmed and a kill could intentionally leave ambiguous residue.
        let has_record = new.iter().any(|path| {
            path.is_file()
                && fs::metadata(path)
                    .map(|meta| meta.len() < expected.len && record_is_ready(path))
                    .unwrap_or(false)
        });
        let Some(staged) = staged.cloned() else {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        };
        if !has_record {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        process::send_signal(child.id(), "STOP")
            .unwrap_or_else(|error| panic!("stop dedupe after staging: {error}"));
        let after_stop = new_entries(&watch_dirs, &baseline);
        let staged_still_there = after_stop
            .iter()
            .any(|path| path == &staged && path.is_file());
        let record_still_ready = after_stop.iter().any(|path| {
            path.is_file()
                && fs::metadata(path)
                    .map(|meta| meta.len() < expected.len && record_is_ready(path))
                    .unwrap_or(false)
        });
        if staged_still_there && record_still_ready {
            let _ = child.kill();
            let _ = child.wait();
            break (staged, after_stop);
        }
        process::send_signal(child.id(), "CONT")
            .unwrap_or_else(|error| panic!("resume dedupe after missed rename: {error}"));
    };

    assert!(
        staged.is_file() || residue.iter().any(|path| path.exists()),
        "SIGKILL must leave the recorded transaction on disk"
    );
    // If the backend uses the versioned record format, the kill must have
    // landed after identity confirmation (`state staged` + `staged-id`), not
    // on an ambiguous intent/pending record.
    let versioned_records = residue
        .iter()
        .filter(|path| {
            path.is_file()
                && fs::read(path)
                    .map(|content| {
                        String::from_utf8_lossy(&content).contains("ferun-clone-stage-v1")
                    })
                    .unwrap_or(false)
        })
        .cloned()
        .collect::<Vec<_>>();
    if !versioned_records.is_empty() {
        assert!(
            versioned_records.iter().any(|path| record_is_ready(path)),
            "the kill must happen after the record reaches `state staged` with `staged-id`: {:?}",
            versioned_records
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
        );
    }

    // The next apply must remove only its own interrupted transaction and
    // audit it. After SIGKILL, a safety-oriented implementation may also
    // refuse/flag the affected profile and re-dedupe next invocation; that is
    // a limitation, not a cleanup failure, so long as no live artifact is
    // corrupted and the residue is gone.
    let audit2 = fixture.audit("macos-real-kill-cleanup");
    let report =
        ferun.dedupe_allow_incomplete(&fixture, &roots, true, Some(&audit2), Some(&fixture.config));
    assert_eq!(
        report.get("mode").and_then(Json::as_str),
        Some("apply"),
        "cleanup apply must report apply mode:\n{}",
        report.to_pretty_string()
    );
    let cleanup_audit = Audit::read(&audit2).expect("read cleanup audit");
    assert!(
        cleanup_audit.has_action("cleanup")
            || cleanup_audit.raw.to_ascii_lowercase().contains("cleanup")
            || cleanup_audit.raw.to_ascii_lowercase().contains("staging")
            || cleanup_audit
                .raw
                .to_ascii_lowercase()
                .contains("quarantine"),
        "cleanup of interrupted staging must be audited:\n{}",
        cleanup_audit.raw
    );
    assert!(
        residue.iter().any(|path| cleanup_audit.mentions(path)),
        "audit must identify at least one recovered transaction entry:\n{}",
        cleanup_audit.raw
    );
    let after_cleanup = new_entries(&watch_dirs, &baseline);
    assert!(
        after_cleanup.is_empty(),
        "the next apply must remove all interrupted transaction entries; remaining:\n{}",
        after_cleanup
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
    for path in &large {
        let meta = fsutil::file_meta(path).expect("stat large duplicate after recovery");
        assert_eq!(
            meta.digest,
            expected.digest,
            "recovery must preserve content of {}",
            path.display()
        );
    }
    assert_cargo_remains_fresh(&fixture);

    if report.get("complete").and_then(Json::as_bool) == Some(true) {
        assert_eq!(
            report.get("status").and_then(Json::as_str),
            Some("applied"),
            "a complete cleanup pass must be applied:\n{}",
            report.to_pretty_string()
        );
    } else {
        eprintln!(
            "LIMITATION: post-SIGKILL cleanup pass reported incomplete (safe but not a full \
             success):\n{}",
            report.to_pretty_string()
        );
    }
}

#[cfg(target_os = "macos")]
fn new_entries(
    watch_dirs: &[PathBuf],
    baseline: &std::collections::BTreeSet<PathBuf>,
) -> Vec<PathBuf> {
    let mut entries = watch_dirs
        .iter()
        .flat_map(|dir| fsutil::walk_entries(dir))
        .filter(|path| !baseline.contains(path))
        .collect::<Vec<_>>();
    entries.sort();
    entries.dedup();
    entries
}

#[cfg(target_os = "macos")]
fn record_is_ready(path: &Path) -> bool {
    let Ok(content) = fs::read(path) else {
        return false;
    };
    let text = String::from_utf8_lossy(&content);
    if !text.contains("ferun-clone-stage-v1") {
        // Legacy owner marker: its presence was the identity record.
        return true;
    }
    let mut staged_state = false;
    let mut staged_identity = false;
    for line in text.lines() {
        if line == "state staged" {
            staged_state = true;
        }
        if line.starts_with("staged-id ") {
            staged_identity = true;
        }
    }
    staged_state && staged_identity
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_in_place_dedupe_is_observed_and_recovered() {
    // Linux uses FIDEDUPERANGE in place: there is no staging path to wait for.
    // The previous revision polled for a "temporary", never found one, killed
    // the process at an arbitrary moment, and reported unchanged bytes as a
    // pass - a no-op satisfies that too. This test instead runs a test-compiled
    // worker that performs the real ioctl, writes a checkpoint after the kernel
    // confirms shared bytes, and is then killed externally while it waits. The
    // assertions below verify the real post-ioctl state, not a timing guess.
    //
    // The recovery apply must be genuinely allowed after the interruption. A
    // modern complete three-lock profile is report-only in v0.1, so the
    // ambient toolchain would only prove a truthful refusal, not recovery.
    // Build with the real legacy-only `.cargo-lock` Cargo and assert the
    // detected protocol on disk, exactly like the other positive mutation
    // fixtures.
    let Some(fixture) = required_legacy_fixture("portable-kill") else {
        return;
    };
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    assert_legacy_lock_fixture(&fixture);
    let expectation = cow::expectation(&fixture.root);
    let roots = target_roots(&fixture);
    if !expectation.is_yes() {
        let before = fsutil::snapshot_many(&roots);
        let ferun = Ferun::new();
        let report = ferun.dedupe(
            &fixture,
            &roots,
            true,
            Some(&fixture.audit("portable-kill-unsupported")),
            Some(&fixture.config),
        );
        let after = fsutil::snapshot_many(&roots);
        assert_eq!(
            before, after,
            "dedupe on a non-CoW filesystem must not change any artifact"
        );
        assert_unsupported_apply(&fixture, &report, expectation);
        return;
    }
    let (source, destination) = select_dedupe_candidate(&fixture);
    let before = fsutil::file_meta(&destination).expect("stat destination");
    let bytes = fs::read(&destination).expect("read destination");

    let checkpoint = fixture.log("fidedupe-checkpoint.json");
    let release = fixture.log("fidedupe-release");
    let _ = fs::remove_file(&checkpoint);
    let _ = fs::remove_file(&release);
    let worker = std::env::current_exe().expect("current test executable");
    let worker_stdout = fixture.log("fidedupe-worker.stdout");
    let worker_stderr = fixture.log("fidedupe-worker.stderr");
    let mut command = std::process::Command::new(&worker);
    command
        .args([
            "--ignored",
            "--exact",
            "linux_fidedupe_worker_entry",
            "--nocapture",
        ])
        .env(support::linux_worker::ENV_WORKER, "1")
        .env(support::linux_worker::ENV_SOURCE, &source)
        .env(support::linux_worker::ENV_DESTINATION, &destination)
        .env(support::linux_worker::ENV_CHECKPOINT, &checkpoint)
        .env(support::linux_worker::ENV_RELEASE, &release)
        .stdout(fs::File::create(&worker_stdout).expect("create worker stdout log"))
        .stderr(fs::File::create(&worker_stderr).expect("create worker stderr log"));
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn test-compiled FIDEDUPERANGE worker: {error}"));

    // Wait for a real checkpoint: the worker writes it only after the native
    // ioctl returned success and shared a non-zero byte count.
    let started = std::time::Instant::now();
    while !checkpoint.is_file() {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "worker exited with {status} before writing a dedupe checkpoint; \
                 stdout:\n{}\nstderr:\n{}",
                fs::read_to_string(&worker_stdout).unwrap_or_default(),
                fs::read_to_string(&worker_stderr).unwrap_or_default()
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "worker never completed a real FIDEDUPERANGE within 60s; stderr:\n{}",
            fs::read_to_string(&worker_stderr).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let checkpoint_text = fs::read_to_string(&checkpoint).expect("read checkpoint");
    assert!(
        checkpoint_text.contains(support::linux_worker::CHECKPOINT_SCHEMA),
        "checkpoint schema missing: {checkpoint_text}"
    );
    assert!(
        checkpoint_text.contains("\"state\":\"dedupe-done\""),
        "checkpoint does not prove the ioctl completed: {checkpoint_text}"
    );
    let shared: u64 = checkpoint_text
        .split("\"bytes\":")
        .nth(1)
        .and_then(|rest| {
            rest.chars()
                .take_while(|character| character.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .expect("checkpoint must record the shared byte count");
    assert!(
        shared > 0 && shared == before.len,
        "a real FIDEDUPERANGE must share the destination's whole length: \
         shared={shared}, length={}",
        before.len
    );

    // The worker is deliberately still waiting. Kill it externally; this is
    // the interruption being tested, not a product hook.
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::write(&release, b"release\n");

    // No false pass: bytes and metadata must be intact, the inode preserved
    // (Linux is in-place), and the source unchanged.
    let after = fsutil::file_meta(&destination).expect("stat destination after kill");
    assert_eq!(
        fs::read(&destination).expect("read destination after kill"),
        bytes,
        "an interrupted in-place dedupe must not leave partial destination bytes"
    );
    assert_eq!(
        after.digest, before.digest,
        "an interrupted dedupe must leave the destination intact"
    );
    assert_eq!(after.inode, before.inode, "FIDEDUPERANGE is in place");
    assert_eq!(
        after.len, before.len,
        "destination length must be preserved"
    );
    assert_eq!(
        after.mtime(),
        before.mtime(),
        "destination mtime must be preserved"
    );
    assert_eq!(
        after.mode, before.mode,
        "destination permissions must be preserved"
    );
    assert_eq!(
        fs::read(&source).expect("read source"),
        bytes,
        "an interrupted dedupe must not damage the source"
    );

    // A later product apply must complete cleanly and preserve bytes.
    let ferun = Ferun::new();
    let report = ferun.dedupe(
        &fixture,
        &roots,
        true,
        Some(&fixture.audit("portable-kill-recover")),
        Some(&fixture.config),
    );
    assert_eq!(
        report.get("complete").and_then(Json::as_bool),
        Some(true),
        "a subsequent apply must complete after interruption:\n{}",
        report.to_pretty_string()
    );
    assert_eq!(
        fs::read(&destination).expect("read destination after recovery"),
        bytes,
        "recovery must preserve destination content"
    );
}

/// Child-process entry used by the Linux interruption test. It only acts when
/// the worker environment is set; a normal suite run reports it ignored.
#[cfg(target_os = "linux")]
#[ignore = "spawned by the Linux interruption test with a native checkpoint"]
#[test]
fn linux_fidedupe_worker_entry() {
    if std::env::var_os(support::linux_worker::ENV_WORKER).is_none() {
        return;
    }
    support::linux_worker::run()
        .unwrap_or_else(|error| panic!("test FIDEDUPERANGE worker: {error}"));
}

#[cfg(windows)]
#[test]
fn windows_cli_apply_is_refused_before_any_write() {
    // The native ReFS block-clone path is covered by the Windows module's own
    // tests. The CLI trial itself must fail closed before Config::load, audit
    // creation, locks, or any mutation while audited-handle privacy is not
    // implemented. This is a refusal test, not an e2e apply test: do not claim
    // Windows apply coverage here.
    let fixture = fixture("windows-cli-refusal");
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    let roots = target_roots(&fixture);
    let before = fsutil::snapshot_many(&roots);
    let audit = fixture.audit_dir.join("windows-refused.jsonl");
    assert!(
        !audit.exists(),
        "fixture audit destination must start absent"
    );
    let listing = directory_listing(&fixture.root);

    let ferun = Ferun::new();
    let output = ferun
        .run(
            &fixture,
            &fixture.main,
            &[
                "gc",
                "--json",
                "--apply",
                "--audit",
                audit.to_str().expect("UTF-8 audit path"),
                roots[0].to_str().expect("UTF-8 target root"),
            ],
            &[],
        )
        .unwrap_or_else(|error| panic!("spawn refused Windows apply: {error}"));
    assert!(
        !output.status.success(),
        "Windows --apply must exit non-zero while audited-handle privacy is missing"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--apply is unavailable on Windows"),
        "refusal must explain the interim Windows limitation:\n{stderr}"
    );

    let after = fsutil::snapshot_many(&roots);
    assert_eq!(
        before, after,
        "a refused Windows apply must not change any artifact"
    );
    assert!(
        !audit.exists(),
        "a refused Windows apply must not create an audit log"
    );
    assert_eq!(
        listing,
        directory_listing(&fixture.root),
        "a refused Windows apply must not create any lock, cache, or state path"
    );
}

// ---------------------------------------------------------------------------
// macOS: disposable ferun-level stale-object regression
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[test]
fn macos_transitional_complete_lock_profile_refusal_is_real_and_no_operations() {
    // A real transitional Cargo (1.96-1.99) writes the complete three-lock
    // protocol while retaining the legacy `deps`/`.fingerprint` artifact tree.
    // Cargo 1.99 has also been observed leaving all three locks in a reused
    // co-located build directory. The settled v0.1 rule is: without proof of
    // active co-location, such a profile is report-only. This test builds the
    // genuine transitional fixture with independently verified candidates and
    // proves GC and dedupe refuse with the truthful reason, change no bytes or
    // identities, and perform zero operations. A refused no-op is never counted
    // as a successful GC/dedupe claim.
    let cargo = match support::fixture::select_cargo(
        support::fixture::CargoLockEra::TransitionalLegacyTree,
    ) {
        Ok(cargo) => cargo,
        Err(error) => {
            // No host toolchain writes this real transitional shape. That is
            // an explicit coverage limitation, not a pass: no fixture is
            // built and nothing is claimed about refusal behaviour.
            eprintln!("LIMITATION: cannot construct the real transitional fixture: {error}");
            return;
        }
    };
    eprintln!("transitional fixture Cargo: {}", cargo.display());
    let fixture = fixture_with_cargo("macos-transitional-locks", cargo);
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build transitional fixture: {error}"));
    build_ops::assert_lock_protocol(
        &fixture.main.join("target/debug"),
        &[".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"],
    )
    .unwrap_or_else(|error| panic!("transitional fixture lock evidence: {error}"));
    // The transitional build still has the legacy artifact tree; assert that
    // independently so the refusal is tested against the settled shape rather
    // than a modern layout that would be refused for a different reason.
    let deps = fixture.main.join("target/debug/deps");
    let fingerprint = fixture.main.join("target/debug/.fingerprint");
    assert!(
        deps.is_dir() && fingerprint.is_dir(),
        "the transitional fixture must retain the legacy deps/.fingerprint tree"
    );
    assert!(
        fs::read_dir(&deps)
            .map(|entries| entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().ends_with(".rlib")))
            .unwrap_or(false),
        "the transitional fixture must contain real legacy rlibs"
    );

    // Independent candidate evidence: a real single-link fixture_lib codegen
    // object whose sibling rlib carries the same Cargo unit hash. The product
    // must not delete it while co-location is unproven.
    let evidence = build_ops::find_nlink_one_codegen_object(&fixture.main)
        .unwrap_or_else(|error| panic!("locate transitional codegen evidence: {error}"));
    let object_before = fsutil::file_meta(&evidence.object).expect("stat transitional object");
    assert_eq!(object_before.nlink, 1);
    eprintln!(
        "transitional codegen evidence layout: {:?} (object {})",
        evidence.layout,
        evidence.object.display()
    );

    // A second independent candidate: real byte-identical 96 KiB build-script
    // outputs inside the transitional profile. Cargo writes one OUT_DIR copy
    // per build-unit hash, so this pair is a genuine dedupe-shaped duplicate.
    let roots = vec![
        fixture
            .canonical_target_root(&fixture.main)
            .unwrap_or_else(|error| panic!("canonical transitional target: {error}")),
    ];
    let groups = fsutil::duplicate_artifact_groups(&roots);
    let (source, destination) = groups
        .iter()
        .filter(|group| group.len >= 16 * 1024)
        .find_map(|group| {
            let pair = group.representative_pair();
            (fsutil::is_artifact_candidate(&pair.0) && fsutil::is_artifact_candidate(&pair.1))
                .then_some(pair)
        })
        .unwrap_or_else(|| {
            panic!("the transitional fixture produced no real byte-identical artifact pair")
        });
    let source_before = fsutil::file_meta(&source).expect("stat dedupe source");
    let destination_before = fsutil::file_meta(&destination).expect("stat dedupe destination");
    assert_eq!(
        fs::read(&source).expect("read source bytes"),
        fs::read(&destination).expect("read destination bytes"),
        "the transitional dedupe candidate must be byte-identical before the run"
    );
    eprintln!(
        "transitional dedupe candidate: {} <-> {}",
        source.display(),
        destination.display()
    );

    let before = fsutil::snapshot_many(&roots);

    let ferun = Ferun::new();
    let gc_audit = fixture.audit("transitional-gc");
    // A co-location-unproven profile must not be promoted to success: the
    // product refuses apply, exits non-zero, and performs zero operations.
    let gc = ferun.gc_allow_incomplete(
        &fixture,
        &roots,
        true,
        Some(&gc_audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        gc.get("status").and_then(Json::as_str),
        Some("refused"),
        "GC apply over a co-location-unproven profile must refuse:\n{}",
        gc.to_pretty_string()
    );
    assert_eq!(
        gc.get("complete").and_then(Json::as_bool),
        Some(false),
        "a refused GC must not report complete:\n{}",
        gc.to_pretty_string()
    );
    assert_eq!(
        gc.get("totals")
            .and_then(|totals| totals.get("planned"))
            .and_then(|planned| planned.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "GC must plan zero operations for a co-location-unproven profile:\n{}",
        gc.to_pretty_string()
    );
    assert_eq!(
        gc.get("totals")
            .and_then(|totals| totals.get("evicted"))
            .and_then(|evicted| evicted.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "GC must evict zero paths for a co-location-unproven profile:\n{}",
        gc.to_pretty_string()
    );
    assert_transitional_refusal(&gc, &fixture.main.join("target/debug"));

    let after_gc = fsutil::snapshot_many(&roots);
    assert_eq!(
        before, after_gc,
        "GC on a co-location-unproven profile must not change any bytes, identity, or mtime"
    );
    assert!(
        evidence.object.is_file(),
        "GC must leave the real transitional codegen object on disk: {}",
        evidence.object.display()
    );
    let object_after =
        fsutil::file_meta(&evidence.object).expect("stat transitional object after gc");
    assert_eq!(
        object_before, object_after,
        "the transitional codegen object's identity must be unchanged by a refused GC"
    );
    assert!(
        !gc_audit.exists()
            || fs::read_to_string(&gc_audit)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "a refused GC must not claim an audited mutation: {}",
        gc_audit.display()
    );

    let dedupe_audit = fixture.audit("transitional-dedupe");
    let dedupe = ferun.dedupe_allow_incomplete(
        &fixture,
        &roots,
        true,
        Some(&dedupe_audit),
        Some(&fixture.config),
    );
    assert_eq!(
        dedupe.get("status").and_then(Json::as_str),
        Some("refused"),
        "dedupe apply over a co-location-unproven profile must refuse:\n{}",
        dedupe.to_pretty_string()
    );
    assert_eq!(
        dedupe.get("complete").and_then(Json::as_bool),
        Some(false),
        "a refused dedupe must not report complete:\n{}",
        dedupe.to_pretty_string()
    );
    assert_eq!(
        dedupe
            .get("totals")
            .and_then(|totals| totals.get("planned"))
            .and_then(|planned| planned.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "dedupe must plan zero clones for a co-location-unproven profile:\n{}",
        dedupe.to_pretty_string()
    );
    assert_eq!(
        dedupe
            .get("totals")
            .and_then(|totals| totals.get("evicted"))
            .and_then(|evicted| evicted.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "dedupe must replace zero paths for a co-location-unproven profile:\n{}",
        dedupe.to_pretty_string()
    );
    assert_transitional_refusal(&dedupe, &fixture.main.join("target/debug"));
    assert!(
        !dedupe_audit.exists()
            || fs::read_to_string(&dedupe_audit)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "a refused dedupe must not claim an audited clone: {}",
        dedupe_audit.display()
    );

    let after = fsutil::snapshot_many(&roots);
    assert_eq!(
        before, after,
        "dedupe on a co-location-unproven profile must not change bytes, identity, or mtime"
    );
    for (path, meta) in [
        (&source, &source_before),
        (&destination, &destination_before),
    ] {
        let after = fsutil::file_meta(path).expect("stat dedupe candidate after");
        assert_eq!(meta, &after, "the refused dedupe must not touch {path:?}");
    }

    // Cargo must still see the whole fixture as fresh: a refusal is not
    // permission to disturb fingerprints, lock files, or live outputs.
    let refreshed =
        build_ops::cargo_build_json_with(&fixture, &fixture.cargo_program(), &fixture.main, &[])
            .unwrap_or_else(|error| panic!("post-refusal Cargo build: {error}"));
    assert!(
        refreshed.iter().all(|artifact| artifact.fresh),
        "Cargo must report every artifact fresh after the refused runs; non-fresh: {:?}",
        refreshed
            .iter()
            .filter(|artifact| !artifact.fresh)
            .map(|artifact| &artifact.target_name)
            .collect::<Vec<_>>()
    );
    build_ops::assert_lock_protocol(
        &fixture.main.join("target/debug"),
        &[".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"],
    )
    .unwrap_or_else(|error| panic!("locks changed by a refused run: {error}"));
}

#[cfg(target_os = "macos")]
fn assert_transitional_refusal(report: &Json, profile: &Path) {
    // The refusal must name the real reason, not a generic failure. Search the
    // structured `unresolved`/layout reasons so a schema rename produces a
    // readable failure instead of a false pass.
    let mut reasons = Vec::new();
    if let Some(unresolved) = report.get("unresolved").and_then(Json::as_array) {
        for note in unresolved {
            if note
                .get("path")
                .and_then(Json::as_str)
                .map(|path| fsutil::same_path(Path::new(path), profile))
                .unwrap_or(false)
                && let Some(reason) = note.get("reason").and_then(Json::as_str)
            {
                reasons.push(reason.to_owned());
            }
        }
    }
    if let Some(layouts) = report.get("layouts").and_then(Json::as_array) {
        for layout in layouts {
            if layout
                .get("path")
                .and_then(Json::as_str)
                .map(|path| fsutil::same_path(Path::new(path), profile))
                .unwrap_or(false)
            {
                for reason in layout
                    .get("reasons")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                {
                    if let Some(reason) = reason.as_str() {
                        reasons.push(reason.to_owned());
                    }
                }
            }
        }
    }
    if let Some(errors) = report.get("errors").and_then(Json::as_array) {
        for error in errors {
            if let Some(error) = error.as_str() {
                reasons.push(error.to_owned());
            }
        }
    }
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("co-location unproven")),
        "the refusal must state that build/target co-location is unproven, got {reasons:?}:\n{}",
        report.to_pretty_string()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_gc_preserves_debug_info_and_backtrace_source_line() {
    // The loose-object/debug-info regression is only exercised under the
    // positively mutating legacy-only `.cargo-lock` protocol: complete
    // three-lock profiles are settled report-only because co-location is
    // unproven. Select a real Cargo that writes the legacy protocol for the
    // fixture build, without touching rustup or any global Cargo setting.
    // The resulting protocol is asserted from the files Cargo actually wrote,
    // never inferred from the version probe alone.
    let cargo = match support::fixture::select_cargo(support::fixture::CargoLockEra::LegacyOnly) {
        Ok(cargo) => cargo,
        Err(error) => {
            // No host toolchain writes the positively mutating legacy protocol.
            // Do not fake the regression against a complete-lock profile that
            // would be refused; record the missing coverage explicitly.
            eprintln!(
                "LIMITATION: cannot exercise the positive legacy loose-object regression: {error}"
            );
            return;
        }
    };
    eprintln!("macOS legacy-lock fixture Cargo: {}", cargo.display());
    let fixture = fixture_with_cargo("macos-debuginfo", cargo);
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build fixture: {error}"));
    build_ops::assert_lock_protocol(&fixture.main.join("target/debug"), &[".cargo-lock"])
        .unwrap_or_else(|error| panic!("legacy-lock fixture evidence: {error}"));
    let evidence = build_ops::find_nlink_one_codegen_object(&fixture.main)
        .unwrap_or_else(|error| panic!("locate codegen evidence: {error}"));
    eprintln!(
        "macOS codegen evidence layout: {:?} (object {}, rlib {})",
        evidence.layout,
        evidence.object.display(),
        evidence.rlib.display()
    );

    // The macOS loose-object regression is deliberately report-only in the
    // product: an nlink=1 object plus a sibling rlib is not proof of disuse,
    // and a debug-map counterexample showed deleting one can be unsafe. Cargo
    // 1.100+ keeps per-unit codegen objects under
    // `build/<pkg>/<meta>/out/` rather than `deps/`, so it no longer produces
    // the legacy loose-object shape. Name the evidence accurately:
    // * legacy `deps/` layout: assert the product reports the real candidate
    //   as report-only and leaves it on disk;
    // * modern per-unit layout: assert the product does not misclassify the
    //   unit-owned object as a legacy loose object and leaves it untouched.
    // Only after that does the test remove the object itself to reproduce the
    // debug-map counterexample's deletion, never to claim Ferun deleted it.
    let dry = Ferun::new().gc(
        &fixture,
        &target_roots(&fixture),
        false,
        None,
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        dry.get("complete").and_then(Json::as_bool),
        Some(true),
        "gc dry-run with codegen artifacts must complete:\n{}",
        dry.to_pretty_string()
    );
    let items = dry
        .get("items")
        .and_then(Json::as_array)
        .unwrap_or_else(|| {
            panic!(
                "gc dry-run report has no `items` array; the codegen classification assertions \
                 below would pass vacuously:\n{}",
                dry.to_pretty_string()
            )
        });

    match evidence.layout {
        build_ops::CodegenLayout::LegacyDeps => {}
        build_ops::CodegenLayout::ModernUnitOut => panic!(
            "the positively mutating fixture must use a legacy Cargo and produce the legacy \
             deps layout, got a modern per-unit object {}",
            evidence.object.display()
        ),
    }
    let item = items
        .iter()
        .find(|item| {
            item.get("path")
                .and_then(Json::as_str)
                .map(|path| fsutil::same_path(Path::new(path), &evidence.object))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| {
            panic!(
                "legacy loose object {} must be reported by GC:\n{}",
                evidence.object.display(),
                dry.to_pretty_string()
            )
        });
    assert_eq!(
        item.get("action").and_then(Json::as_str),
        Some("remove-loose-object"),
        "legacy deps object must be classified as a loose object:\n{}",
        item.to_pretty_string()
    );
    assert_eq!(
        item.get("status").and_then(Json::as_str),
        Some("report-only"),
        "legacy loose object must be report-only, never evicted:\n{}",
        item.to_pretty_string()
    );
    assert!(
        evidence.object.is_file() && evidence.rlib.is_file(),
        "GC dry-run must leave the loose object and its rlib on disk"
    );

    // Baseline backtrace before any Ferun mutation.
    let baseline = fixture
        .run_app(
            &fixture.main,
            &[("FIXTURE_PANIC".to_owned(), "1".to_owned())],
        )
        .unwrap_or_else(|error| panic!("run fixture app: {error}"));
    let baseline_stderr = String::from_utf8_lossy(&baseline.stderr).into_owned();
    assert!(
        !baseline.status.success(),
        "FIXTURE_PANIC must abort the fixture binary"
    );
    assert!(
        baseline_stderr.contains("ferun-fixture-panic-marker"),
        "baseline backtrace must contain the panic marker:\n{baseline_stderr}"
    );
    let baseline_line = backtrace_source_line(&baseline_stderr, "fixture_lib::panic_from_fixture");
    assert!(
        baseline_line.is_some(),
        "baseline backtrace must include a fixture_lib source line:\n{baseline_stderr}"
    );

    // Remove a verified nlink=1 codegen object from a disposable target while
    // leaving the rest of the build intact. This is exactly the state the
    // specialist verified: Cargo reports all fresh afterwards, and debug info
    // still resolves. Then run Ferun GC --apply and confirm it does not
    // "repair" or corrupt the live build.
    fs::remove_file(&evidence.object).expect("remove loose codegen object");
    let artifacts =
        run_cargo_build_json(&fixture, &fixture.main).expect("cargo build after removing object");
    assert!(
        artifacts.iter().all(|artifact| artifact.fresh),
        "Cargo must report every artifact fresh after removing an unreferenced codegen object; \
         got non-fresh: {:?}",
        artifacts
            .iter()
            .filter(|artifact| !artifact.fresh)
            .map(|artifact| &artifact.target_name)
            .collect::<Vec<_>>()
    );

    let ferun = Ferun::new();
    let audit = fixture.audit("macos-debuginfo");
    let gc = ferun.gc(
        &fixture,
        &target_roots(&fixture),
        true,
        Some(&audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        gc.get("complete").and_then(Json::as_bool),
        Some(true),
        "gc --apply on a disposable target must complete:\n{}",
        gc.to_pretty_string()
    );
    assert!(
        evidence.rlib.is_file(),
        "GC must not remove a live rlib while the build is fresh"
    );

    // The linked binary still resolves the panic source line. This is the
    // product-level version of the specialist's RUST_BACKTRACE evidence.
    let after = fixture
        .run_app(
            &fixture.main,
            &[("FIXTURE_PANIC".to_owned(), "1".to_owned())],
        )
        .unwrap_or_else(|error| panic!("run fixture app after gc: {error}"));
    let after_stderr = String::from_utf8_lossy(&after.stderr).into_owned();
    assert!(
        after_stderr.contains("ferun-fixture-panic-marker"),
        "backtrace after GC must contain the panic marker:\n{after_stderr}"
    );
    let after_line = backtrace_source_line(&after_stderr, "fixture_lib::panic_from_fixture");
    assert_eq!(
        baseline_line, after_line,
        "GC must not change the resolved source line in the backtrace:\n{after_stderr}"
    );

    // LLDB evidence is required when the debugger is available. A missing
    // debugger is never silently treated as a pass; an environment that truly
    // forbids debugger attach must opt out explicitly.
    match run_lldb_breakpoint_probe(&fixture, evidence.object.parent().unwrap_or(&fixture.main)) {
        Ok(Some(line)) => {
            let expected = build_ops::panic_source_line();
            assert_eq!(
                line, expected,
                "LLDB breakpoint source line must match the fixture panic line"
            );
        }
        Ok(None) => {
            if std::env::var_os("FERUN_FIXTURE_LLDB_UNAVAILABLE").is_none() {
                panic!(
                    "LLDB evidence is missing; this is not a pass. Set \
                     FERUN_FIXTURE_LLDB_UNAVAILABLE=1 only when the hosted environment \
                     forbids debugger attach."
                );
            }
            eprintln!(
                "LIMITATION: LLDB evidence explicitly unavailable \
                 (FERUN_FIXTURE_LLDB_UNAVAILABLE=1); source-line regression covered by backtrace"
            );
        }
        Err(error) => panic!("LLDB probe failed; evidence is required: {error}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_modern_complete_lock_profile_keeps_debug_info_and_refuses_mutation() {
    // A real Cargo 1.100.1 fixture writes the complete three-lock protocol and
    // the modern per-unit `build/<pkg>/<meta>/out` artifact tree. That profile
    // is settled report-only because active co-location is unproven, so GC and
    // dedupe must refuse with zero operations. Debug evidence must survive the
    // refusal: a real nlink=1 unit-owned codegen object, RUST_BACKTRACE, and an
    // LLDB breakpoint must all resolve the fixture lib.rs source line.
    let selected = match support::fixture::select_cargo_checked(
        support::fixture::CargoLockEra::ModernCompleteTree,
    ) {
        Ok(selected) => selected,
        Err(error) => {
            eprintln!(
                "LIMITATION: cannot exercise the modern complete-lock debug evidence: {error}"
            );
            return;
        }
    };
    let cargo = selected.path.clone();
    eprintln!(
        "modern complete-lock fixture Cargo: {} ({}, explicit={})",
        cargo.display(),
        selected.identity.trim(),
        selected.explicit
    );
    eprintln!(
        "MODERN_CARGO_IDENTITY=cargo {}",
        selected.token().unwrap_or("<unidentified>")
    );
    assert!(
        selected
            .token()
            .is_some_and(ferun::cargo_version::is_supported_cargo_version),
        "the modern fixture must measure an exact supported stable Cargo; observed {:?}",
        selected.identity.trim()
    );
    if std::env::var_os("FERUN_FIXTURE_MODERN_CARGO").is_some() {
        assert!(
            selected.explicit,
            "the explicit FERUN_FIXTURE_MODERN_CARGO must win over the ambient runner"
        );
        assert_eq!(
            std::fs::canonicalize(&cargo).unwrap(),
            std::fs::canonicalize(std::env::var_os("FERUN_FIXTURE_MODERN_CARGO").unwrap()).unwrap(),
            "build-space must build with the exact explicit modern Cargo"
        );
    }
    let fixture = fixture_with_cargo("macos-modern-debuginfo", cargo);
    fixture
        .build_and_test_all()
        .unwrap_or_else(|error| panic!("build modern fixture: {error}"));
    build_ops::assert_lock_protocol(
        &fixture.main.join("target/debug"),
        &[".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"],
    )
    .unwrap_or_else(|error| panic!("modern fixture lock evidence: {error}"));
    let evidence = build_ops::find_nlink_one_codegen_object(&fixture.main)
        .unwrap_or_else(|error| panic!("locate modern codegen evidence: {error}"));
    assert_eq!(
        evidence.layout,
        build_ops::CodegenLayout::ModernUnitOut,
        "a modern Cargo fixture must produce a unit-owned object under build/out, not a legacy          deps object: {}",
        evidence.object.display()
    );
    let object_before = fsutil::file_meta(&evidence.object).expect("stat modern object");
    assert_eq!(object_before.nlink, 1);
    assert!(
        evidence
            .object
            .to_string_lossy()
            .replace('\\', "/")
            .contains("/build/"),
        "modern codegen evidence must live under Cargo's build directory"
    );
    eprintln!(
        "modern codegen evidence: object {}, rlib {}",
        evidence.object.display(),
        evidence.rlib.display()
    );

    // GC dry-run must not misclassify the unit-owned object as a legacy loose
    // object. The profile is now withheld entirely, so assert the structured
    // refusal reason and a zero-item plan rather than requiring a specific
    // item entry.
    let dry = Ferun::new().gc(
        &fixture,
        &target_roots(&fixture),
        false,
        None,
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        dry.get("status").and_then(Json::as_str),
        Some("dry-run"),
        "gc dry-run must still report dry-run mode:\n{}",
        dry.to_pretty_string()
    );
    assert_eq!(
        dry.get("totals")
            .and_then(|totals| totals.get("planned"))
            .and_then(|planned| planned.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "GC must plan zero operations on a complete-lock modern profile:\n{}",
        dry.to_pretty_string()
    );
    assert_transitional_refusal(&dry, &fixture.main.join("target/debug"));
    let items = dry.get("items").and_then(Json::as_array);
    assert!(
        items
            .map(|items| items.iter().all(|item| {
                !item
                    .get("path")
                    .and_then(Json::as_str)
                    .map(|path| fsutil::same_path(Path::new(path), &evidence.object))
                    .unwrap_or(false)
                    || item.get("action").and_then(Json::as_str) != Some("remove-loose-object")
            }))
            .unwrap_or(true),
        "a unit-owned modern object must never be reported as a legacy loose object:\n{}",
        dry.to_pretty_string()
    );

    // Refused apply: zero operations and unchanged identity.
    let before = fsutil::snapshot_many(&target_roots(&fixture));
    let audit = fixture.audit("modern-debuginfo");
    let ferun = Ferun::new();
    let gc = ferun.gc_allow_incomplete(
        &fixture,
        &target_roots(&fixture),
        true,
        Some(&audit),
        Some(&fixture.config),
        &[],
    );
    assert_eq!(
        gc.get("status").and_then(Json::as_str),
        Some("refused"),
        "GC apply on a modern complete-lock profile must refuse:\n{}",
        gc.to_pretty_string()
    );
    assert_eq!(
        gc.get("totals")
            .and_then(|totals| totals.get("evicted"))
            .and_then(|evicted| evicted.get("items"))
            .and_then(Json::as_u64),
        Some(0),
        "a refused GC must evict zero paths:\n{}",
        gc.to_pretty_string()
    );
    let after = fsutil::snapshot_many(&target_roots(&fixture));
    assert_eq!(
        before, after,
        "a refused GC must not change any bytes or identity"
    );
    let object_after = fsutil::file_meta(&evidence.object).expect("stat modern object after gc");
    assert_eq!(
        object_before, object_after,
        "the modern codegen object must be untouched by a refused GC"
    );

    // Backtrace evidence: the linked binary still resolves the panic source
    // line after the refusal, before and after comparison included.
    let baseline = fixture
        .run_app(
            &fixture.main,
            &[("FIXTURE_PANIC".to_owned(), "1".to_owned())],
        )
        .unwrap_or_else(|error| panic!("run modern fixture app: {error}"));
    let baseline_stderr = String::from_utf8_lossy(&baseline.stderr).into_owned();
    assert!(!baseline.status.success());
    assert!(
        baseline_stderr.contains("ferun-fixture-panic-marker"),
        "modern baseline backtrace must contain the panic marker:\n{baseline_stderr}"
    );
    let baseline_line = backtrace_source_line(&baseline_stderr, "fixture_lib::panic_from_fixture");
    assert!(
        baseline_line.is_some(),
        "modern baseline backtrace must include a fixture_lib source line:\n{baseline_stderr}"
    );
    let after_panic = fixture
        .run_app(
            &fixture.main,
            &[("FIXTURE_PANIC".to_owned(), "1".to_owned())],
        )
        .unwrap_or_else(|error| panic!("run modern fixture app after refusal: {error}"));
    let after_stderr = String::from_utf8_lossy(&after_panic.stderr).into_owned();
    let after_line = backtrace_source_line(&after_stderr, "fixture_lib::panic_from_fixture");
    assert_eq!(
        baseline_line, after_line,
        "a refused run must not change the modern resolved source line"
    );

    match run_lldb_breakpoint_probe(&fixture, evidence.object.parent().unwrap_or(&fixture.main)) {
        Ok(Some(line)) => {
            let expected = build_ops::panic_source_line();
            assert_eq!(
                line, expected,
                "LLDB breakpoint source line must match the fixture panic line in the modern layout"
            );
        }
        Ok(None) => {
            if std::env::var_os("FERUN_FIXTURE_LLDB_UNAVAILABLE").is_none() {
                panic!(
                    "LLDB evidence is missing for the modern layout; this is not a pass. Set \
                     FERUN_FIXTURE_LLDB_UNAVAILABLE=1 only when the hosted environment forbids \
                     debugger attach."
                );
            }
            eprintln!(
                "LIMITATION: LLDB evidence explicitly unavailable \
                 (FERUN_FIXTURE_LLDB_UNAVAILABLE=1); modern source-line covered by backtrace"
            );
        }
        Err(error) => panic!("modern LLDB probe failed; evidence is required: {error}"),
    }

    // Cargo must still see the fixture as fresh after the refused run.
    let refreshed =
        build_ops::cargo_build_json_with(&fixture, &fixture.cargo_program(), &fixture.main, &[])
            .unwrap_or_else(|error| panic!("post-refusal modern Cargo build: {error}"));
    assert!(
        refreshed.iter().all(|artifact| artifact.fresh),
        "Cargo must report every artifact fresh after the modern refusal; non-fresh: {:?}",
        refreshed
            .iter()
            .filter(|artifact| !artifact.fresh)
            .map(|artifact| &artifact.target_name)
            .collect::<Vec<_>>()
    );
}

#[cfg(target_os = "macos")]
fn run_lldb_breakpoint_probe(fixture: &Fixture, _cwd: &Path) -> Result<Option<usize>, String> {
    use std::process::Command;
    let lldb = [
        "/usr/bin/lldb",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists());
    let Some(lldb) = lldb else {
        return Ok(None);
    };
    let binary = fixture.main.join("target/debug/fixture-app");
    if !binary.is_file() {
        return Err(format!("fixture binary missing: {}", binary.display()));
    }
    let script = "breakpoint set -n fixture_lib::panic_from_fixture\nrun\nbt\nquit\n";
    let output = Command::new(lldb)
        .args([
            "--batch",
            "-o",
            "settings set target.env-vars FIXTURE_PANIC=1",
            "-s",
            "/dev/stdin",
        ])
        .arg(&binary)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            if let Some(stdin) = child.stdin.as_mut() {
                stdin.write_all(script.as_bytes())?;
            }
            child.wait_with_output()
        });
    let output = match output {
        Ok(output) => output,
        Err(error) => return Err(format!("spawn lldb: {error}")),
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        let lowered = text.to_ascii_lowercase();
        let denied = [
            "not permitted",
            "operation not permitted",
            "permission denied",
            "ptrace",
            "could not attach",
            "unable to attach",
            "attach failed",
            "failed to launch",
            "debugserver",
            "entitlement",
            "task_for_pid",
        ]
        .iter()
        .any(|needle| lowered.contains(needle));
        if denied {
            return Ok(None);
        }
        return Err(format!(
            "lldb exited with {} without a breakpoint hit:\n{}",
            output.status, text
        ));
    }
    if !text.contains("stop reason = breakpoint") {
        return Ok(None);
    }
    for line in text.lines() {
        if let Some(source_line) = parse_lldb_source_line(line) {
            return Ok(Some(source_line));
        }
    }
    Err(format!(
        "lldb hit the breakpoint but no lib.rs source line was resolved:\n{text}"
    ))
}

#[cfg(target_os = "macos")]
fn parse_lldb_source_line(line: &str) -> Option<usize> {
    // Example: "    at /path/crates/lib/src/lib.rs:34:5"
    let (_, after) = line.split_once("lib.rs:")?;
    let digits = after
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect::<String>();
    digits.parse().ok()
}

#[cfg(target_os = "macos")]
fn backtrace_source_line(backtrace: &str, frame: &str) -> Option<usize> {
    // Rust backtrace formatting varies by toolchain and symbolication mode.
    // Pre-1.100 typically emits the frame as `fixture_lib::panic_from_fixture`
    // with the source location on a separate `at` line; modern rustc may
    // print `fixture_lib[hash]::panic_from_fixture` and/or inline the source
    // location. Match both symbol spellings and both line shapes so the
    // regression test works on MSRV and modern toolchains without inventing
    // fake evidence.
    let crate_name = frame.split("::").next().unwrap_or(frame);
    let leaf = frame.rsplit("::").next().unwrap_or(frame);
    let matches_frame =
        |line: &str| line.contains(frame) || (line.contains(crate_name) && line.contains(leaf));

    for line in backtrace.lines() {
        if !matches_frame(line) {
            continue;
        }
        if let Some(line_number) = extract_lib_rs_line(line) {
            return Some(line_number);
        }
    }
    // Fall back to the legacy two-line shape where the frame line itself does
    // not carry the source location.
    let mut lines = backtrace.lines();
    while let Some(line) = lines.next() {
        if !matches_frame(line) {
            continue;
        }
        if let Some(next) = lines.next()
            && let Some(line_number) = extract_lib_rs_line(next)
        {
            return Some(line_number);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn extract_lib_rs_line(text: &str) -> Option<usize> {
    let (_, after) = text.split_once("lib.rs:")?;
    let digits: String = after
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn fixture(label: &str) -> Fixture {
    Fixture::new(label).unwrap_or_else(|error| panic!("create fixture {label}: {error}"))
}

/// A fixture whose native Cargo writes only `.cargo-lock` (the positively
/// mutating v0.1 protocol). A complete three-lock profile is settled
/// report-only, so positive clone/eviction/kill fixtures must use a real
/// legacy-lock Cargo rather than whatever toolchain runs the test binary.
/// The real protocol on disk is asserted by each positive test.
#[cfg(not(windows))]
fn legacy_fixture(label: &str) -> Option<Fixture> {
    let cargo = match support::fixture::select_cargo(support::fixture::CargoLockEra::LegacyOnly) {
        Ok(cargo) => cargo,
        Err(error) => {
            eprintln!(
                "LIMITATION: no real legacy-lock Cargo available for {label}; \
                 positive mutation coverage is not exercised: {error}"
            );
            return None;
        }
    };
    Some(
        Fixture::new_with_cargo(label, Some(cargo))
            .unwrap_or_else(|error| panic!("create fixture {label} with legacy cargo: {error}")),
    )
}

/// Whether this run explicitly requires real legacy-Cargo coverage. The hosted
/// workflow exports the pinned binary and also lists it in
/// `REQUIRED_CARGO_VARIABLES`; GitHub Actions itself is treated as a required
/// host so a missing pinned toolchain fails loudly instead of silently
/// selecting ambient Cargo, which would only prove a report-only refusal.
#[cfg(target_os = "linux")]
fn legacy_cargo_required() -> bool {
    if std::env::var_os("FERUN_FIXTURE_LEGACY_CARGO").is_some() {
        return true;
    }
    if std::env::var("REQUIRED_CARGO_VARIABLES")
        .map(|value| {
            value
                .split_whitespace()
                .any(|name| name == "FERUN_FIXTURE_LEGACY_CARGO")
        })
        .unwrap_or(false)
    {
        return true;
    }
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Like [`legacy_fixture`], but a missing toolchain is a hard failure when the
/// environment explicitly requires legacy coverage. Used by the Linux
/// interruption test so it can never fall back to an ambient complete-lock
/// Cargo whose apply is correctly refused.
#[cfg(target_os = "linux")]
fn required_legacy_fixture(label: &str) -> Option<Fixture> {
    let cargo = match support::fixture::select_cargo(support::fixture::CargoLockEra::LegacyOnly) {
        Ok(cargo) => cargo,
        Err(error) if legacy_cargo_required() => panic!(
            "no usable real legacy-lock Cargo for required {label} coverage \
             (GITHUB_ACTIONS={:?}, FERUN_FIXTURE_LEGACY_CARGO={:?}): {error}",
            std::env::var("GITHUB_ACTIONS").ok(),
            std::env::var_os("FERUN_FIXTURE_LEGACY_CARGO")
        ),
        Err(error) => {
            eprintln!(
                "LIMITATION: no real legacy-lock Cargo available for {label}; \
                 the native interruption/recovery path is not exercised: {error}"
            );
            return None;
        }
    };
    Some(
        Fixture::new_with_cargo(label, Some(cargo))
            .unwrap_or_else(|error| panic!("create fixture {label} with legacy cargo: {error}")),
    )
}

#[cfg(target_os = "macos")]
fn fixture_with_cargo(label: &str, cargo: PathBuf) -> Fixture {
    Fixture::new_with_cargo(label, Some(cargo))
        .unwrap_or_else(|error| panic!("create fixture {label} with cargo: {error}"))
}

fn target_roots(fixture: &Fixture) -> Vec<PathBuf> {
    fixture
        .canonical_target_roots()
        .unwrap_or_else(|error| panic!("canonical fixture target roots: {error}"))
}

fn find_build_output(worktree: &Path, name: &str) -> PathBuf {
    let build = worktree.join("target/debug/build");
    let mut matches = fsutil::walk_files(&build)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .map(|file| file.to_string_lossy() == name)
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    matches.sort();
    matches
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {name} under {}", build.display()))
}

#[cfg(not(windows))]
fn select_dedupe_candidate(fixture: &Fixture) -> (PathBuf, PathBuf) {
    let groups = fsutil::duplicate_artifact_groups(&target_roots(fixture));
    assert!(
        !groups.is_empty(),
        "no byte-identical artifact candidates were produced by the real build"
    );
    for group in &groups {
        if group.len < 16 * 1024 {
            continue;
        }
        // The product only replaces single-link files under Cargo's `build/`
        // and `deps/` artifact areas: top-level `target/<profile>/` copies are
        // hard-linked by Cargo and are not dedupe candidates. Restrict the
        // independent fixture selection to the same artifact areas so the
        // test asserts against a file Ferun actually plans to replace.
        let single_link = group
            .paths
            .iter()
            .filter(|path| {
                let text = path.to_string_lossy().replace('\\', "/");
                let in_artifact_area = text.contains("/build/") || text.contains("/deps/");
                in_artifact_area
                    && fsutil::file_meta(path)
                        .map(|meta| meta.nlink == 1)
                        .unwrap_or(false)
            })
            .cloned()
            .collect::<Vec<_>>();
        if single_link.len() < 2 {
            continue;
        }
        // Keep the shared helper's cross-worktree preference instead of
        // re-implementing pair selection here.
        let filtered = fsutil::DuplicateGroup {
            len: group.len,
            paths: single_link,
        };
        let (first, second) = filtered.representative_pair();
        assert!(
            fsutil::is_artifact_candidate(&first) && fsutil::is_artifact_candidate(&second),
            "dedupe candidate must be a recognized Cargo artifact, got {} and {}",
            first.display(),
            second.display()
        );
        return (first, second);
    }
    panic!("no single-link duplicate artifact candidate cleared the 16 KiB dedupe floor");
}

#[cfg(not(windows))]
fn assert_unsupported_apply(fixture: &Fixture, report: &Json, expectation: CowExpectation) {
    assert_eq!(
        report.get("mode").and_then(Json::as_str),
        Some("apply"),
        "the command must still identify apply mode"
    );
    let evicted = report
        .get("totals")
        .and_then(|totals| totals.get("evicted"))
        .and_then(|evicted| evicted.get("items"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    assert_eq!(
        evicted,
        0,
        "a filesystem without CoW must not report evictions:\n{}",
        report.to_pretty_string()
    );
    let limitations = report::limitation(report);
    match expectation {
        CowExpectation::No => assert!(
            limitations.is_some(),
            "dedupe on a non-CoW filesystem must report an explicit limitation:\n{}",
            report.to_pretty_string()
        ),
        CowExpectation::ExpectedButUnavailable => panic!(
            "FERUN_FIXTURE_EXPECT_COW=yes but the live CoW probe failed on {}; \
             fix the fixture filesystem instead of accepting a false pass",
            cow::filesystem_description(&fixture.root)
        ),
        CowExpectation::Yes => {
            panic!("assert_unsupported_apply called for a CoW-capable fixture")
        }
    }
    // Every candidate must still be a real, unchanged file.
    let groups = fsutil::duplicate_artifact_groups(&target_roots(fixture));
    for group in groups {
        for path in group.paths {
            assert!(
                path.is_file(),
                "a non-CoW dedupe attempt must not remove {}",
                path.display()
            );
        }
    }
}

/// Assert the positive fixture really carries the positively mutating
/// legacy-only `.cargo-lock` protocol (no build/artifact lock), so a clone or
/// eviction test cannot pass vacuously on a report-only complete-lock profile.
#[cfg(not(windows))]
fn assert_legacy_lock_fixture(fixture: &Fixture) {
    for worktree in &fixture.worktrees {
        build_ops::assert_lock_protocol(&worktree.join("target/debug"), &[".cargo-lock"])
            .unwrap_or_else(|error| {
                panic!(
                    "positive fixture {} is not legacy-lock: {error}",
                    worktree.display()
                )
            });
    }
}

#[cfg(not(windows))]
fn assert_cargo_remains_fresh(fixture: &Fixture) {
    for worktree in &fixture.worktrees {
        let artifacts = run_cargo_build_json(fixture, worktree)
            .unwrap_or_else(|error| panic!("cargo build after ferun: {error}"));
        let not_fresh = artifacts
            .iter()
            .filter(|artifact| !artifact.fresh)
            .map(|artifact| artifact.target_name.clone())
            .collect::<Vec<_>>();
        assert!(
            not_fresh.is_empty(),
            "Cargo recompiled {:?} in {} after Ferun; metadata or content was not preserved",
            not_fresh,
            worktree.display()
        );
        let test = fixture
            .cargo(
                worktree,
                &["test", "--workspace", "--locked", "--offline"],
                &[],
            )
            .unwrap_or_else(|error| panic!("cargo test after ferun: {error}"));
        assert!(
            test.status.success()
                && String::from_utf8_lossy(&test.stdout).contains("test result: ok"),
            "cargo test failed after Ferun in {}:\nstdout:\n{}\nstderr:\n{}",
            worktree.display(),
            String::from_utf8_lossy(&test.stdout),
            String::from_utf8_lossy(&test.stderr)
        );
    }
}

#[cfg(not(windows))]
fn run_cargo_build_json(
    fixture: &Fixture,
    worktree: &Path,
) -> Result<Vec<process::CargoArtifact>, String> {
    let output = fixture.cargo(
        worktree,
        &[
            "build",
            "--workspace",
            "--all-targets",
            "--offline",
            "--message-format=json",
        ],
        &[],
    )?;
    if !output.status.success() {
        return Err(format!(
            "cargo build in {} failed:\nstdout:\n{}\nstderr:\n{}",
            worktree.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(process::parse_cargo_artifacts(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

#[cfg(not(windows))]
fn recompile_justified_by_gc(report: &Json, worktree: &Path) -> bool {
    let worktree_text = worktree.to_string_lossy();
    let items = match report.get("items").and_then(Json::as_array) {
        Some(items) => items,
        None => return false,
    };
    for item in items {
        let status = item
            .get("status")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if status == "planned" || status == "skipped" {
            continue;
        }
        if !matches!(
            status,
            "evicted" | "removed" | "ok" | "applied" | "complete"
        ) {
            continue;
        }
        let path = item.get("path").and_then(Json::as_str).unwrap_or_default();
        if path.contains(worktree_text.as_ref()) {
            return true;
        }
        if let Some(unit) = item.get("unit") {
            for artifact in unit
                .get("artifact_paths")
                .and_then(Json::as_array)
                .unwrap_or(&[])
            {
                if artifact
                    .as_str()
                    .map(|path| path.contains(worktree_text.as_ref()))
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn assert_known_worktree_markers(report: &Json, fixture: &Fixture) {
    let roots = report
        .get("roots")
        .and_then(Json::as_array)
        .expect("du report roots");
    let reported = roots
        .iter()
        .filter_map(Json::as_str)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    for worktree in &fixture.worktrees {
        assert!(
            reported
                .iter()
                .any(|root| { root.starts_with(worktree) && root.ends_with("target") }),
            "du report must include the resolved target root for worktree {}\nreported: {:?}",
            worktree.display(),
            reported
        );
    }
}

fn directory_listing(root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    collect_dirs(root, &mut paths);
    paths.sort();
    paths
}

fn collect_dirs(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            out.push(path.clone());
            collect_dirs(&path, out);
        }
    }
}
