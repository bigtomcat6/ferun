//! Read-only `ferun du` implementation.
//!
//! The command never creates a lock, audit file, cache, or directory. It
//! counts each physical file identity once, keeps category and known/unresolved
//! accounting separate, and never folds recoverable duplicate candidates into
//! the storage total.

use crate::config::Config;
use crate::hash::{FileKey, HashCache};
use crate::inventory::{self, Evidence, LayoutKind, Target};
use crate::report::{
    Command, CommandReport, ConfigSummary, FileReport, LayoutReport, Mode, RecoverableReport,
    UnresolvedReport,
};
use crate::roots::ResolvedRoots;
use crate::util::{category_name, layout_name, system_time_to_unix_ms};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::time::SystemTime;

/// Run the read-only disk inventory.
pub fn run(resolved: &ResolvedRoots, config: &Config) -> io::Result<CommandReport> {
    let inventory = inventory::discover(&resolved.targets, &config.excludes)?;
    let now = SystemTime::now();
    let roots = if inventory.targets.is_empty() {
        resolved.targets.clone()
    } else {
        inventory
            .targets
            .iter()
            .map(|target| target.root.clone())
            .collect()
    };
    let mut report = CommandReport::new(
        Command::Du,
        Mode::DryRun,
        roots,
        config.excludes.clone(),
        ConfigSummary {
            idle_days: config.idle_days,
            stale_days: config.stale_days,
            min_file_size: config.min_file_size,
            audit: config.audit.clone(),
        },
    );

    for note in &resolved.unresolved {
        report.unresolved.push(UnresolvedReport {
            path: note.path.clone(),
            reason: note.reason.clone(),
            bytes: None,
        });
    }

    let mut seen: HashMap<(u64, u128), PathBuf> = HashMap::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut hash_cache = HashCache::new();

    for target in &inventory.targets {
        report_layout_root(&mut report, target, now, config.stale_days);
        if let Some(timestamp) = target.last_build.and_then(system_time_to_unix_ms)
            && let Some(layout) = report.layouts.last_mut()
        {
            layout.last_build_unix_ms = Some(timestamp);
        }
        add_evidence_notes(&mut report, target);

        for entry in &target.root_entries {
            add_entry(
                &mut report,
                &mut seen,
                &mut candidates,
                target,
                entry,
                target.known_layout,
                config,
            );
        }
        for profile in &target.profiles {
            let known = target.known_layout
                && matches!(
                    profile.layout,
                    LayoutKind::Legacy | LayoutKind::Modern | LayoutKind::Empty
                );
            let layout_report = LayoutReport {
                path: profile.path.clone(),
                target_root: target.root.clone(),
                layout: layout_name(profile.layout).to_owned(),
                known,
                status: if known { "known" } else { "unresolved" }.to_owned(),
                stale: profile
                    .last_build
                    .map(|time| crate::util::older_than_days(now, time, config.stale_days))
                    .unwrap_or(false),
                last_build_unix_ms: profile.last_build.and_then(system_time_to_unix_ms),
                target_triple: profile.target_triple.clone(),
                files: profile.entries.len() as u64,
                bytes: profile.entries.iter().map(|entry| entry.size).sum(),
                reasons: if known {
                    Vec::new()
                } else {
                    vec![format!(
                        "profile layout {} is not a positive co-located Cargo layout",
                        layout_name(profile.layout)
                    )]
                },
            };
            if !known {
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: layout_report.reasons.join("; "),
                    bytes: Some(layout_report.bytes),
                });
            }
            for entry in &profile.entries {
                add_entry(
                    &mut report,
                    &mut seen,
                    &mut candidates,
                    target,
                    entry,
                    known,
                    config,
                );
            }
            report.layouts.push(layout_report);
        }
    }

    report.recoverable = Some(duplicate_candidates(
        &mut report,
        &mut candidates,
        &mut hash_cache,
        config,
    ));

    report.status = crate::report::RunStatus::Ok;
    report.complete = true;
    Ok(report)
}

struct Candidate {
    path: PathBuf,
    size: u64,
    category: &'static str,
    key: FileKey,
}

#[allow(clippy::too_many_arguments)]
fn add_entry(
    report: &mut CommandReport,
    seen: &mut HashMap<(u64, u128), PathBuf>,
    candidates: &mut Vec<Candidate>,
    target: &Target,
    entry: &inventory::Entry,
    known: bool,
    config: &Config,
) {
    if crate::util::is_volatile_path(&entry.path) {
        return;
    }
    let stamp = match crate::hash::stamp(&entry.path) {
        Ok(stamp) => stamp,
        Err(error) => {
            report.unresolved.push(UnresolvedReport {
                path: entry.path.clone(),
                reason: format!("cannot stat file: {error}"),
                bytes: Some(entry.size),
            });
            return;
        }
    };
    if !stamp.regular() {
        report.unresolved.push(UnresolvedReport {
            path: entry.path.clone(),
            reason: "not a regular file after inventory".to_owned(),
            bytes: Some(entry.size),
        });
        return;
    }
    if stamp.key.size == 0 {
        // Zero-length files consume no data. Reporting them would make
        // path-oriented storage accounting noisy and violate the public
        // invariant that every counted file has positive length.
        return;
    }

    let identity = (stamp.key.volume, stamp.key.file_id);
    if seen.contains_key(&identity) {
        // Same physical file reached through two paths. The design counts it
        // exactly once; keep the first stable path in the report.
        return;
    }
    seen.insert(identity, entry.path.clone());

    let file = FileReport {
        path: entry.path.clone(),
        bytes: stamp.key.size,
        allocated_bytes: stamp.allocated_bytes,
        category: category_name(entry.category).to_owned(),
        layout: target.root.clone(),
        known,
        hard_links: stamp.hard_links,
    };
    if known {
        report.totals.known.add(file.bytes);
        report
            .categories
            .entry(file.category.clone())
            .or_default()
            .add(file.bytes);
    } else {
        report.totals.unresolved.add(file.bytes);
    }

    if known && stamp.key.size >= config.min_file_size {
        candidates.push(Candidate {
            path: entry.path.clone(),
            size: stamp.key.size,
            category: category_name(entry.category),
            key: stamp.key,
        });
    }
    report.files.push(file);
}

fn duplicate_candidates(
    report: &mut CommandReport,
    candidates: &mut [Candidate],
    hash_cache: &mut HashCache,
    config: &Config,
) -> RecoverableReport {
    let floor = config.min_file_size.max(crate::config::HARD_MIN_FILE_SIZE);
    let mut by_size: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        if candidate.size >= floor {
            by_size
                .entry((candidate.key.volume, candidate.size))
                .or_default()
                .push(index);
        }
    }

    let mut by_hash: HashMap<(u64, u64, [u8; 32]), Vec<usize>> = HashMap::new();
    let mut failed_paths = Vec::new();
    for indices in by_size.values() {
        if indices.len() < 2 {
            continue;
        }
        for index in indices {
            let candidate = &candidates[*index];
            match hash_cache.hash_if_unchanged(&candidate.path, candidate.key) {
                Ok(digest) => {
                    by_hash
                        .entry((candidate.key.volume, candidate.size, digest))
                        .or_default()
                        .push(*index);
                }
                Err(error) => failed_paths.push((candidate.path.clone(), error.to_string())),
            }
        }
    }

    let mut recoverable = RecoverableReport {
        floor_bytes: floor,
        ..RecoverableReport::default()
    };
    for ((_volume, size, _digest), mut indices) in by_hash {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_by(|a, b| candidates[*a].path.cmp(&candidates[*b].path));
        recoverable.candidate_files = recoverable
            .candidate_files
            .saturating_add(indices.len() as u64);
        recoverable.candidate_bytes = recoverable
            .candidate_bytes
            .saturating_add(size.saturating_mul(indices.len() as u64));
        let extra = indices.len().saturating_sub(1) as u64;
        recoverable.reclaimable_files = recoverable.reclaimable_files.saturating_add(extra);
        recoverable.reclaimable_bytes = recoverable
            .reclaimable_bytes
            .saturating_add(size.saturating_mul(extra));
        for index in indices.into_iter().skip(1) {
            let category = candidates[index].category;
            recoverable
                .by_category
                .entry(category.to_owned())
                .or_default()
                .add(size);
        }
    }

    for (path, reason) in failed_paths {
        report.unresolved.push(UnresolvedReport {
            path,
            reason: format!("cannot hash duplicate candidate: {reason}"),
            bytes: None,
        });
    }
    recoverable
}

fn report_layout_root(
    report: &mut CommandReport,
    target: &Target,
    now: SystemTime,
    stale_days: u64,
) {
    let mut reasons = Vec::new();
    if !target.known_layout {
        reasons.push(
            "Cargo CACHEDIR.TAG signature or a positive co-located layout is missing/ambiguous"
                .to_owned(),
        );
    }
    report.layouts.push(LayoutReport {
        path: target.root.clone(),
        target_root: target.root.clone(),
        layout: layout_name(target.layout).to_owned(),
        known: target.known_layout,
        status: if target.known_layout {
            "known"
        } else {
            "unresolved"
        }
        .to_owned(),
        stale: target
            .last_build
            .map(|time| crate::util::older_than_days(now, time, stale_days))
            .unwrap_or(false),
        last_build_unix_ms: target.last_build.and_then(system_time_to_unix_ms),
        target_triple: None,
        files: target.entries().count() as u64,
        bytes: target.entries().map(|entry| entry.size).sum(),
        reasons,
    });
    if !target.known_layout {
        report.unresolved.push(UnresolvedReport {
            path: target.root.clone(),
            reason: "target is not a positive known Cargo layout; bytes are report-only".to_owned(),
            bytes: Some(target.entries().map(|entry| entry.size).sum()),
        });
    }
}

fn add_evidence_notes(report: &mut CommandReport, target: &Target) {
    for evidence in &target.evidence {
        let (path, reason) = match evidence {
            Evidence::MissingRoot => (target.root.clone(), "root does not exist".to_owned()),
            Evidence::RootUnreadable => (target.root.clone(), "root is unreadable".to_owned()),
            Evidence::SymlinkRoot => (target.root.clone(), "root is a symlink".to_owned()),
            Evidence::ReparseRoot => (target.root.clone(), "root is a reparse point".to_owned()),
            Evidence::RootNotDirectory => {
                (target.root.clone(), "root is not a directory".to_owned())
            }
            Evidence::SymlinkCacheTag => (
                target.root.join("CACHEDIR.TAG"),
                "cache tag is a symlink and was not followed".to_owned(),
            ),
            Evidence::ReparseCacheTag => (
                target.root.join("CACHEDIR.TAG"),
                "cache tag is a reparse point".to_owned(),
            ),
            Evidence::NonFileCacheTag => (
                target.root.join("CACHEDIR.TAG"),
                "cache tag is not a regular file".to_owned(),
            ),
            Evidence::UnreadableCacheTag => (
                target.root.join("CACHEDIR.TAG"),
                "cache tag is unreadable".to_owned(),
            ),
            Evidence::MixedProfile(path) => (
                path.clone(),
                "mixed legacy/modern profile is ambiguous and report-only".to_owned(),
            ),
            Evidence::AmbiguousLayout => (
                target.root.clone(),
                "layout is ambiguous and report-only".to_owned(),
            ),
            Evidence::NestedTargetPruned(path) => (path.clone(), "nested target pruned".to_owned()),
            Evidence::GitPruned(path) => (path.clone(), "git metadata pruned".to_owned()),
            Evidence::SymlinkPruned(path) => {
                (path.clone(), "symlink pruned; not followed".to_owned())
            }
            Evidence::ReparsePruned(path) => (
                path.clone(),
                "reparse point pruned; not followed".to_owned(),
            ),
            Evidence::DepthLimitReached(path) => {
                (path.clone(), "scan depth limit reached".to_owned())
            }
            Evidence::Unreadable(path) => (path.clone(), "path unreadable".to_owned()),
            Evidence::CargoCacheTag
            | Evidence::ForeignCacheTag
            | Evidence::MissingCacheTag
            | Evidence::LegacyProfile(_)
            | Evidence::ModernProfile(_)
            | Evidence::TargetTriple(_) => continue,
        };
        report.unresolved.push(UnresolvedReport {
            path,
            reason,
            bytes: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

    fn fixture() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        (dir, target)
    }

    fn run_du(dir: &TempDir, target: &Path) -> CommandReport {
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            min_file_size: 16 * 1024,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.to_path_buf()],
            unresolved: Vec::new(),
        };
        run(&resolved, &config).unwrap()
    }

    #[test]
    fn counts_duplicates_separately_from_storage() {
        let (dir, target) = fixture();
        let deps = target.join("debug/deps");
        let bytes = vec![3_u8; 32 * 1024];
        fs::write(deps.join("a.rlib"), &bytes).unwrap();
        fs::write(deps.join("b.rlib"), &bytes).unwrap();
        fs::write(deps.join("small.o"), [1_u8; 12]).unwrap();

        let report = run_du(&dir, &target);
        assert_eq!(report.totals.known.items, 3);
        assert_eq!(report.totals.known.bytes, 32 * 1024 * 2 + 12);
        let recoverable = report.recoverable.unwrap();
        assert_eq!(recoverable.candidate_files, 2);
        assert_eq!(recoverable.candidate_bytes, 64 * 1024);
        assert_eq!(recoverable.reclaimable_files, 1);
        assert_eq!(recoverable.reclaimable_bytes, 32 * 1024);
        assert_eq!(
            recoverable.by_category.get("deps").unwrap().bytes,
            32 * 1024
        );
        // Recoverable counters are not added to the storage total.
        assert_eq!(report.totals.known.bytes, 64 * 1024 + 12);
    }

    #[test]
    fn hard_links_are_counted_once() {
        let (dir, target) = fixture();
        let deps = target.join("debug/deps");
        fs::write(deps.join("a"), vec![9_u8; 20 * 1024]).unwrap();
        fs::hard_link(deps.join("a"), deps.join("b")).unwrap();
        let report = run_du(&dir, &target);
        assert_eq!(report.totals.known.items, 1);
        assert_eq!(report.files.len(), 1);
    }

    #[test]
    fn unknown_targets_do_not_contribute_to_known_bytes() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::write(target.join("debug/deps/a"), vec![1_u8; 100]).unwrap();
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config).unwrap();
        assert_eq!(report.totals.known.items, 0);
        assert_eq!(report.totals.known.bytes, 0);
        // An ambiguous root with no Cargo marker and no recognized profile is
        // not descended into, so no file bytes may be claimed as unresolved.
        assert_eq!(report.totals.unresolved.items, 0);
        assert!(!report.unresolved.is_empty());
    }

    #[test]
    fn du_creates_nothing() {
        let (dir, target) = fixture();
        let deps = target.join("debug/deps");
        fs::write(deps.join("a"), vec![1_u8; 32 * 1024]).unwrap();
        let before = snapshot(dir.path());
        let _ = run_du(&dir, &target);
        assert_eq!(before, snapshot(dir.path()));
    }

    fn snapshot(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        fn walk(path: &Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                out.push(entry.path());
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), out);
                }
            }
        }
        walk(root, &mut out);
        out.sort();
        out
    }
}
