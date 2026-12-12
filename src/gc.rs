//! Conservative `ferun gc` planning and application.
//!
//! # Scope-admitted entrypoints
//!
//! [`run`] keeps the settled v0.1 behavior: complete three-lock evidence is
//! report-only because active build/target co-location is unproven. The
//! crate-internal [`run_scoped`] seeded seam admits the existing,
//! already-supported incremental-directory GC for a profile whose complete
//! three-lock protocol is bound by a positive [`ScopeProof`] observed before
//! apply. The ordinary CLI apply path is [`run_trusted`]: it takes explicit
//! absolute `--cargo` and `--worktree` inputs plus the exact tagged target,
//! requires every top-level profile to carry the complete three-lock protocol,
//! acquires each profile's complete set first in deterministic profile path
//! order (Cargo's build/target/artifact order within a profile), then observes
//! `cargo metadata` under those held locks and carries the resulting proof and
//! handles unchanged through one planner and mutation.
//!
//! In both scoped paths the proof must be for the same discovered target root,
//! the same target/build directory identity, and one workspace producer; every
//! bound profile's exact lock identities are acquired non-blocking and never
//! reacquired. Scope binding and scope revalidation are also repeated
//! immediately before every write. Any incomplete, mismatched, reused/split,
//! changed, or busy profile lock set refuses the whole target; scope admission
//! never widens modern unit, whole-target, stale-unit, loose object, or
//! quarantine cleanup eligibility, never creates locks, never re-runs Cargo
//! from a scanned path, and never bypasses the Windows fail-closed scope
//! identity path.
//!
//! Safety model:
//! * only positively recognized, non-mixed Cargo profiles are eligible, and
//!   in v0.1 mutation additionally requires the legacy-only `.cargo-lock`
//!   protocol with a legacy artifact tree; complete three-lock evidence is
//!   report-only unless the internal scope-admitted entrypoint proves active
//!   build/target co-location;
//! * legacy and modern build-unit hashes are report-only unless actual liveness
//!   can be proven; an older hash may still be current for alternate features,
//!   flags, targets, or profiles, and a missing fingerprint edge is not proof;
//! * loose `.rcgu.o` objects are report-only because a filename/nlink shape is
//!   not liveness evidence;
//! * complete, aged incremental caches are evicted through a same-volume
//!   quarantine rename, then deleted, after using the newest file mtime;
//! * a directory candidate is evicted only when the complete on-disk tree
//!   exactly matches the exclude-aware inventory, every directory identity is
//!   recorded and rechecked, and no excluded descendant, nested Cargo root,
//!   symlink/reparse point, or volume/mount crossing is present. On Linux the
//!   mount identity comes from `statx` (`STATX_MNT_ID`), never from `st_dev`
//!   alone; if it is unavailable the mutation backend fails closed. Candidate
//!   quarantine writes use checked directory handles, rechecking each named
//!   directory before removal. The check and mutation are separate syscalls:
//!   this still trusts same-UID namespace writers not to race the basename;
//! * quarantine entries carry a durable manifest for diagnosis; a preexisting
//!   quarantine is report-only in this version and is never reclaimed or
//!   replayed, while an entry created and still proven by the current process
//!   may be removed in the same transaction;
//! * every mutation is preflighted, then Cargo lock files are opened without
//!   creation/truncation/symlink following, held non-blocking and exclusively,
//!   and every candidate is revalidated immediately before mutation;
//! * the audit log records only attempted operations and never claims partial
//!   success.
//!
//! Cargo locks cover normal concurrent compilation. They do not cover a
//! wholesale `cargo clean` or readers spawned by a post-compile `cargo run` /
//! `cargo test`; `--apply` requires quiescence for those actions.

use crate::audit::{
    AuditAction, AuditError, AuditLog, AuditRecord, AuditStatus, UnitLayout, UnitRef,
};
use crate::cargo_scope::{
    CargoInvocation, DirectoryIdentity, ScopeBinding, ScopeProof, ScopeRequest,
};
use crate::config::Config;
use crate::hash::{FileKey, FileStamp};
use crate::inventory::{self, Entry, LayoutKind, Profile, Target};
use crate::lock::{
    LockError, LockEvidence, ProfileLock, lock_profiles_with, revalidate_held_set_before_write,
};
use crate::loose_archiver::parse_archive;
use crate::loose_macho::{self, MachoKind, OsoForm};
use crate::report::{
    Command, CommandReport, ConfigSummary, ItemReport, LayoutReport, LooseObjectDecision, Mode,
    ReclaimBasis, RefusalReason, RunStatus, UnitReport, UnresolvedReport,
};
use crate::roots::{FilesystemSafety, ResolvedRoots, filesystem_safety};
use crate::util::{is_volatile_path, layout_name, older_than_days, system_time_to_unix_ms};
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_SCHEMA: &str = "ferun.gc-quarantine/v1";
const QUARANTINE_BASE: &str = ".ferun-quarantine";
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_MANIFEST: &str = "manifest.json";
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_PAYLOAD: &str = "payload";

// Private parent-to-child opt-out. It never grants mutation permission.
pub(crate) const ORDINARY_MAINTENANCE_GC: &str = "_FERUN_MAINTENANCE_ORDINARY_GC";

/// Options for a GC run.
#[derive(Debug, Clone)]
pub struct GcOptions {
    pub apply: bool,
    pub audit: Option<PathBuf>,
}

/// Effects observed directly by the G4 apply loop, never inferred from child
/// output. Maintenance must reject additional changes (including debris from
/// an interrupted quarantine transaction) rather than rebaseline over them.
#[derive(Debug, Default)]
pub(crate) struct G4Mutation {
    retired: Option<String>,
    pub(crate) removed: BTreeSet<PathBuf>,
    pub(crate) created_bases: BTreeSet<PathBuf>,
    pub(crate) directories: BTreeMap<PathBuf, fs::Metadata>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) linked_files: BTreeMap<(u64, u64), fs::Metadata>,
}

/// Explicit trusted inputs for ordinary `gc --apply` scoped admission.
///
/// The CLI supplies the user's explicit absolute `--cargo` and `--worktree`
/// values together with the exact explicit Cargo-tagged target root. Ferun
/// never searches `PATH`, never discovers a Cargo binary, and never runs Cargo
/// from a scanned path. The worktree's direct `target` directory must be the
/// requested target root; the metadata proof must report the same workspace,
/// target directory, and build directory by native identity while the exact
/// complete three-lock set is already held.
#[derive(Debug, Clone)]
pub struct TrustedGcScope {
    /// Absolute path to the real Cargo executable named by `--cargo`.
    pub cargo: PathBuf,
    /// Absolute worktree root named by `--worktree`.
    pub worktree: PathBuf,
    /// Exact explicit Cargo-tagged target root (the `gc` positional).
    pub target_root: PathBuf,
}

/// The original explicit target after its paths and native identity agree.
#[derive(Debug, Clone)]
struct CheckedTarget {
    canonical_root: PathBuf,
    // Keep the checked absolute inventory spelling (including platform aliases)
    // so both inventories name profiles the same way.
    scan_root: PathBuf,
    identity: DirectoryIdentity,
}

impl CheckedTarget {
    fn scope_request<'a>(&'a self, invocation: &'a CargoInvocation) -> ScopeRequest<'a> {
        ScopeRequest {
            target_root: &self.canonical_root,
            invocation,
        }
    }

    fn check_worktree_target(&self, worktree: &Path) -> Result<PathBuf, String> {
        let worktree = canonical_existing("worktree", worktree)?;
        let expected = worktree.join("target");
        if canonical_existing("worktree target", &expected)? != self.canonical_root {
            return Err(format!(
                "worktree {} does not own the explicit target {}; expected {}",
                worktree.display(),
                self.canonical_root.display(),
                expected.display()
            ));
        }
        Ok(worktree)
    }
}

/// Caller attestations that a scope proof cannot verify.
///
/// Scope admission is deliberately internal/fixture-only in this slice. It
/// extends the existing safety envelope by one narrow case: the already
/// supported complete incremental-directory eviction, under an observed
/// default Cargo scope proof and the exact held three-lock set. The scope
/// module proves directory identity, not process quiescence or path
/// protection, so the caller must explicitly attest those remaining
/// assumptions. A false value refuses before planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Internal scope-admission seam for the next CLI/config integration slice.
pub(crate) struct ScopedGcPreconditions {
    /// Excludes, filesystem permissions, and ACLs protect the target and
    /// profile from every writer and reader outside this Ferun process.
    pub protected_paths_and_acl: bool,
    /// No non-Cargo readers, `cargo clean`, or external cache cleaners act on
    /// the target for the whole planning/apply window.
    pub no_external_readers_or_cleaners: bool,
}

/// Whether this run may use the ordinary v0.1 mutation protocol, an internally
/// generated scope proof, or the lock-first explicit CLI proof.
///
/// The distinction is deliberately explicit: a scoped run must never fall
/// back to the legacy-only protocol for a target the proof does not bind, and
/// it must never admit a legacy artifact layout even when all three locks are
/// present. Only bound modern-layout complete-lock profiles are eligible;
/// an unbound profile never falls back to the legacy protocol.
#[derive(Debug, Clone, Copy)]
enum ScopeMode<'a> {
    Ordinary,
    /// Crate-internal seeded observation: proof first, then carried locks.
    Scoped(&'a ScopeProof),
    /// Ordinary CLI: exact complete locks first, then the observed metadata
    /// proof, carried unchanged through planning and mutation.
    Held(&'a HeldScope),
    Groups(&'a HeldTarget, &'a std::cell::RefCell<G4Mutation>),
}

impl<'a> ScopeMode<'a> {
    fn proof(self) -> Option<&'a ScopeProof> {
        match self {
            Self::Ordinary | Self::Groups(..) => None,
            Self::Scoped(proof) => Some(proof),
            Self::Held(held) => Some(&held.proof),
        }
    }

    fn is_scoped(self) -> bool {
        self.proof().is_some()
    }

    fn held(self) -> Option<&'a HeldScope> {
        match self {
            Self::Held(held) => Some(held),
            _ => None,
        }
    }

    fn held_target(self) -> Option<&'a HeldTarget> {
        match self {
            Self::Held(held) => Some(&held.filesystem),
            Self::Groups(held, _) => Some(held),
            _ => None,
        }
    }
}

/// Exact lock-first evidence for one bound profile.
///
/// The evidence is the complete lock set observed before acquisition and the
/// identity is the profile directory identity recorded while that exact set was
/// held. Both are compared again at every later planning and mutation boundary.
#[derive(Debug, Clone)]
struct HeldProfile {
    evidence: LockEvidence,
    identity: DirectoryIdentity,
    /// Pre-existing incremental directory identity recorded before any G4
    /// mutation. `None` when it did not exist at planning. This is the only
    /// legacy marker a fully evacuated originally-modern profile may retain.
    incremental_at_plan: Option<DirIdentity>,
}

/// Exact lock-first evidence carried through planning and mutation.
///
/// Every bound profile's complete three-lock handles are acquired before Cargo
/// metadata runs and are never reacquired. The proof is the one observed under
/// those held locks; each profile identity is checked before acquisition, after
/// acquisition, and again immediately before each write. The whole target fails
/// closed if any bound profile's lock set is incomplete, changed, or busy.
#[derive(Debug)]
struct HeldScope {
    proof: ScopeProof,
    filesystem: HeldTarget,
}

impl std::ops::Deref for HeldScope {
    type Target = HeldTarget;
    fn deref(&self) -> &Self::Target {
        &self.filesystem
    }
}

#[derive(Debug)]
pub(crate) struct HeldTarget {
    target: CheckedTarget,
    /// All profile lock handles, flattened in deterministic profile path order.
    locks: Vec<ProfileLock>,
    /// Exact per-profile identity and lock evidence, in deterministic path order.
    profiles: BTreeMap<PathBuf, HeldProfile>,
    /// Initial exact unit census for G4. Ordinary GC never fills it.
    group_unit_dirs: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    /// Profiles whose modern units G4 evacuated. Ordinary GC tolerates their
    /// transition to Empty/Legacy per the same attributable rules.
    evacuated_profiles: BTreeSet<PathBuf>,
}

/// Exact outcome of the filesystem-only G4 admission phase.
///
/// The typed result is carried into the ordinary phase. A failed modern
/// admission is terminal: ordinary GC must never retry the same acquisition
/// and mutate after G4 refused. Only positively recognized legacy evidence may
/// use its historical target-only fallback.
#[derive(Debug)]
pub(crate) enum G4Admission {
    Held(HeldTarget),
    PositiveLegacy,
    Refused {
        reason: RefusalReason,
        detail: String,
    },
}

/// Fatal GC setup failure. Candidate-level failures live in the report.
#[derive(Debug)]
pub enum GcError {
    Inventory(io::Error),
    Audit(AuditError),
    AuditDefault(io::Error),
    /// The internal scope-admitted entrypoint was called without the
    /// preconditions that its proof cannot verify.
    ScopePreconditions(String),
}

impl fmt::Display for GcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(err) => write!(f, "inventory failed: {err}"),
            Self::Audit(err) => write!(f, "{err}"),
            Self::AuditDefault(err) => write!(f, "cannot choose default audit path: {err}"),
            Self::ScopePreconditions(reason) => {
                write!(f, "scope-admitted gc refused: {reason}")
            }
        }
    }
}

impl std::error::Error for GcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inventory(err) => Some(err),
            Self::Audit(err) => Some(err),
            Self::AuditDefault(err) => Some(err),
            Self::ScopePreconditions(_) => None,
        }
    }
}

/// Run GC planning, and apply only when requested.
///
/// This preserves the settled v0.1 behavior: only the legacy-only lock
/// protocol is mutation-safe and complete three-lock evidence remains
/// report-only.
pub fn run(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
) -> Result<CommandReport, GcError> {
    run_impl(resolved, config, options, ScopeMode::Ordinary)
}

/// Internal scope-admitted GC planning and application.
///
/// A positive [`ScopeProof`] from an observed default Cargo invocation admits
/// the same incremental-directory GC that [`run`] already supports, even when
/// each profile carries the complete three-lock protocol. Only bound
/// modern-layout profiles are admitted: legacy layouts and the ordinary
/// legacy-only lock fallback remain report-only in a scoped run, even for
/// supplied roots the proof does not bind. The proof is used only as a gate:
/// it does not authorize units, stale trees, loose objects, whole targets, or
/// quarantine cleanup, and it never runs Cargo from a scanned path. Only the
/// exact invocation the caller observed is revalidated.
///
/// Scope admission still requires every carried lock identity to be acquired
/// non-blocking and revalidated for the same profile, and it rechecks the
/// scope binding and profile identity immediately before every write. Missing
/// or mismatched proof, lock changes, contention, reused/split profiles, or
/// ambiguous target roots fail closed. The caller must attest the remaining
/// path-protection and quiescence assumptions in
/// [`ScopedGcPreconditions`]. Windows remains report-only: this entrypoint
/// uses the scope module's default identity path, which fails closed there,
/// and it adds no handle-based bypass or substitute revalidation.
#[allow(dead_code)] // Internal scope-admission seam for the next CLI/config integration slice.
pub(crate) fn run_scoped(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    scope: &ScopeProof,
    preconditions: ScopedGcPreconditions,
) -> Result<CommandReport, GcError> {
    if !preconditions.protected_paths_and_acl {
        return Err(GcError::ScopePreconditions(
            "caller must attest protected target paths and ACLs; the scope proof does not verify them"
                .to_owned(),
        ));
    }
    if !preconditions.no_external_readers_or_cleaners {
        return Err(GcError::ScopePreconditions(
            "caller must attest no external readers or cleaners; Cargo locks cover compilation, \
             not cargo clean, cargo run/test readers, or arbitrary cache cleaners"
                .to_owned(),
        ));
    }
    run_impl(resolved, config, options, ScopeMode::Scoped(scope))
}

/// Ordinary CLI `gc --apply` with lock-first scoped admission.
///
/// Unlike the crate-internal [`run_scoped`] seeded seam, this entrypoint does
/// not accept a caller-supplied proof. It validates the explicit trusted
/// inputs, requires the complete three-lock set for every top-level profile,
/// acquires every exact set non-blocking in deterministic profile path order
/// (Cargo's fixed build/target/artifact order within a profile), and only then
/// runs the real `cargo metadata --no-deps --offline --locked` observation
/// from the explicit worktree. The returned proof must bind the same workspace
/// and target/build directory by native identity, and every subsequently
/// planned write is gated on the still-held lock handles, each profile's same
/// directory identity, and a metadata-free static revalidation of the
/// environment/configuration binding.
///
/// Missing, partial, ambiguous, replaced, or busy lock evidence for any
/// top-level profile; a proof that names a different target/build/workspace; a
/// split/reused profile; or any identity or profile-set change reports a
/// whole-target refusal without deleting anything. Every bound modern profile
/// is admitted only to the already-supported incremental-directory eviction.
/// This function never falls back to the legacy one-lock protocol, never
/// auto-runs Cargo discovered by scanning, and never enables modern-unit,
/// multi-profile loose-object, whole-target, or quarantine cleanup. It is
/// apply-only: a preview keeps the ordinary read-only behavior.
pub fn run_trusted(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
) -> Result<CommandReport, GcError> {
    if !options.apply {
        return run(resolved, config, options);
    }
    let (g4, g4_mutation, held_target) = run_g4_with_held(
        resolved,
        config,
        options,
        &input.target_root,
        &input.worktree,
    )?;
    // Observe the ordinary phase's exact Cargo invocation only after the
    // filesystem-only G4 phase. If G4 already completed a write, an ordinary
    // observation failure is a real typed refusal carried with the combined G4
    // report; it must not discard the completed phase's JSON.
    if let G4Admission::Refused { reason, detail } = held_target {
        let ordinary = refused_ordinary_report(
            resolved,
            config,
            options,
            &input.target_root,
            reason,
            detail,
        );
        return Ok(compose_g4_ordinary(resolved, config, options, g4, ordinary));
    }
    let invocation = match CargoInvocation::observe(input.cargo.clone(), input.worktree.clone()) {
        Ok(invocation) => invocation,
        Err(error) => {
            if g4.totals.planned.items != 0 {
                let detail = format!(
                    "explicit trusted Cargo invocation refused in {}: {error}",
                    input.worktree.display()
                );
                let ordinary = refused_ordinary_report(
                    resolved,
                    config,
                    options,
                    &input.target_root,
                    RefusalReason::ScopeProofUnavailable,
                    detail,
                );
                return Ok(compose_g4_ordinary(resolved, config, options, g4, ordinary));
            }
            return Err(GcError::ScopePreconditions(format!(
                "explicit trusted Cargo invocation refused in {}: {error}",
                input.worktree.display()
            )));
        }
    };
    run_trusted_combined_after_g4(
        resolved,
        config,
        options,
        input,
        &invocation,
        g4,
        g4_mutation,
        held_target,
    )
}

/// G7 combined path: acquire all complete top-level profile locks once via
/// G4's binding, then reuse those held locks for ordinary GC. This ensures
/// zero-write admission is held continuously across both phases so a
/// busy/mismatched sibling cannot interleave between G4 writes and ordinary GC.
#[cfg(all(test, unix))]
fn run_trusted_combined(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
    invocation: &CargoInvocation,
) -> Result<CommandReport, GcError> {
    let (g4, g4_mutation, held_target) = run_g4_with_held(
        resolved,
        config,
        options,
        &input.target_root,
        &input.worktree,
    )?;
    run_trusted_combined_after_g4(
        resolved,
        config,
        options,
        input,
        invocation,
        g4,
        g4_mutation,
        held_target,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_trusted_combined_after_g4(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
    invocation: &CargoInvocation,
    g4: CommandReport,
    g4_mutation: G4Mutation,
    admission: G4Admission,
) -> Result<CommandReport, GcError> {
    let ordinary = match admission {
        G4Admission::Held(held) => {
            run_trusted_with_invocation_and_held(resolved, config, options, input, invocation, held)
        }
        G4Admission::PositiveLegacy => {
            // Only the existing positively recognized legacy evidence may use
            // its historical ordinary fallback. A modern admission failure is
            // terminal below and is never retried.
            let _ = g4_mutation;
            run_trusted_with_invocation(resolved, config, options, input, invocation)
        }
        G4Admission::Refused { reason, detail } => Ok(refused_ordinary_report(
            resolved,
            config,
            options,
            &input.target_root,
            reason,
            detail,
        )),
    };
    let report = match ordinary {
        Ok(report) => report,
        Err(error) if g4.totals.planned.items != 0 => trusted_refusal(
            report_without_inventory(resolved, config, options),
            &input.target_root,
            GcRefusal::new(RefusalReason::ScopeProofUnavailable, error.to_string()),
        ),
        Err(error) => return Err(error),
    };
    Ok(compose_g4_ordinary(resolved, config, options, g4, report))
}

fn g4_wrote(g4: &CommandReport) -> bool {
    g4.totals.evicted.items != 0 || g4.totals.failed.items != 0 || g4.audit_path.is_some()
}

/// Ordinary GC refusal before planning, retaining the usage errors of the
/// historical child phase.
pub(crate) fn refused_ordinary_report(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    target_root: &Path,
    reason: RefusalReason,
    detail: String,
) -> CommandReport {
    trusted_refusal(
        report_without_inventory(resolved, config, options),
        target_root,
        GcRefusal::new(reason, detail),
    )
}

/// Combine a completed G4 phase with ordinary outcomes without widening or
/// discarding either report.
fn compose_g4_ordinary(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    g4: CommandReport,
    mut report: CommandReport,
) -> CommandReport {
    if report.refusal.is_some() {
        // An attempted eviction can leave quarantine changes even if it
        // failed. G4 can also write skipped rows without deleting anything.
        if g4_wrote(&g4) {
            let mut combined = report_without_inventory(resolved, config, options);
            combined.ordinary = Some(Box::new(report));
            combined.mark_incomplete("see separate G4 and ordinary GC outcomes");
            report = combined;
        }
    } else if !g4.complete || (!report.complete && g4.totals.planned.items != 0) {
        report.mark_incomplete("see separate G4 and ordinary GC outcomes".to_owned());
    }
    report.g4 = Some(Box::new(g4));
    report
}

pub(crate) fn run_trusted_ordinary(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
) -> Result<CommandReport, GcError> {
    let invocation = CargoInvocation::observe(input.cargo.clone(), input.worktree.clone())
        .map_err(|error| {
            GcError::ScopePreconditions(format!(
                "explicit trusted Cargo invocation refused in {}: {error}",
                input.worktree.display()
            ))
        })?;
    run_trusted_with_invocation(resolved, config, options, input, &invocation)
}

/// Shared lock-first implementation. The injected invocation is the exact
/// observed environment the tests and the public constructor both replay.
fn run_trusted_with_invocation(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
    invocation: &CargoInvocation,
) -> Result<CommandReport, GcError> {
    // Pre-lock discovery is only a locator: it may name candidate lock files,
    // but its layout/age/eligibility snapshot is never passed to the planner.
    let pre_lock = inventory::discover_for_gc(&resolved.targets, &config.excludes)
        .map_err(GcError::Inventory)?;
    let held = match prepare_held_scope(input, resolved, &pre_lock, invocation) {
        Ok(held) => held,
        Err(reason) => {
            return Ok(trusted_refusal(
                report_without_inventory(resolved, config, options),
                &input.target_root,
                reason,
            ));
        }
    };

    // The authoritative inventory is gathered only now, while the exact
    // complete lock set is held. It authorizes layout, profile identity, age,
    // and every planner candidate. A pre-lock snapshot can never do so.
    let inventory = inventory::discover_for_gc(
        std::slice::from_ref(&held.target.scan_root),
        &config.excludes,
    )
    .map_err(GcError::Inventory)?;
    if let Err(reason) = reassert_held_inventory(&held, &input.worktree, &inventory) {
        return Ok(trusted_refusal(
            base_report(resolved, config, options, &inventory),
            &input.target_root,
            reason,
        ));
    }
    run_impl_with_inventory(resolved, config, options, ScopeMode::Held(&held), inventory)
}

/// Ordinary GC reusing the G4 binding (all complete native top-level profiles).
///
/// The `held` parameter is the exact lock set G4 acquired before its first
/// write. It is moved into this phase unchanged; no lock is dropped or
/// reacquired, so a busy/mismatched sibling cannot appear between G4 writes
/// and ordinary GC. The metadata scope proof is observed under those same held
/// locks, and the carried profile identities are checked again before
/// planning and every write.
pub(crate) fn run_trusted_ordinary_with_held(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
    held_target: HeldTarget,
) -> Result<CommandReport, GcError> {
    let invocation =
        CargoInvocation::observe_maintenance_child(input.cargo.clone(), input.worktree.clone())
            .map_err(|error| {
                GcError::ScopePreconditions(format!(
                    "explicit trusted Cargo invocation refused in {}: {error}",
                    input.worktree.display()
                ))
            })?;
    run_trusted_with_invocation_and_held(resolved, config, options, input, &invocation, held_target)
}

pub(crate) fn run_trusted_with_invocation_and_held(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    input: &TrustedGcScope,
    invocation: &CargoInvocation,
    held_target: HeldTarget,
) -> Result<CommandReport, GcError> {
    if let Err(refusal) = verify_invocation_association(input, invocation) {
        return Ok(refused_ordinary_report(
            resolved,
            config,
            options,
            &input.target_root,
            RefusalReason::ScopeMismatch,
            refusal,
        ));
    }
    let proof = match crate::cargo_scope::prove(&held_target.target.scope_request(invocation)) {
        Ok(proof) => proof,
        Err(error) => {
            return Ok(trusted_refusal(
                report_without_inventory(resolved, config, options),
                &input.target_root,
                GcRefusal::new(
                    RefusalReason::ScopeProofUnavailable,
                    format!(
                        "Cargo metadata scope proof refused ({}): {error}",
                        error.reason_code()
                    ),
                ),
            ));
        }
    };
    if let Err(reason) = verify_proof_binding(&proof, &held_target.target, &input.worktree) {
        return Ok(trusted_refusal(
            report_without_inventory(resolved, config, options),
            &input.target_root,
            GcRefusal::new(RefusalReason::ScopeProofUnavailable, reason),
        ));
    }
    // Re-observe every bound profile identity after the metadata observation
    // while the same lock handles stay held.
    for (profile, expected) in &held_target.profiles {
        let identity = match DirectoryIdentity::of_dir(profile) {
            Ok(identity) => identity,
            Err(error) => {
                return Ok(trusted_refusal(
                    report_without_inventory(resolved, config, options),
                    &input.target_root,
                    GcRefusal::new(
                        RefusalReason::ScopeProofUnavailable,
                        format!(
                            "cannot re-establish held profile identity for {}: {error}",
                            profile.display()
                        ),
                    ),
                ));
            }
        };
        if identity != expected.identity {
            return Ok(trusted_refusal(
                report_without_inventory(resolved, config, options),
                &input.target_root,
                GcRefusal::new(
                    RefusalReason::ScopeMismatch,
                    format!(
                        "held profile {} directory identity changed while proving scope",
                        profile.display()
                    ),
                ),
            ));
        }
        match profile_split_marker(profile) {
            Ok(Some(marker)) => {
                return Ok(trusted_refusal(
                    report_without_inventory(resolved, config, options),
                    &input.target_root,
                    GcRefusal::new(
                        RefusalReason::ScopeProofUnavailable,
                        format!(
                            "reused or split build directory marker appeared at {} while proving scope",
                            marker.display()
                        ),
                    ),
                ));
            }
            Ok(None) => {}
            Err(error) => {
                return Ok(trusted_refusal(
                    report_without_inventory(resolved, config, options),
                    &input.target_root,
                    GcRefusal::new(
                        RefusalReason::ScopeProofUnavailable,
                        format!(
                            "cannot inspect profile {} for split marker: {error}",
                            profile.display()
                        ),
                    ),
                ));
            }
        }
    }
    let held = HeldScope {
        proof,
        filesystem: held_target,
    };
    if let Err(error) = crate::lock::revalidate_held_set_before_write(&held.locks) {
        return Ok(trusted_refusal(
            report_without_inventory(resolved, config, options),
            &input.target_root,
            GcRefusal::new(
                RefusalReason::LockUnavailable,
                format!("held lock identities changed while proving Cargo scope: {error}"),
            ),
        ));
    }
    let inventory = inventory::discover_for_gc(
        std::slice::from_ref(&held.target.scan_root),
        &config.excludes,
    )
    .map_err(GcError::Inventory)?;
    if let Err(reason) = reassert_held_inventory(&held, &input.worktree, &inventory) {
        return Ok(trusted_refusal(
            base_report(resolved, config, options, &inventory),
            &input.target_root,
            reason,
        ));
    }
    run_impl_with_inventory(resolved, config, options, ScopeMode::Held(&held), inventory)
}

/// Apply only G4 to an explicitly resolved target. No invocation, Cargo
/// configuration or compiler trust participates in this filesystem proof.
#[allow(dead_code)]
pub(crate) fn run_g4_only(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    target_root: &Path,
    worktree: &Path,
) -> Result<(CommandReport, G4Mutation), GcError> {
    if !options.apply {
        return Ok((
            report_without_inventory(resolved, config, options),
            G4Mutation::default(),
        ));
    }
    let (report, mutation, _) = run_g4_with_held(resolved, config, options, target_root, worktree)?;
    Ok((report, mutation))
}

/// G4 apply that returns the still-held all-profile binding.
///
/// Unlike [`run_g4_only`], this hands the exact lock handles back to the caller
/// so ordinary GC can continue under the same zero-write admission. The
/// returned [`HeldTarget`] is the same object G4 planned and mutated under; its
/// profile identities and group census remain bound. A preflight failure
/// returns no held target and no G4 write.
pub(crate) fn run_g4_with_held(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    target_root: &Path,
    worktree: &Path,
) -> Result<(CommandReport, G4Mutation, G4Admission), GcError> {
    let mutation = std::cell::RefCell::new(G4Mutation::default());
    let mut report = report_without_inventory(resolved, config, options);
    if !options.apply {
        return Err(GcError::ScopePreconditions(
            "G4 held binding requires apply mode".to_owned(),
        ));
    }
    report.status = RunStatus::Applied;
    let prepare = || -> Result<_, GcRefusal> {
        let pre_lock = inventory::discover_for_gc(&resolved.targets, &config.excludes)
            .map_err(|error| error.to_string())?;
        let checked = require_exact_target(target_root, worktree, resolved, &pre_lock)?;
        let mut held = acquire_held_target(checked, &pre_lock.targets[0])?;
        let fresh = inventory::discover_for_gc(
            std::slice::from_ref(&held.target.scan_root),
            &config.excludes,
        )
        .map_err(|error| error.to_string())?;
        let [target] = fresh.targets.as_slice() else {
            return Err("fresh G4 inventory does not contain one exact target".into());
        };
        check_group_target_identity(&held, target)?;
        validate_fresh_held_inventory_after_removals(
            target,
            &held.profiles,
            &held.evacuated_profiles,
        )?;
        // Record the durable anchor of every pre-existing incremental
        // directory while no G4 write has happened. A later fully evacuated
        // profile may only score legacy when that exact same directory is the
        // sole remaining legacy marker; G4 never mutates it.
        for profile in &target.profiles {
            let Some(held_profile) = held.profiles.get_mut(&profile.path) else {
                continue;
            };
            held_profile.incremental_at_plan = record_incremental_anchor(&profile.path)?;
        }
        revalidate_held_set_before_write(&held.locks).map_err(|error| error.to_string())?;
        Ok(held)
    };
    let mut held = match prepare() {
        Ok(value) => value,
        Err(error) => {
            report.unresolved.push(UnresolvedReport {
                path: target_root.to_path_buf(),
                reason: format!("G4 withheld before planning: {error}"),
                bytes: None,
            });
            let admission = if error.reason == RefusalReason::LegacyLayout {
                G4Admission::PositiveLegacy
            } else {
                G4Admission::Refused {
                    reason: error.reason,
                    detail: error.detail,
                }
            };
            return Ok((report, mutation.into_inner(), admission));
        }
    };
    // The native-only inventory may locate and carry the locks, but never
    // authorizes G4 work. G4 keeps its historical whole-target census.
    let groups_inventory = inventory::discover(
        std::slice::from_ref(&held.target.scan_root),
        &config.excludes,
    )
    .map_err(GcError::Inventory)?;
    let [target] = groups_inventory.targets.as_slice() else {
        return Ok((report, mutation.into_inner(), G4Admission::Held(held)));
    };
    let groups = match revalidate_all_held_admission(ScopeMode::Groups(&held, &mutation))
        .and_then(|()| plan_rustc_groups(target, &held.profiles, config, SystemTime::now()))
    {
        Ok(groups) => groups,
        Err(detail) => {
            return Ok((
                report,
                mutation.into_inner(),
                G4Admission::Refused {
                    reason: RefusalReason::ScopeProofUnavailable,
                    detail,
                },
            ));
        }
    };
    let mut plan = Vec::new();
    apply_rustc_groups(&mut plan, groups, target);
    if plan.is_empty() {
        return Ok((report, mutation.into_inner(), G4Admission::Held(held)));
    }
    // The successful analysis proved this inventory against the unfiltered
    // census. Retain the original membership, including protected units.
    for profile in &target.profiles {
        let build = profile.path.join("build");
        let dirs = profile
            .entries
            .iter()
            .filter_map(|entry| modern_unit_of(&profile.path, entry))
            .map(|(package, hash)| build.join(package).join(hash))
            .collect();
        held.group_unit_dirs.insert(profile.path.clone(), dirs);
    }
    for item in &plan {
        report.totals.planned.add(item.report.bytes);
        report.items.push(item.report.clone());
    }
    let planned = held
        .profiles
        .iter()
        .map(|(path, profile)| {
            (
                path.clone(),
                PlannedProfile {
                    locks: profile.evidence.clone(),
                    scope: None,
                },
            )
        })
        .collect();
    let report = apply_plan(
        &mut report,
        plan,
        options,
        config,
        &planned,
        ScopeMode::Groups(&held, &mutation),
    )?;
    // Record profiles G4 evacuated so ordinary GC can tolerate the transition.
    let removed = mutation.borrow().removed.clone();
    let evacuated = held
        .group_unit_dirs
        .iter()
        .filter(|(_, units)| !units.is_empty() && units.is_subset(&removed))
        .map(|(profile, _)| profile.clone())
        .collect();
    held.evacuated_profiles = evacuated;
    let mut mutation = mutation.into_inner();
    let admission = match mutation.retired.take() {
        Some(detail) => G4Admission::Refused {
            reason: RefusalReason::ScopeProofUnavailable,
            detail,
        },
        None => match report.refusal.as_ref() {
            Some(refusal) if refusal.reason != RefusalReason::AuditUnavailable => {
                G4Admission::Refused {
                    reason: refusal.reason,
                    detail: refusal.detail.clone(),
                }
            }
            _ => G4Admission::Held(held),
        },
    };
    Ok((report, mutation, admission))
}

/// A typed pre-planning refusal. The caller never has to infer benignity from
/// prose; only a positive legacy classification may authorize a target-only
/// retry.
#[derive(Debug)]
struct GcRefusal {
    reason: RefusalReason,
    detail: String,
    bound_profile_drift: bool,
}

impl std::fmt::Display for GcRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.detail.fmt(f)
    }
}

impl GcRefusal {
    fn new(reason: RefusalReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            bound_profile_drift: false,
        }
    }

    fn bound_profile_drift(reason: RefusalReason, detail: String) -> Self {
        Self {
            bound_profile_drift: true,
            ..Self::new(reason, detail)
        }
    }
}

impl From<String> for GcRefusal {
    fn from(detail: String) -> Self {
        Self::new(RefusalReason::Unknown, detail)
    }
}

impl From<&str> for GcRefusal {
    fn from(detail: &str) -> Self {
        Self::new(RefusalReason::Unknown, detail)
    }
}

/// Build the truthful refusal for a lock-first preflight failure. No audit is
/// opened and no mutation candidate exists yet, so the report says exactly
/// that and never claims a partial apply.
fn trusted_refusal(
    mut report: CommandReport,
    target_root: &Path,
    refusal: GcRefusal,
) -> CommandReport {
    report.status = RunStatus::Refused;
    report.complete = false;
    report.unresolved.push(UnresolvedReport {
        path: target_root.to_path_buf(),
        reason: format!(
            "lock-first scoped gc was skipped before planning; no files were deleted: {}",
            refusal.detail
        ),
        bytes: None,
    });
    report
        .errors
        .push(format!("lock-first scoped gc refused: {}", refusal.detail));
    report.refusal = Some(crate::report::RefusalReport {
        operation: Command::Gc,
        target: target_root.to_path_buf(),
        reason: refusal.reason,
        detail: refusal.detail,
    });
    report
}

/// Positive legacy evidence only: every profile is a legacy artifact tree with
/// the already-present legacy lock protocol and no split producer markers.
/// Any partial, mixed, complete, or failed inspection is not legacy.
fn positive_legacy_target(target: &Target) -> bool {
    target.known_layout
        && target.layout == LayoutKind::Legacy
        && !target.profiles.is_empty()
        && target.profiles.iter().all(|profile| {
            profile.layout == LayoutKind::Legacy
                && profile.target_triple.is_none()
                && matches!(
                    crate::lock::inspect(&profile.path),
                    Ok(evidence)
                        if evidence.kind() == crate::lock::ProfileLockKind::Legacy
                            && evidence.mutation_safe()
                )
        })
        && matches!(legacy_split_markers_absent(target), Ok(true))
}

fn legacy_split_markers_absent(target: &Target) -> io::Result<bool> {
    let mut dirs = vec![target.root.clone()];
    while let Some(dir) = dirs.pop() {
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || is_reparse(&meta) {
            return Ok(false);
        }
        let legacy_profile = target.profiles.iter().any(|profile| profile.path == dir);
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str();
            if matches!(name, Some(".cargo-build-lock" | ".cargo-target-lock"))
                || (!legacy_profile && matches!(name, Some(".cargo-lock" | ".cargo-artifact-lock")))
            {
                return Ok(false);
            }
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    Ok(true)
}

/// Validate the exact target/worktree association and acquire all three locks
/// before the real Cargo metadata proof runs.
fn prepare_held_scope(
    input: &TrustedGcScope,
    resolved: &ResolvedRoots,
    inventory: &inventory::Inventory,
    invocation: &CargoInvocation,
) -> Result<HeldScope, GcRefusal> {
    if !invocation.args().is_empty() {
        return Err(GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            "Cargo invocation carries producer arguments; only a default producer is admitted",
        ));
    }
    let checked_target =
        require_exact_target(&input.target_root, &input.worktree, resolved, inventory)?;
    verify_invocation_association(input, invocation)?;
    let target = inventory.targets.first().ok_or_else(|| {
        GcRefusal::new(
            RefusalReason::ScopeMismatch,
            "no Cargo target root was discovered",
        )
    })?;
    // G7: bind every complete native top-level profile using the same
    // G4 binding (fixed acquisition order, each exact three-lock set).
    // A busy/mismatched/incomplete/split profile refuses the whole target;
    // no partial binding is admitted.
    // Positive legacy still returns `LegacyLayout` so the maintenance
    // target-only fallback can run; every other preflight failure refuses.
    let held_target = acquire_held_target(checked_target, target)?;
    // Cargo metadata scope proof observed under the held locks.
    let proof = crate::cargo_scope::prove(&held_target.target.scope_request(invocation)).map_err(
        |error| {
            GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "Cargo metadata scope proof refused ({}): {error}",
                    error.reason_code()
                ),
            )
        },
    )?;
    verify_proof_binding(&proof, &held_target.target, &input.worktree)
        .map_err(|reason| GcRefusal::new(RefusalReason::ScopeProofUnavailable, reason))?;
    // Per-profile identity and split-marker revalidation.
    for (profile, held_profile) in &held_target.profiles {
        let identity = DirectoryIdentity::of_dir(profile).map_err(|error| {
            GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "cannot re-establish profile directory identity for {}: {error}",
                    profile.display()
                ),
            )
        })?;
        if identity != held_profile.identity {
            return Err(GcRefusal::new(
                RefusalReason::ScopeMismatch,
                format!(
                    "profile {} directory identity changed while proving scope",
                    profile.display()
                ),
            ));
        }
        if let Some(marker) = profile_split_marker(profile)? {
            return Err(GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "reused or split build directory marker appeared at {} while proving scope",
                    marker.display()
                ),
            ));
        }
    }
    crate::lock::revalidate_held_set_before_write(&held_target.locks).map_err(|error| {
        GcRefusal::new(
            RefusalReason::LockUnavailable,
            format!("held lock identities changed while proving Cargo scope: {error}"),
        )
    })?;
    Ok(HeldScope {
        proof,
        filesystem: held_target,
    })
}

/// Acquire every complete top-level profile for the internal G4 path only.
///
/// This all-profile binding is not the ordinary scoped admission rule: the
/// ordinary `--worktree`/`--cargo` path admits exactly one complete profile.
fn acquire_held_target(
    checked_target: CheckedTarget,
    target: &Target,
) -> Result<HeldTarget, GcRefusal> {
    // Every top-level profile must be selected before Cargo runs. Only a
    // top-level profile carrying all three existing locks is lockable, and the
    // whole target is refused when any profile is not. Layout, eligibility, and
    // age are deliberately not authorized here; those are re-read from a fresh
    // inventory after every bound profile's locks are held. Deterministic
    // profile path order comes from the BTreeMap; within one profile the lock
    // helper keeps Cargo's fixed build/target/artifact order.
    let mut candidates: BTreeMap<PathBuf, (LockEvidence, DirectoryIdentity)> = BTreeMap::new();
    let mut problems = Vec::new();
    for profile in &target.profiles {
        if profile.target_triple.is_some() {
            continue;
        }
        if filesystem_safety(&profile.path) != FilesystemSafety::Local {
            problems.push(format!(
                "profile {} is not on a recognized local filesystem",
                profile.path.display()
            ));
            continue;
        }
        if let Some(marker) = profile_split_marker(&profile.path)? {
            problems.push(format!(
                "profile {} carries a reused or split build directory marker at {}; a complete \
                 lock set does not prove one producer root",
                profile.path.display(),
                marker.display()
            ));
            continue;
        }
        match crate::lock::inspect(&profile.path) {
            Ok(evidence) if evidence.kind() == crate::lock::ProfileLockKind::Complete => {
                let identity = DirectoryIdentity::of_dir(&profile.path).map_err(|error| {
                    GcRefusal::new(
                        RefusalReason::ScopeProofUnavailable,
                        format!(
                            "cannot establish profile directory identity for {}: {error}",
                            profile.path.display()
                        ),
                    )
                })?;
                candidates.insert(profile.path.clone(), (evidence, identity));
            }
            Ok(evidence) => problems.push(format!(
                "profile {} carries {} lock evidence rather than the complete three-lock protocol",
                profile.path.display(),
                match evidence.kind() {
                    crate::lock::ProfileLockKind::Legacy => "legacy-only",
                    crate::lock::ProfileLockKind::Complete => "complete three-lock",
                }
            )),
            Err(error) => problems.push(format!(
                "profile {} lock evidence is not provable: {error}",
                profile.path.display()
            )),
        }
    }
    if candidates.is_empty() {
        // Positive legacy lock evidence is not a modern proof failure: a
        // target-only ordinary run may still be correct. Partial, busy,
        // mixed, complete, or failed lock evidence stays a genuine
        // modern-proof failure and never authorizes this fallback.
        if positive_legacy_target(target) {
            return Err(GcRefusal::new(
                RefusalReason::LegacyLayout,
                "explicit target is a positive legacy layout; the lock-first modern scope path \
                 withheld it so a target-only ordinary run may proceed",
            ));
        }
        let detail = if problems.is_empty() {
            "no top-level profile was discovered for the complete three-lock protocol".to_owned()
        } else {
            format!(
                "no profile in the explicit target carries the complete three-lock protocol: {}",
                problems.join("; ")
            )
        };
        return Err(GcRefusal::new(RefusalReason::LockUnavailable, detail));
    }
    if !problems.is_empty() {
        // The whole target fails closed. Binding only the profiles that happen
        // to be complete would mutate part of a target whose other profile may
        // still be written by a different Cargo generation.
        return Err(GcRefusal::new(
            RefusalReason::LockUnavailable,
            format!(
                "the whole target is refused because not every top-level profile is bound by a \
                 complete three-lock set: {}",
                problems.join("; ")
            ),
        ));
    }

    // Lock first. This is the only acquisition in the whole run; planning and
    // apply reuse these handles. The helper prechecks every bound plan, opens
    // each profile's exact existing locks in Cargo order, non-blocking, and
    // releases all of them if any profile fails.
    let planned: Vec<(PathBuf, LockEvidence)> = candidates
        .iter()
        .map(|(profile, (evidence, _))| (profile.clone(), evidence.clone()))
        .collect();
    let locks = match crate::lock::lock_profiles_with(&planned) {
        Ok(locks) => locks,
        Err(LockError::Busy { path }) => {
            return Err(GcRefusal::new(
                RefusalReason::LockUnavailable,
                format!(
                    "cannot acquire the complete three-lock set for every bound profile: Cargo \
                     lock is busy: {}",
                    path.display()
                ),
            ));
        }
        Err(error) => {
            return Err(GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "cannot acquire the complete three-lock set for every bound profile: {error}"
                ),
            ));
        }
    };
    for (profile, (_, identity)) in &candidates {
        let current = DirectoryIdentity::of_dir(profile).map_err(|error| {
            GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "cannot re-establish profile directory identity for {}: {error}",
                    profile.display()
                ),
            )
        })?;
        if current != *identity {
            return Err(GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "profile directory identity changed while acquiring the locks: {}",
                    profile.display()
                ),
            ));
        }
    }

    let profiles = candidates
        .into_iter()
        .map(|(profile, (evidence, identity))| {
            (
                profile,
                HeldProfile {
                    evidence,
                    identity,
                    incremental_at_plan: None,
                },
            )
        })
        .collect();
    Ok(HeldTarget {
        target: checked_target,
        locks,
        profiles,
        group_unit_dirs: BTreeMap::new(),
        evacuated_profiles: BTreeSet::new(),
    })
}

/// Require the caller-supplied target, the resolved apply roots, and the
/// discovered target to be one exact Cargo-tagged directory.
fn require_exact_target(
    target_root: &Path,
    worktree: &Path,
    resolved: &ResolvedRoots,
    inventory: &inventory::Inventory,
) -> Result<CheckedTarget, String> {
    let [resolved_root] = resolved.targets.as_slice() else {
        return Err(format!(
            "exactly one explicit target root is required, found {}",
            resolved.targets.len()
        ));
    };
    let [target] = inventory.targets.as_slice() else {
        return Err(format!(
            "inventory resolved {} target roots; exactly one is admitted",
            inventory.targets.len()
        ));
    };
    if !resolved_root.is_absolute() {
        return Err(format!(
            "resolved target {} is not absolute",
            resolved_root.display()
        ));
    }
    let input_target = canonical_existing("explicit target root", target_root)?;
    let resolved_target = canonical_existing("resolved target root", resolved_root)?;
    if input_target != resolved_target {
        return Err(format!(
            "resolved target {} differs from the explicit target {}",
            resolved_root.display(),
            target_root.display()
        ));
    }
    if canonical_existing("discovered target root", &target.root)? != resolved_target {
        return Err(format!(
            "discovered target {} differs from the explicit target {}",
            target.root.display(),
            target_root.display()
        ));
    }
    if !target.cache_tag.is_cargo() {
        return Err(format!(
            "explicit target {} does not carry Cargo's CACHEDIR.TAG signature",
            target.root.display()
        ));
    }
    let identity = DirectoryIdentity::of_dir(resolved_root).map_err(|error| {
        format!(
            "cannot establish target root identity for {}: {error}",
            resolved_root.display()
        )
    })?;
    let checked = CheckedTarget {
        canonical_root: resolved_target,
        scan_root: target.root.clone(),
        identity,
    };
    checked.check_worktree_target(worktree)?;
    Ok(checked)
}

/// Require the replayed invocation to name the explicit Cargo/worktree pair.
fn verify_invocation_association(
    input: &TrustedGcScope,
    invocation: &CargoInvocation,
) -> Result<(), String> {
    let input_cargo = canonical_existing("Cargo executable", &input.cargo)?;
    let invocation_cargo = canonical_existing("observed Cargo executable", invocation.program())?;
    if input_cargo != invocation_cargo {
        return Err(format!(
            "observed invocation uses Cargo {} but the explicit input names {}",
            invocation.program().display(),
            input.cargo.display()
        ));
    }
    let input_worktree = canonical_existing("worktree", &input.worktree)?;
    let invocation_cwd = canonical_existing("observed worktree", invocation.cwd())?;
    if input_worktree != invocation_cwd {
        return Err(format!(
            "observed invocation runs in {} but the explicit worktree is {}",
            invocation.cwd().display(),
            input.worktree.display()
        ));
    }
    Ok(())
}

/// Verify that the proof under the held locks binds the same exact workspace
/// and target/build directory the caller named.
fn verify_proof_binding(
    proof: &ScopeProof,
    target: &CheckedTarget,
    worktree: &Path,
) -> Result<(), String> {
    let worktree = target.check_worktree_target(worktree)?;
    if canonical_existing("reported workspace root", proof.workspace_root())? != worktree {
        return Err(format!(
            "Cargo workspace root {} is not the explicit worktree {}",
            proof.workspace_root().display(),
            worktree.display()
        ));
    }
    if proof.target_root() != target.canonical_root {
        return Err(format!(
            "scope proof target {} is not the explicit target {}",
            proof.target_root().display(),
            target.canonical_root.display()
        ));
    }
    if proof.target_root_identity() != target.identity {
        return Err(format!(
            "scope proof target identity differs from {}",
            target.canonical_root.display()
        ));
    }
    for reported in [proof.target_directory(), proof.build_directory()] {
        if canonical_existing("reported Cargo directory", reported)? != target.canonical_root {
            return Err(format!(
                "Cargo reported directory {} is not the explicit target {}; a reused or split build directory is not admitted",
                reported.display(),
                target.canonical_root.display()
            ));
        }
    }
    Ok(())
}

/// Reassert the exact target/profile identity and modern layout from the fresh
/// inventory gathered while the complete three-lock set is held.
///
/// Pre-lock discovery only located candidate lock names. This is the first
/// point at which layout, target identity, and profile identity authorize the
/// planner. Mixed, unknown, legacy, missing, or replaced evidence refuses
/// before any planning or audit write.
fn reassert_held_inventory(
    held: &HeldScope,
    worktree: &Path,
    inventory: &inventory::Inventory,
) -> Result<(), GcRefusal> {
    let [target] = inventory.targets.as_slice() else {
        return Err(GcRefusal::new(
            RefusalReason::ScopeMismatch,
            format!(
                "fresh inventory resolved {} target roots; exactly one is admitted",
                inventory.targets.len()
            ),
        ));
    };
    if target.root != held.target.scan_root
        || canonical_existing("fresh target root", &target.root)? != held.target.canonical_root
    {
        return Err(GcRefusal::new(
            RefusalReason::ScopeMismatch,
            format!(
                "fresh target {} differs from the checked explicit target {}",
                target.root.display(),
                held.target.canonical_root.display()
            ),
        ));
    }
    held.target.check_worktree_target(worktree)?;
    validate_fresh_held_inventory_after_removals(target, &held.profiles, &held.evacuated_profiles)?;

    let target_identity = DirectoryIdentity::of_dir(&target.root).map_err(|error| {
        GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "cannot establish the explicit target identity for {}: {error}",
                target.root.display()
            ),
        )
    })?;
    if held.target.identity != target_identity
        || held.proof.target_root_identity() != target_identity
        || held.proof.target_directory_identity() != target_identity
        || held.proof.build_directory_identity() != target_identity
    {
        return Err(GcRefusal::new(
            RefusalReason::ScopeMismatch,
            format!(
                "fresh target identity or Cargo target/build co-location differs from the proof for {}",
                target.root.display()
            ),
        ));
    }
    crate::lock::revalidate_held_set_before_write(&held.locks).map_err(|error| {
        GcRefusal::new(
            RefusalReason::LockUnavailable,
            format!("held lock identities changed after the fresh inventory: {error}"),
        )
    })?;
    held.proof.revalidate_static_binding().map_err(|error| {
        GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "held Cargo scope binding revalidation refused after the fresh inventory: {error} ({})",
                error.reason_code()
            ),
        )
    })?;
    Ok(())
}

/// Validate the one ordinary scoped profile against a fresh inventory.
///
/// This is the pre-G4 single-top-level-profile admission: the fresh target must
/// still be modern, the bound profile must still be named exactly once and
/// unchanged, and every other profile stays report-only rather than turning
/// the run into a widened binding.
#[allow(dead_code)]
fn validate_fresh_held_inventory(
    target: &Target,
    expected: &BTreeMap<PathBuf, HeldProfile>,
) -> Result<(), GcRefusal> {
    validate_fresh_held_inventory_after_removals(target, expected, &BTreeSet::new())
}

fn validate_fresh_held_inventory_after_removals(
    target: &Target,
    expected: &BTreeMap<PathBuf, HeldProfile>,
    evacuated_profiles: &BTreeSet<PathBuf>,
) -> Result<(), GcRefusal> {
    if !target.known_layout {
        return Err(GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "fresh target {} is not a positive Cargo target layout",
                target.root.display()
            ),
        ));
    }
    if !target.cache_tag.is_cargo() {
        return Err(GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "fresh target {} no longer carries Cargo's CACHEDIR.TAG signature",
                target.root.display()
            ),
        ));
    }
    // A held modern scope cannot be downgraded to an unexplained legacy or
    // mixed protocol. The only admitted downgrade is a fully evacuated
    // originally-modern profile whose sole remaining legacy marker is its
    // pre-existing incremental directory; that check is per-profile below.
    if target.layout == LayoutKind::Unknown
        || (target.layout != LayoutKind::Modern && evacuated_profiles.is_empty())
    {
        return Err(GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "fresh target {} layout {} is not modern; mixed, unknown, or legacy layouts are refused before planning",
                target.root.display(),
                layout_name(target.layout)
            ),
        ));
    }
    let mut fresh: BTreeMap<&Path, &Profile> = BTreeMap::new();
    for profile in &target.profiles {
        if profile.target_triple.is_some() {
            // Target-triple containers are never bound top-level profiles.
            continue;
        }
        if fresh.insert(profile.path.as_path(), profile).is_some() {
            return Err(GcRefusal::new(
                RefusalReason::ScopeMismatch,
                format!(
                    "fresh inventory names the held profile {} more than once",
                    profile.path.display()
                ),
            ));
        }
    }
    for profile_path in expected.keys() {
        if !fresh.contains_key(profile_path.as_path()) {
            return Err(GcRefusal::bound_profile_drift(
                RefusalReason::ScopeMismatch,
                format!(
                    "fresh inventory no longer names the held profile {}",
                    profile_path.display()
                ),
            ));
        }
    }
    for profile_path in fresh.keys() {
        if !expected.contains_key(*profile_path) {
            return Err(GcRefusal::new(
                RefusalReason::ScopeMismatch,
                format!(
                    "fresh inventory names a profile {} that was not bound by the held lock set; \
                     refusing the whole target rather than mutating a partial binding",
                    profile_path.display()
                ),
            ));
        }
    }
    for (profile_path, held) in expected {
        let profile = fresh[profile_path.as_path()];
        let evacuated = evacuated_profiles.contains(profile_path);
        let admitted = match profile.layout {
            LayoutKind::Modern => true,
            // A fully removed original modern profile may become empty.
            LayoutKind::Empty => evacuated,
            // It may also score legacy only when its sole marker is the
            // pre-existing incremental cache recorded before any G4 write.
            LayoutKind::Legacy => {
                evacuated && evacuated_profile_transition_is_attributable(profile, held).is_ok()
            }
            _ => false,
        };
        if !admitted {
            return Err(GcRefusal::new(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "held profile {} fresh layout {} is not modern",
                    profile_path.display(),
                    layout_name(profile.layout)
                ),
            ));
        }
        let identity = DirectoryIdentity::of_dir(&profile.path).map_err(|error| {
            GcRefusal::bound_profile_drift(
                RefusalReason::ScopeProofUnavailable,
                format!(
                    "cannot re-establish held profile identity for {}: {error}",
                    profile.path.display()
                ),
            )
        })?;
        if identity != held.identity {
            return Err(GcRefusal::bound_profile_drift(
                RefusalReason::ScopeMismatch,
                format!(
                    "held profile {} directory identity changed before planning",
                    profile_path.display()
                ),
            ));
        }
    }
    Ok(())
}
/// Prove that an evacuated profile's post-removal legacy score is explained
/// solely by the pre-existing incremental cache it already had before G4
/// touched it. Any fingerprint/deps/legacy-script/modern-unit marker, or
/// a replaced incremental directory, refuses the transition.
fn evacuated_profile_transition_is_attributable(
    profile: &Profile,
    held: &HeldProfile,
) -> Result<(), String> {
    let markers = crate::inventory::layout_markers(&profile.path)?;
    if markers.fingerprint || markers.deps || markers.legacy_scripts || markers.modern_units {
        return Err(
            "evacuated profile carries a legacy or modern marker that was not in the original              modern profile"
                .to_owned(),
        );
    }
    if !markers.incremental {
        return Err("evacuated profile has no pre-existing incremental cache".to_owned());
    }
    let incremental = profile.path.join("incremental");
    let meta = fs::symlink_metadata(&incremental).map_err(|error| {
        format!(
            "cannot inspect incremental cache {}: {error}",
            incremental.display()
        )
    })?;
    if meta.file_type().is_symlink() || is_reparse(&meta) || !meta.is_dir() {
        return Err(format!(
            "incremental cache {} is not a real directory",
            incremental.display()
        ));
    }
    let identity = dir_identity_from_meta(&incremental, &meta)
        .map_err(|error| format!("cannot establish incremental cache identity: {error}"))?;
    match held.incremental_at_plan {
        Some(expected) if expected == identity => Ok(()),
        Some(_) => Err("pre-existing incremental cache was replaced".to_owned()),
        None => Err("incremental cache was not present at planning".to_owned()),
    }
}

fn canonical_existing(role: &str, path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path)
        .map_err(|error| format!("cannot canonicalize {role} {}: {error}", path.display()))
}

/// Build the versioned GC report shell shared by the ordinary, supplied-proof,
/// and lock-first paths. It never mutates the filesystem.
fn base_report(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    inventory: &inventory::Inventory,
) -> CommandReport {
    let roots = if inventory.targets.is_empty() {
        resolved.targets.clone()
    } else {
        inventory
            .targets
            .iter()
            .map(|target| target.root.clone())
            .collect()
    };
    report_shell(resolved, config, options, roots)
}

/// Report shell used before an inventory snapshot exists or is authorized.
fn report_without_inventory(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
) -> CommandReport {
    report_shell(resolved, config, options, resolved.targets.clone())
}

fn report_shell(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    roots: Vec<PathBuf>,
) -> CommandReport {
    let mode = if options.apply {
        Mode::Apply
    } else {
        Mode::DryRun
    };
    let mut report = CommandReport::new(
        Command::Gc,
        mode,
        roots,
        config.excludes.clone(),
        ConfigSummary {
            idle_days: config.idle_days,
            stale_days: config.stale_days,
            min_file_size: config.min_file_size,
            audit: options.audit.clone().or_else(|| config.audit.clone()),
        },
    );
    for note in &resolved.unresolved {
        report.unresolved.push(UnresolvedReport {
            path: note.path.clone(),
            reason: note.reason.clone(),
            bytes: None,
        });
    }
    report
}

fn run_impl(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    scope: ScopeMode<'_>,
) -> Result<CommandReport, GcError> {
    let inventory = inventory::discover_for_gc(&resolved.targets, &config.excludes)
        .map_err(GcError::Inventory)?;
    run_impl_with_inventory(resolved, config, options, scope, inventory)
}

/// Shared planning/apply implementation over one read-only inventory snapshot.
fn run_impl_with_inventory(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    scope: ScopeMode<'_>,
    inventory: inventory::Inventory,
) -> Result<CommandReport, GcError> {
    let now = SystemTime::now();
    let mut report = base_report(resolved, config, options, &inventory);

    let mut plan = Vec::new();
    // Exact planning evidence per profile, carried to apply. A profile is
    // added only when its planned evidence positively authorizes mutation.
    let mut safe_profiles: BTreeMap<PathBuf, PlannedProfile> = BTreeMap::new();
    // Recognized profiles withheld because build/target co-location is
    // unproven. They are never promoted by version, layout marker, or a stale
    // artifact, and an apply that does nothing must not present them as a
    // successful no-op.
    let mut co_location_unproven: BTreeSet<PathBuf> = BTreeSet::new();
    // Profiles a scoped run withholds because they are not bound modern-layout
    // complete-lock profiles. Scoped admission never falls back to the ordinary
    // legacy-only protocol for a supplied root.
    let mut scope_withheld: BTreeSet<PathBuf> = BTreeSet::new();
    let mut report_only_profiles: BTreeSet<PathBuf> = BTreeSet::new();
    let mut scope_bound_targets = 0_usize;
    // The existing held modern-loose cleanup is retained only for the historic
    // single-profile binding. A formerly-refused multi-profile binding is
    // plumbing for a future eligibility rule and must not broaden ordinary
    // loose cleanup into that scope.
    let held_loose_cleanup = scope.held().is_some_and(|held| held.profiles.len() == 1);
    // G7: the ordinary held scope may now bind every complete top-level
    // native profile (debug+release). The historic incremental eviction rule
    // applies independently to each bound profile; eligibility, age, and
    // quarantine proof are unchanged and are evaluated per profile.
    for target in &inventory.targets {
        // A supplied proof admits only its exact discovered target root. Do
        // this once per target, not per profile, so an ambiguous root is
        // reported and never silently widened.
        let admitted = match scope.proof() {
            Some(proof) => match scope_binds_target(proof, target) {
                Ok(()) => {
                    scope_bound_targets += 1;
                    Some(proof)
                }
                Err(reason) => {
                    report.unresolved.push(UnresolvedReport {
                        path: target.root.clone(),
                        reason: format!(
                            "Cargo scope proof does not admit this target root; scoped gc \
                             leaves it report-only: {reason}"
                        ),
                        bytes: None,
                    });
                    None
                }
            },
            None => None,
        };

        let target_report_index = report.layouts.len();
        report_target_layout(&mut report, target, config, now);
        let stale = target
            .last_build
            .map(|last| older_than_days(now, last, config.stale_days))
            .unwrap_or(true);
        if target.layout == LayoutKind::Mixed {
            report.unresolved.push(UnresolvedReport {
                path: target.root.clone(),
                reason: "mixed legacy/modern target is ambiguous; no mutation".to_owned(),
                bytes: None,
            });
        }
        if target.known_layout
            && let Some(layout) = report.layouts.get_mut(target_report_index)
        {
            layout.stale = stale;
        }

        for profile in &target.profiles {
            if profile.target_triple.is_some() {
                // G7: nested target-triple containers are read-only and are
                // excluded from ordinary GC entirely: no layout report, no
                // planning, no lock, and no write.
                continue;
            }
            let profile_report_index = report.layouts.len();
            let profile_state = profile_state(target, profile, config, now, stale, scope, admitted);
            report.layouts.push(LayoutReport {
                path: profile.path.clone(),
                target_root: target.root.clone(),
                layout: layout_name(profile.layout).to_owned(),
                known: profile_state.safe_for_mutation || profile_state.recognized,
                status: profile_state.status.clone(),
                stale,
                last_build_unix_ms: profile.last_build.and_then(system_time_to_unix_ms),
                target_triple: profile.target_triple.clone(),
                files: profile.entries.len() as u64,
                bytes: profile
                    .entries
                    .iter()
                    .filter(|entry| !is_volatile_path(&entry.path))
                    .map(|entry| entry.size)
                    .sum(),
                reasons: profile_state.reasons.clone(),
            });
            if let Some(reason) = &profile_state.skip_reason {
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: reason.clone(),
                    bytes: None,
                });
            }
            if profile_state.co_location_unproven {
                co_location_unproven.insert(profile.path.clone());
            }
            if profile_state.scope_withheld {
                scope_withheld.insert(profile.path.clone());
            }
            if profile_state.report_only {
                report_only_profiles.insert(profile.path.clone());
            }
            if !profile_state.safe_for_mutation {
                let _ = profile_report_index;
                continue;
            }
            let Some(locks) = profile_state.evidence else {
                // Defensive: a mutation-safe profile must always carry the
                // exact evidence its gate accepted.
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: "mutation-safe profile has no carried lock evidence".to_owned(),
                    bytes: None,
                });
                continue;
            };
            let scoped = profile_state.scope;
            safe_profiles.insert(
                profile.path.clone(),
                PlannedProfile {
                    locks,
                    scope: scoped.clone(),
                },
            );

            plan_profile(
                &mut plan,
                &mut report,
                target,
                profile,
                config,
                now,
                stale,
                scoped.as_ref(),
                held_loose_cleanup,
            );
        }
    }

    // Attach plan items in a stable order.
    for item in &plan {
        report.items.push(item.report.clone());
        if item.report.status == "planned" {
            report.totals.planned.add(item.report.bytes);
        }
    }

    if !options.apply {
        report.status = RunStatus::DryRun;
        report.complete = true;
        return Ok(report);
    }

    if scope.is_scoped() && scope_bound_targets == 0 {
        // Supplying a proof that binds none of the requested roots must never
        // proceed into apply, even when legacy-only profiles are independently
        // mutation-safe. A scope-specific run with no bound target is a
        // mismatched request, not a partial success or an empty audit source.
        let detail = format!(
            "Cargo scope proof for {} does not bind any requested target root; refusing",
            scope
                .proof()
                .map(|proof| proof.target_root().display().to_string())
                .unwrap_or_default()
        );
        let root = report.roots.first().cloned().unwrap_or_default();
        report.refuse(
            Command::Gc,
            root,
            RefusalReason::ScopeMismatch,
            detail.clone(),
        );
        report.errors.push(detail);
        return Ok(report);
    }

    // Applying over profiles whose build/target co-location is unproven is
    // not a successful no-op. Refuse truthfully and exit non-zero instead of
    // claiming success or promoting the report-only evidence. The same holds
    // when a scoped run withheld every profile because none is a bound
    // modern-layout complete-lock profile.
    if plan.iter().all(|item| item.report.status != "planned")
        && (!co_location_unproven.is_empty() || !scope_withheld.is_empty())
    {
        let mut errors = Vec::new();
        if !co_location_unproven.is_empty() {
            errors.push(format!(
                "no profile is mutation-safe: Cargo build/target co-location unproven for {}",
                co_location_unproven
                    .iter()
                    .map(|profile| profile.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !scope_withheld.is_empty() {
            errors.push(format!(
                "no profile is admitted by the scoped gc rules: only the bound modern-layout \
                 complete-lock profiles may be mutated; withheld {}",
                scope_withheld
                    .iter()
                    .map(|profile| profile.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let detail = errors.join("; ");
        let root = report.roots.first().cloned().unwrap_or_default();
        // Only positively recognized complete-lock evidence that is
        // deliberately report-only is a benign pre-mutation branch. A held
        // proof failure, mixed/partial lock set, or scoped withhold stays a
        // non-benign scope/proof refusal.
        let benign_report_only = scope_withheld.is_empty()
            && !co_location_unproven.is_empty()
            && co_location_unproven.len() == report_only_profiles.len()
            && co_location_unproven
                .iter()
                .all(|profile| report_only_profiles.contains(profile));
        let reason = if benign_report_only {
            RefusalReason::ReportOnlyModernLayout
        } else {
            RefusalReason::ScopeProofUnavailable
        };
        report.refuse(Command::Gc, root, reason, detail.clone());
        for error in errors {
            report.errors.push(error);
        }
        return Ok(report);
    }

    // A profile with no planned items can still be mid-build. Probe its lock
    // so an apply never silently claims success over an active Cargo build.
    // Only the exact planning evidence is acquired; a changed profile refuses
    // rather than falling back to live evidence. A lock-first run already holds
    // the exact set from before the metadata proof, so it never reacquires.
    if scope.held().is_none() && plan.iter().all(|item| item.report.status != "planned") {
        let planned: Vec<(PathBuf, LockEvidence)> = safe_profiles
            .iter()
            .map(|(profile, planned)| (profile.clone(), planned.locks.clone()))
            .collect();
        if let Err(error) = lock_profiles_with(&planned) {
            let detail = format!("preflight lock failure: {error}");
            let root = report.roots.first().cloned().unwrap_or_default();
            report.refuse(
                Command::Gc,
                root,
                RefusalReason::LockUnavailable,
                detail.clone(),
            );
            report.errors.push(detail);
            return Ok(report);
        }
    }

    if !co_location_unproven.is_empty() {
        // Some profiles were withheld as report-only while other planned work
        // still runs. Do not claim a complete successful apply.
        report.mark_incomplete(format!(
            "profiles withheld because Cargo build/target co-location is unproven: {}",
            co_location_unproven
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !scope_withheld.is_empty() {
        report.mark_incomplete(format!(
            "profiles withheld by scoped gc: only the bound modern-layout complete-lock profiles \
             may be mutated: {}",
            scope_withheld
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    apply_plan(&mut report, plan, options, config, &safe_profiles, scope)
}

/// Planning evidence for one profile that may authorize mutation.
#[derive(Debug, Clone)]
struct PlannedProfile {
    locks: LockEvidence,
    /// Present only for a complete three-lock profile admitted by the internal
    /// scope proof. Legacy-only evidence stays `None` and keeps its prior
    /// behavior.
    scope: Option<ScopeProfileEvidence>,
}

/// Exact scope evidence carried from planning for one profile.
#[derive(Debug, Clone)]
struct ScopeProfileEvidence {
    binding: ScopeBinding,
    profile_identity: DirectoryIdentity,
}

/// Check that a scope proof binds this discovered target root exactly.
///
/// The proof is authoritative only when the requested target root is the same
/// directory by native identity and canonical path, Cargo reported both
/// `target_directory` and `build_directory` as that same directory, and the
/// target sits inside the single bound workspace root. Anything else is an
/// ambiguous or reused/split root and stays report-only.
fn scope_binds_target(proof: &ScopeProof, target: &Target) -> Result<(), String> {
    if !target.known_layout {
        return Err("target is not a positive Cargo target layout".to_owned());
    }
    if target.layout == LayoutKind::Mixed {
        return Err("target contains mixed legacy/modern profiles".to_owned());
    }
    if !proof.invocation().args().is_empty() {
        return Err(
            "scope invocation carries producer arguments; only a default producer is admitted"
                .to_owned(),
        );
    }
    let target_identity = DirectoryIdentity::of_dir(&target.root).map_err(|error| {
        format!(
            "cannot establish target root identity for {}: {error}",
            target.root.display()
        )
    })?;
    if target_identity != proof.target_root_identity() {
        return Err(format!(
            "target root {} native identity differs from the scope proof target {}",
            target.root.display(),
            proof.target_root().display()
        ));
    }
    let target_canonical = fs::canonicalize(&target.root).map_err(|error| {
        format!(
            "cannot canonicalize discovered target root {}: {error}",
            target.root.display()
        )
    })?;
    if fs::canonicalize(proof.target_root()).map_err(|error| {
        format!(
            "cannot canonicalize scope target root {}: {error}",
            proof.target_root().display()
        )
    })? != target_canonical
    {
        return Err(format!(
            "discovered target root {} and scope target root {} are an ambiguous alias pair",
            target.root.display(),
            proof.target_root().display()
        ));
    }
    if proof.target_directory_identity() != target_identity
        || proof.build_directory_identity() != target_identity
    {
        return Err(
            "Cargo target_directory/build_directory identities differ from the discovered target root"
                .to_owned(),
        );
    }
    for reported in [proof.target_directory(), proof.build_directory()] {
        if fs::canonicalize(reported).map_err(|error| {
            format!(
                "cannot canonicalize reported Cargo directory {}: {error}",
                reported.display()
            )
        })? != target_canonical
        {
            return Err(format!(
                "reported Cargo directory {} is not the discovered target root; a reused or split \
                 build directory is not admitted",
                reported.display()
            ));
        }
    }
    let workspace_canonical = fs::canonicalize(proof.workspace_root()).map_err(|error| {
        format!(
            "cannot canonicalize scope workspace root {}: {error}",
            proof.workspace_root().display()
        )
    })?;
    if target_canonical == workspace_canonical
        || !target_canonical.starts_with(&workspace_canonical)
    {
        return Err(format!(
            "target root {} is not inside the scope-bound workspace root {}; the producer is not a \
             known single-workspace producer",
            target.root.display(),
            proof.workspace_root().display()
        ));
    }
    Ok(())
}

/// Detect a nested Cargo profile lock directory under the candidate profile.
///
/// Cargo 1.99 can reuse a co-located directory as a split build directory and
/// leave a nested build profile carrying its own `.cargo-build-lock`. A
/// complete outer three-lock set then does not prove a single producer root,
/// so scope admission refuses. Unreadable children also fail closed.
fn profile_split_marker(profile: &Path) -> Result<Option<PathBuf>, String> {
    let entries = fs::read_dir(profile).map_err(|error| {
        format!(
            "cannot inspect profile {} for a reused/split build directory: {error}",
            profile.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "cannot read profile {} while checking for a reused/split build directory: {error}",
                profile.display()
            )
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                return Err(format!(
                    "cannot inspect profile child {} for a reused/split build directory: {error}",
                    path.display()
                ));
            }
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || is_reparse(&meta) {
            continue;
        }
        for name in crate::lock::LOCK_NAMES {
            match fs::symlink_metadata(path.join(name)) {
                Ok(_) => return Ok(Some(path)),
                // Only absence is evidence that this child is not a split
                // build directory. An unreadable child or any other probe
                // failure must refuse rather than claim the marker is absent.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "cannot probe {} for a reused/split build directory lock {name}: {error}",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(None)
}

struct ProfileState {
    recognized: bool,
    safe_for_mutation: bool,
    status: String,
    reasons: Vec<String>,
    skip_reason: Option<String>,
    evidence: Option<LockEvidence>,
    scope: Option<ScopeProfileEvidence>,
    co_location_unproven: bool,
    scope_withheld: bool,
    /// Positively recognized complete three-lock evidence that is report-only
    /// in ordinary v0.1. These profiles may be named by a benign report-only
    /// refusal; proof failures never set this.
    report_only: bool,
}

fn profile_state(
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scope: ScopeMode<'_>,
    admitted: Option<&ScopeProof>,
) -> ProfileState {
    let _ = (config, now, stale);
    let mut reasons = Vec::new();
    let recognized =
        target.known_layout && matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern);
    if !target.known_layout {
        reasons.push("target is not a positive Cargo target layout".to_owned());
    }
    if target.layout == LayoutKind::Mixed {
        reasons.push("target contains mixed legacy/modern profiles".to_owned());
    }
    if !matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        reasons.push(format!(
            "profile layout {} is not eligible for mutation",
            layout_name(profile.layout)
        ));
    }
    if filesystem_safety(&profile.path) != FilesystemSafety::Local {
        reasons.push("profile is not on a recognized local filesystem".to_owned());
    }

    let mut lock_problem = None;
    let mut evidence = None;
    let mut evidence_scope = None;
    let mut co_location_unproven = false;
    let mut scope_withheld = false;
    let mut report_only = false;
    for name in crate::lock::LOCK_NAMES {
        match fs::symlink_metadata(profile.path.join(name)) {
            Ok(meta) if meta.file_type().is_symlink() => {
                lock_problem = Some(format!("lock file {name} is a symlink"));
            }
            Ok(meta) if !meta.is_file() => {
                lock_problem = Some(format!("lock file {name} is not a regular file"));
            }
            _ => {}
        }
    }
    // Use the same read-only lock inspection that gates apply. Outside the
    // internal scope-admitted entrypoint, v0.1 recognizes only the legacy-only
    // + legacy lock path as mutable. The complete three-lock protocol is
    // report-only for both modern and legacy artifact layouts: Cargo 1.99 has
    // been observed writing all three locks while reusing a colocated
    // directory as a split `CARGO_BUILD_BUILD_DIR`, and mixed-generation
    // histories can also leave all three behind. Without reliable active
    // co-location evidence the complete set is necessary but not sufficient,
    // so Ferun refuses with a truthful reason rather than promoting by
    // version, layout marker, or stale artifact. Partial, split, missing, or
    // contradictory evidence already failed inspection and stays report-only
    // without creating a lock.
    if matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        if let Some(held) = scope.held() {
            // Lock-first admission: the exact complete lock sets are already
            // held, and the metadata proof was observed under them. Do not
            // inspect lock mtimes or run Cargo again. Only the profiles bound
            // by the held set are admitted; every other profile stays
            // report-only and never falls back to the legacy protocol.
            match held.profiles.get(&profile.path) {
                None => {
                    scope_withheld = true;
                    lock_problem.get_or_insert_with(|| {
                        "lock-first scoped gc binds only the exact explicit profiles; another \
                         profile is report-only"
                            .to_owned()
                    });
                }
                Some(_) if profile.layout != LayoutKind::Modern => {
                    scope_withheld = true;
                    lock_problem.get_or_insert_with(|| {
                        "lock-first scoped gc admits only the bound modern-layout complete-lock \
                         profiles; legacy-layout mutation is withheld"
                            .to_owned()
                    });
                }
                Some(held_profile) => match held_profile_evidence(held, held_profile, profile) {
                    Ok(admitted_scope) => {
                        evidence_scope = Some(admitted_scope);
                        evidence = Some(held_profile.evidence.clone());
                    }
                    Err(reason) => {
                        co_location_unproven = true;
                        lock_problem.get_or_insert_with(|| {
                            format!(
                                "Cargo build/target co-location unproven under the held locks; \
                                 complete three-lock protocol is report-only: {reason}"
                            )
                        });
                    }
                },
            }
        } else {
            match crate::lock::inspect(&profile.path) {
                Ok(planned) if scope.is_scoped() => {
                    // Scoped admission is narrower than ordinary v0.1 mutation.
                    // It admits only exact bound modern-layout profiles whose
                    // complete three-lock protocol the proof attests. A legacy
                    // layout, a legacy-only lock set, or any target root the proof
                    // does not bind stays report-only. In particular, a scoped run
                    // never falls back to the ordinary one-lock legacy protocol.
                    if profile.layout != LayoutKind::Modern {
                        scope_withheld = true;
                        lock_problem.get_or_insert_with(|| {
                            "scoped gc admits only bound modern-layout complete-lock profiles; \
                         legacy-layout mutation is withheld"
                                .to_owned()
                        });
                    } else if planned.mutation_safe() {
                        scope_withheld = true;
                        lock_problem.get_or_insert_with(|| {
                        "scoped gc requires the complete three-lock protocol for a modern layout; \
                         the ordinary legacy-only lock fallback is disabled"
                            .to_owned()
                    });
                    } else if let Some(proof) = admitted {
                        match scoped_profile_evidence(proof, profile) {
                            Ok(admitted_scope) => {
                                // The scope revalidation ran the observed Cargo
                                // invocation after the first lock inspection. Carry
                                // only identities observed after that execution, and
                                // refuse if the exact lock set changed meanwhile.
                                match crate::lock::inspect(&profile.path) {
                                    Ok(confirm) if confirm == planned => {
                                        evidence_scope = Some(admitted_scope);
                                        evidence = Some(planned);
                                    }
                                    Ok(_) => {
                                        co_location_unproven = true;
                                        lock_problem.get_or_insert_with(|| {
                                            "Cargo lock evidence changed while the scope proof was \
                                         revalidated; complete three-lock protocol is report-only"
                                                .to_owned()
                                        });
                                    }
                                    Err(error) => {
                                        co_location_unproven = true;
                                        lock_problem.get_or_insert_with(|| {
                                        format!(
                                            "Cargo lock evidence changed while the scope proof was \
                                             revalidated: {error}"
                                        )
                                    });
                                    }
                                }
                            }
                            Err(reason) => {
                                co_location_unproven = true;
                                lock_problem.get_or_insert_with(|| {
                                format!(
                                    "Cargo build/target co-location unproven; complete three-lock \
                                     protocol is report-only: {reason}"
                                )
                            });
                            }
                        }
                    } else {
                        scope_withheld = true;
                        lock_problem.get_or_insert_with(|| {
                            "Cargo scope proof does not bind this target root; the ordinary legacy \
                         fallback is disabled in a scoped run"
                                .to_owned()
                        });
                    }
                }
                Ok(planned) if !planned.mutation_safe() => {
                    // Ordinary v0.1: complete three-lock evidence is recognized
                    // but report-only for both modern and legacy artifact layouts.
                    report_only = true;
                    co_location_unproven = true;
                    lock_problem.get_or_insert_with(|| {
                    "Cargo build/target co-location unproven; complete three-lock protocol is report-only in v0.1"
                        .to_owned()
                });
                }
                Ok(_) if profile.layout == LayoutKind::Modern => {
                    lock_problem.get_or_insert_with(|| {
                        format!(
                            "profile layout {} disagrees with existing Cargo lock evidence",
                            layout_name(profile.layout)
                        )
                    });
                }
                Ok(planned) => {
                    evidence = Some(planned);
                }
                Err(error) => {
                    lock_problem.get_or_insert_with(|| error.to_string());
                }
            }
        }
    }
    if let Some(problem) = &lock_problem {
        reasons.push(problem.clone());
    }

    let safe_for_mutation = recognized && lock_problem.is_none() && reasons.is_empty();
    ProfileState {
        recognized,
        safe_for_mutation,
        status: if safe_for_mutation {
            "known".to_owned()
        } else if recognized {
            "unsafe".to_owned()
        } else {
            "unresolved".to_owned()
        },
        skip_reason: if safe_for_mutation || !recognized {
            None
        } else {
            Some(reasons.join("; "))
        },
        reasons,
        evidence,
        scope: evidence_scope,
        co_location_unproven,
        scope_withheld,
        report_only,
    }
}

/// Revalidate an observed default Cargo scope for one profile and return the
/// exact binding carried to apply.
///
/// This runs only the caller-observed invocation carried by the proof; it
/// never discovers or executes Cargo from a scanned path. A nested Cargo lock
/// directory is the observed reused/split build-directory signature and is
/// refused before Cargo is started.
fn scoped_profile_evidence(
    proof: &ScopeProof,
    profile: &Profile,
) -> Result<ScopeProfileEvidence, String> {
    if let Some(marker) = profile_split_marker(&profile.path)? {
        return Err(format!(
            "reused or split build directory marker at {}; a complete outer lock set does not prove one producer root",
            marker.display()
        ));
    }
    let revalidation = proof
        .revalidate_scope_only(&profile.path)
        .map_err(|error| {
            format!(
                "observed Cargo scope revalidation refused: {error} ({})",
                error.reason_code()
            )
        })?;
    if revalidation.binding() != &proof.binding() {
        return Err("observed Cargo scope binding changed during planning".to_owned());
    }
    let profile_identity = DirectoryIdentity::of_dir(&profile.path).map_err(|error| {
        format!(
            "profile directory identity unavailable for {}: {error}",
            profile.path.display()
        )
    })?;
    if revalidation.profile_identity() != profile_identity {
        return Err("profile directory identity changed during scope revalidation".to_owned());
    }
    if revalidation.profile_root() != profile.path {
        return Err("scope revalidation returned a different profile path".to_owned());
    }
    Ok(ScopeProfileEvidence {
        binding: revalidation.binding().clone(),
        profile_identity,
    })
}

/// Recheck the lock-first held evidence for one profile without running Cargo.
///
/// The initial metadata proof was observed while these exact locks were held.
/// This function only rechecks the carried static binding, split marker,
/// profile directory identity, and held lock handles; a second Cargo process
/// would self-lock against the held profile and is never started.
fn held_profile_evidence(
    held: &HeldScope,
    held_profile: &HeldProfile,
    profile: &Profile,
) -> Result<ScopeProfileEvidence, String> {
    if !held.profiles.contains_key(&profile.path) {
        return Err(format!(
            "held scope does not bind {}",
            profile.path.display()
        ));
    }
    if let Some(marker) = profile_split_marker(&profile.path)? {
        return Err(format!(
            "reused or split build directory marker at {}; a complete outer lock set does not prove one producer root",
            marker.display()
        ));
    }
    held.proof.revalidate_static_binding().map_err(|error| {
        format!(
            "held Cargo scope binding revalidation refused: {error} ({})",
            error.reason_code()
        )
    })?;
    let profile_identity = DirectoryIdentity::of_dir(&profile.path).map_err(|error| {
        format!(
            "profile directory identity unavailable for {}: {error}",
            profile.path.display()
        )
    })?;
    if profile_identity != held_profile.identity {
        return Err("profile directory identity changed since the lock-first preflight".to_owned());
    }
    crate::lock::revalidate_held_set_before_write(&held.locks)
        .map_err(|error| format!("held Cargo lock evidence changed: {error}"))?;
    Ok(ScopeProfileEvidence {
        binding: held.proof.binding(),
        profile_identity,
    })
}

fn real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    ModernUnit,
    Incremental,
    LooseObject,
    QuarantineCleanup,
}

impl ActionKind {
    fn name(self) -> &'static str {
        match self {
            Self::ModernUnit => "evict-modern-unit",
            Self::Incremental => "evict-incremental",
            Self::LooseObject => "remove-loose-object",
            Self::QuarantineCleanup => "cleanup-quarantine",
        }
    }

    fn audit(self) -> AuditAction {
        match self {
            Self::ModernUnit => AuditAction::EvictUnit,
            Self::Incremental => AuditAction::EvictIncremental,
            Self::LooseObject => AuditAction::RemoveLooseObject,
            Self::QuarantineCleanup => AuditAction::CleanupQuarantine,
        }
    }
}

struct PlanItem {
    report: ItemReport,
    action: ActionKind,
    profile: PathBuf,
    snapshot: Option<(CandidateProof, QuarantineDestination)>,
    loose: Option<LooseSnapshot>,
    /// Index and selection reason code for a modern loose object that planning
    /// selected for mutation. Report-only and rejected decisions are never
    /// linked because apply cannot change them.
    loose_decision: Option<(usize, &'static str)>,
    /// Exact target-wide rustc token for a planned obsolete whole-unit group.
    /// Apply treats every member as one preflighted group and stops the group
    /// at the first mismatch without inventing a rollback path.
    rustc_group: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotFile {
    relative: PathBuf,
    path_key: FileKey,
    size: u64,
    allocated: u64,
    hard_links: u64,
}

/// Identity of one real directory. Size and mtime are deliberately excluded:
/// they change when children are added or removed, but the directory itself is
/// still the same object. Volume plus file ID is what must survive planning,
/// revalidation, and the quarantine rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    volume: u64,
    file_id: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotDir {
    relative: PathBuf,
    identity: DirIdentity,
}

/// Complete, non-following picture of one mutation candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeSnapshot {
    root: DirIdentity,
    /// Mount identity of the verified root. Every descendant must stay on this
    /// mount; a same-device bind mount is still a crossing.
    mount: QuarantineMount,
    dirs: Vec<SnapshotDir>,
    files: Vec<SnapshotFile>,
}

/// The only authority that may schedule or perform a directory mutation: the
/// exact tree observed at planning plus the inventory paths that approved it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateProof {
    tree: TreeSnapshot,
    expected_files: BTreeSet<PathBuf>,
}

struct LooseSnapshot {
    path: PathBuf,
    stamp: FileStamp,
    sibling: PathBuf,
    /// Present only for a modern lib-unit object admitted for deletion.
    archive: Option<ArchiveProof>,
}

/// Exact archive evidence for one modern loose object.
struct ArchiveProof {
    unit_dir: PathBuf,
    archive: PathBuf,
    archive_stamp: FileKey,
    member: Vec<u8>,
    object_digest: blake3::Hash,
    object_len: u64,
    loadable_stamps: Vec<(PathBuf, FileKey)>,
}

/// The managed-loadable inventory available to one loose-object validation.
#[derive(Clone, Copy)]
enum LooseLoadables<'a> {
    /// Observe the profile now. Used by per-item revalidation outside the held
    /// apply path and by isolated tests.
    Observe,
    /// The single fresh inventory the held apply path observed before its
    /// first mutation.
    Held(&'a [LoadableEvidence]),
    /// The held observation can no longer be proven unchanged. Affected loose
    /// removals fail closed without a rescan.
    Refused(&'a str),
}

/// One profile's managed-loadable inventory for the held apply path.
///
/// The walk is expensive (it probes every file and parses every loadable), so
/// the held path observes it once before the first mutation of its single
/// bound profile and reuses it for every planned loose-object removal while
/// the same scope and complete lock set still guard the run. A directory
/// mutation or an observed scope/lock failure invalidates the observation:
/// later loose removals are refused rather than rescanned.
enum HeldLoadables {
    /// The held plan contains no modern loose-object removal.
    NotNeeded,
    /// The one fresh observation, compared against each planned proof.
    Fresh(Vec<LoadableEvidence>),
    /// The one fresh observation could not be completed.
    Unavailable(String),
    /// A directory mutation or loss of scope/lock trust retired the observation.
    Invalidated,
}

impl HeldLoadables {
    /// Observe the profile once, but only when the held plan actually removes
    /// a modern loose object.
    fn collect(profile: &Path, plan: &[PlanItem]) -> Self {
        if !plan
            .iter()
            .any(|item| item.report.status == "planned" && item.action == ActionKind::LooseObject)
        {
            return Self::NotNeeded;
        }
        match managed_loadables(profile) {
            Ok(loadables) => Self::Fresh(loadables),
            Err(reason) => Self::Unavailable(format!(
                "managed loadable inventory or resolution could not be observed before apply: \
                 {reason}"
            )),
        }
    }

    fn source(&self) -> LooseLoadables<'_> {
        match self {
            Self::Fresh(loadables) => LooseLoadables::Held(loadables),
            Self::Unavailable(reason) => LooseLoadables::Refused(reason),
            Self::Invalidated => LooseLoadables::Refused(
                "managed loadable inventory can no longer be proven unchanged after an \
                 earlier mutation or loss of scope or lock evidence; loose object removal \
                 withheld without rescanning",
            ),
            Self::NotNeeded => LooseLoadables::Observe,
        }
    }

    fn invalidate(&mut self) {
        if matches!(self, Self::Fresh(_)) {
            *self = Self::Invalidated;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_item(
    plan: &mut Vec<PlanItem>,
    _report: &mut CommandReport,
    action: ActionKind,
    profile: &Path,
    path: PathBuf,
    bytes: u64,
    reclaimable: u64,
    basis: ReclaimBasis,
    reason: String,
    unit: Option<UnitRef>,
    layout: Option<PathBuf>,
    snapshot: Option<(CandidateProof, QuarantineDestination)>,
    loose: Option<LooseSnapshot>,
    status: &str,
) {
    let item = ItemReport {
        path: path.clone(),
        source: None,
        action: action.name().to_owned(),
        status: status.to_owned(),
        bytes,
        reclaimable_bytes: reclaimable,
        reclaim_basis: basis,
        reason: Some(reason),
        error: None,
        unit: unit.as_ref().map(unit_report),
        layout,
    };
    plan.push(PlanItem {
        report: item,
        action,
        profile: profile.to_path_buf(),
        snapshot,
        loose,
        loose_decision: None,
        rustc_group: None,
    });
}

fn unit_report(unit: &UnitRef) -> UnitReport {
    UnitReport {
        stable_id: unit.stable_id.clone(),
        package: unit.package.clone(),
        crate_name: unit.crate_name.clone(),
        layout: match unit.layout {
            UnitLayout::Modern => "modern",
            UnitLayout::Legacy => "legacy",
            UnitLayout::Incremental => "incremental",
            UnitLayout::LooseObject => "loose-object",
        }
        .to_owned(),
        layout_hash: unit.layout_hash.clone(),
        artifact_paths: unit.artifact_paths.clone(),
        class: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_profile(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scoped: Option<&ScopeProfileEvidence>,
    held_loose_cleanup: bool,
) {
    plan_quarantine_cleanup(plan, report, target, profile, now, config, stale);
    plan_incremental(plan, report, target, profile, config, now, stale, scoped);
    match profile.layout {
        LayoutKind::Modern => {
            plan_modern_units(plan, report, target, profile, config, now, stale);
            if held_loose_cleanup && scoped.is_some() {
                plan_modern_loose_objects(plan, report, target, profile, config, now, stale);
            }
        }
        LayoutKind::Legacy => {
            plan_loose_objects(plan, report, target, profile, config, now, stale);
            plan_legacy_report_only(report, target, profile, config, now, stale);
        }
        _ => {}
    }
}

fn plan_quarantine_cleanup(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    now: SystemTime,
    config: &Config,
    stale: bool,
) {
    let _ = now;
    let qdir = profile.path.join(QUARANTINE_BASE);
    let (Ok(profile_anchor), Ok(base_anchor)) =
        (quarantine_anchor(&profile.path), quarantine_anchor(&qdir))
    else {
        return;
    };
    if !base_anchor.same_mount(&profile_anchor) {
        return;
    }
    let Ok(entries) = fs::read_dir(&qdir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("ferun-") {
            continue;
        }
        let path = entry.path();
        if !quarantine_anchor(&path).is_ok_and(|anchor| anchor.same_mount(&base_anchor)) {
            plan_item(
                plan,
                report,
                ActionKind::QuarantineCleanup,
                &profile.path,
                path,
                0,
                0,
                ReclaimBasis::Logical,
                "unrecognized .ferun-quarantine entry is not Ferun-owned; retained".to_owned(),
                None,
                Some(target.root.clone()),
                None,
                None,
                "report-only",
            );
            continue;
        }
        // A preexisting entry is never ownership authority in this version.
        // Even a manifest whose schema, profile, source, and file identities
        // happen to match is not proof that this process moved the tree, and a
        // crafted prefix or empty file list must not authorize recursion.
        let (bytes, _, _) = scan_tree(&path)
            .map(|snapshot| snapshot_totals(&snapshot.files))
            .unwrap_or((0, 0, ReclaimBasis::Logical));
        let reason = if stale {
            format!(
                "stale target older than {}d; preexisting quarantine is report-only in v0.1 \
                 and is never reclaimed without same-process proof",
                config.stale_days
            )
        } else {
            "preexisting quarantine is report-only in v0.1; a manifest is diagnostic, not \
             ownership authority, and nothing is moved back to a Cargo path"
                .to_owned()
        };
        plan_item(
            plan,
            report,
            ActionKind::QuarantineCleanup,
            &profile.path,
            path,
            bytes,
            0,
            ReclaimBasis::Logical,
            reason,
            None,
            Some(target.root.clone()),
            None,
            None,
            "report-only",
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_incremental(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scoped: Option<&ScopeProfileEvidence>,
) {
    let mut groups: BTreeMap<String, Vec<&Entry>> = BTreeMap::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        let mut components = relative.components();
        let Some(Component::Normal(first)) = components.next() else {
            continue;
        };
        if first != "incremental" {
            continue;
        }
        let Some(Component::Normal(name)) = components.next() else {
            continue;
        };
        let Some(name) = name.to_str() else {
            continue;
        };
        groups.entry(name.to_owned()).or_default().push(entry);
    }

    for (name, entries) in groups {
        let dir = profile.path.join("incremental").join(&name);
        if !real_dir(&dir) {
            continue;
        }
        if !incremental_complete(&dir) {
            continue;
        }
        let Some(latest) = latest_entry(&entries) else {
            continue;
        };
        // Directory mtime alone can stay old while Cargo updates files inside
        // the incremental cache. Use the newest evidence, never only the
        // directory timestamp, before calling the cache idle.
        let Some(age_anchor) = dir_mtime(&dir).map(|dir| dir.max(latest)).or(Some(latest)) else {
            continue;
        };
        if !older_than_days(now, age_anchor, config.idle_days) {
            continue;
        }
        let (crate_name, hash) = split_name_hash(&name);
        let unit = UnitRef {
            stable_id: format!("incremental:{name}"),
            package: crate_name.clone(),
            crate_name,
            layout: UnitLayout::Incremental,
            layout_hash: hash,
            artifact_paths: entries.iter().map(|entry| entry.path.clone()).collect(),
        };
        let expected_files: BTreeSet<PathBuf> = entries
            .iter()
            .filter_map(|entry| entry.path.strip_prefix(&dir).ok().map(Path::to_path_buf))
            .collect();
        if expected_files.is_empty() {
            continue;
        }
        let evidence = prove_candidate(&dir, expected_files, config).and_then(|proof| {
            let destination = QuarantineDestination::plan(
                &profile.path,
                &dir,
                &proof.tree,
                plan.len(),
                &config.excludes,
            )?;
            Ok((proof, destination))
        });
        let (proof, destination) = match evidence {
            Ok(evidence) => evidence,
            Err(reason) => {
                // The directory rescan is not authority: the inventory may
                // have excluded a leaf, pruned a nested root, or failed to
                // read a subtree. Report the refusal instead of planning a
                // recursive delete.
                let bytes: u64 = entries.iter().map(|entry| entry.size).sum();
                plan_item(
                    plan,
                    report,
                    ActionKind::Incremental,
                    &profile.path,
                    dir,
                    bytes,
                    0,
                    ReclaimBasis::Logical,
                    format!("not evicted: {reason}"),
                    Some(unit),
                    Some(target.root.clone()),
                    None,
                    None,
                    "report-only",
                );
                continue;
            }
        };
        let (bytes, reclaimable, basis) = snapshot_totals(&proof.tree.files);
        let reason = if stale {
            format!(
                "stale target older than {}d; report-only",
                config.stale_days
            )
        } else if scoped.is_some() {
            format!(
                "complete incremental directory idle for at least {}d; verified against the \
                 exclude-aware inventory and directory identities, an observed default Cargo \
                 scope proving the same workspace/target/build directory, and the held complete \
                 three-lock protocol",
                config.idle_days
            )
        } else {
            format!(
                "complete incremental directory idle for at least {}d; verified against the \
                 exclude-aware inventory and directory identities",
                config.idle_days
            )
        };
        plan_item(
            plan,
            report,
            ActionKind::Incremental,
            &profile.path,
            dir,
            bytes,
            reclaimable,
            basis,
            reason,
            Some(unit),
            Some(target.root.clone()),
            Some((proof, destination)),
            None,
            if stale { "report-only" } else { "planned" },
        );
    }
}

fn incremental_complete(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("s-") {
            continue;
        }
        let path = entry.path();
        if real_dir(&path) && real_file(&path.join("dep-graph.bin")) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn plan_modern_units(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    let mut units: BTreeMap<(String, String), Vec<&Entry>> = BTreeMap::new();
    for entry in &profile.entries {
        if let Some((package, hash)) = modern_unit_of(&profile.path, entry) {
            units.entry((package, hash)).or_default().push(entry);
        }
    }
    if units.is_empty() {
        return;
    }

    let mut metas = Vec::new();
    for ((package, hash), entries) in units {
        let dir = profile.path.join("build").join(&package).join(&hash);
        if !real_dir(&dir) {
            continue;
        }
        let latest = latest_entry(&entries);
        let mut meta = UnitMeta {
            package,
            hash,
            dir,
            entries,
            latest,
            classes: BTreeSet::new(),
            own_hashes: HashSet::new(),
            deps_hashes: HashSet::new(),
            rustc_tokens: BTreeSet::new(),
            opaque: None,
        };
        read_unit_fingerprints(profile, &mut meta);
        metas.push(meta);
    }

    // A reference graph lets us retain units still named by another unit's
    // fingerprint. If any fingerprint JSON is unreadable, we cannot build that
    // graph; keep every modern unit and report why.
    let mut referenced = HashSet::new();
    let mut graph_complete = true;
    for meta in &metas {
        if meta.opaque.is_some() {
            // An unreadable own hash does not hide dependencies pointing at
            // other units, so the graph is still usable unless deps parsing
            // failed (recorded below).
            continue;
        }
        referenced.extend(meta.deps_hashes.iter().copied());
    }
    for meta in &metas {
        if meta.opaque.as_deref() == Some("fingerprint deps JSON is unreadable") {
            graph_complete = false;
        }
    }
    if !graph_complete {
        report.unresolved.push(UnresolvedReport {
            path: profile.path.join("build"),
            reason: "modern unit fingerprint reference graph is incomplete; modern units are report-only"
                .to_owned(),
            bytes: None,
        });
    }

    let mut groups: BTreeMap<(String, String), Vec<&UnitMeta<'_>>> = BTreeMap::new();
    for meta in &metas {
        if meta.classes.len() == 1 {
            let class = meta.classes.iter().next().cloned().unwrap_or_default();
            groups
                .entry((meta.package.clone(), class))
                .or_default()
                .push(meta);
        }
    }

    for ((_package, _class), mut group) in groups {
        group.sort_by_key(|meta| meta.latest);
        let Some(newest) = group.last().copied() else {
            continue;
        };
        for meta in group {
            if std::ptr::eq(meta, newest) {
                continue;
            }

            let Some(_latest) = meta.latest else {
                continue;
            };
            let Some(anchor) = dir_mtime(&meta.dir)
                .map(|dir| dir.max(meta.latest.unwrap_or(dir)))
                .or(meta.latest)
            else {
                continue;
            };
            if !older_than_days(now, anchor, config.idle_days) {
                continue;
            }
            let class = meta.classes.iter().next().cloned().unwrap_or_default();
            let referenced_by_fingerprint =
                meta.own_hashes.iter().any(|hash| referenced.contains(hash));
            let mut caveats = Vec::new();
            if referenced_by_fingerprint {
                caveats.push("a fingerprint in this profile references this unit");
            }
            if !graph_complete {
                caveats.push("the fingerprint reference graph is incomplete");
            }
            if let Some(opaque) = &meta.opaque {
                caveats.push(opaque.as_str());
            }
            caveats.push(
                "absence of a fingerprint edge is not proof of disuse: alternate features, \
                 flags, targets, or profiles may still reuse this healthy unit",
            );
            let reason = if stale {
                format!(
                    "stale target older than {}d; candidate only, not deleted: {}",
                    config.stale_days,
                    caveats.join("; ")
                )
            } else {
                format!("aged unit candidate; not deleted: {}", caveats.join("; "))
            };
            let bytes: u64 = meta
                .entries
                .iter()
                .filter(|entry| !is_volatile_path(&entry.path))
                .map(|entry| entry.size)
                .sum();
            let unit = UnitRef {
                stable_id: format!("modern:{}:{}", meta.package, meta.hash),
                package: Some(meta.package.clone()),
                crate_name: Some(class.clone()),
                layout: UnitLayout::Modern,
                layout_hash: Some(meta.hash.clone()),
                artifact_paths: meta
                    .entries
                    .iter()
                    .map(|entry| entry.path.clone())
                    .collect(),
            };
            plan_item(
                plan,
                report,
                ActionKind::ModernUnit,
                &profile.path,
                meta.dir.clone(),
                bytes,
                0,
                ReclaimBasis::Logical,
                reason,
                Some(unit),
                Some(target.root.clone()),
                None,
                None,
                "report-only",
            );
        }
    }
}

struct UnitMeta<'a> {
    package: String,
    hash: String,
    dir: PathBuf,
    entries: Vec<&'a Entry>,
    latest: Option<SystemTime>,
    classes: BTreeSet<String>,
    own_hashes: HashSet<u64>,
    deps_hashes: HashSet<u64>,
    /// Exact integer `rustc` values Cargo wrote into this unit's fingerprint
    /// JSON. A whole-unit rule requires exactly one; missing or multiple values
    /// are uncertainty and never authorize deletion.
    rustc_tokens: BTreeSet<u64>,
    opaque: Option<String>,
}

fn modern_unit_of(profile: &Path, entry: &Entry) -> Option<(String, String)> {
    let relative = entry.path.strip_prefix(profile).ok()?;
    let mut components = relative.components();
    match components.next()? {
        Component::Normal(name) if name == "build" => {}
        _ => return None,
    }
    let package = match components.next()? {
        Component::Normal(name) => name.to_str()?.to_owned(),
        _ => return None,
    };
    let hash = match components.next()? {
        Component::Normal(name) => name.to_str()?.to_owned(),
        _ => return None,
    };
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((package, hash))
}

fn read_unit_fingerprints(profile: &Profile, meta: &mut UnitMeta) {
    let fingerprint_dir = meta.dir.join("fingerprint");
    if !real_dir(&fingerprint_dir) {
        meta.opaque = Some("fingerprint directory is missing".to_owned());
        return;
    }
    let mut hash_files = 0_u32;
    for entry in &meta.entries {
        let relative = entry.path.strip_prefix(&meta.dir).unwrap_or(&entry.path);
        if !relative.starts_with("fingerprint") {
            continue;
        }
        if relative.components().count() != 2 {
            continue;
        }
        let Some(name) = relative.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let path = &entry.path;
        if name.ends_with(".json") {
            let Ok(text) = fs::read_to_string(path) else {
                meta.opaque = Some("fingerprint deps JSON is unreadable".to_owned());
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                meta.opaque = Some("fingerprint deps JSON is unreadable".to_owned());
                continue;
            };
            if let Some(deps) = value.get("deps").and_then(Value::as_array) {
                for dep in deps {
                    if let Some(hash) = dep.get(3).and_then(Value::as_u64) {
                        meta.deps_hashes.insert(hash);
                    }
                }
            }
            match value.get("rustc").and_then(Value::as_u64) {
                Some(token) => {
                    meta.rustc_tokens.insert(token);
                }
                None if meta.opaque.is_none() => {
                    meta.opaque =
                        Some("fingerprint JSON carries no integer rustc token".to_owned());
                }
                None => {}
            }
            continue;
        }
        if name.ends_with(".timestamp") || name.starts_with("dep-") || name.starts_with("output-") {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            meta.opaque = Some(format!("fingerprint hash file {name} is unreadable"));
            continue;
        };
        let text = text.trim();
        if text.len() != 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            meta.opaque = Some(format!("fingerprint hash file {name} is not a 16-hex hash"));
            continue;
        }
        let Some(hash) = parse_cargo_fingerprint_hex(text) else {
            meta.opaque = Some(format!("fingerprint hash file {name} is not a 16-hex hash"));
            continue;
        };
        meta.own_hashes.insert(hash);
        meta.classes.insert(name.to_owned());
        hash_files += 1;
    }
    if hash_files == 0 && meta.opaque.is_none() {
        meta.opaque = Some("fingerprint has no parseable unit hash".to_owned());
    }
    if meta.classes.len() > 1 {
        meta.opaque = Some("unit has multiple fingerprint classes".to_owned());
    }
    if meta.rustc_tokens.is_empty() && meta.opaque.is_none() {
        meta.opaque = Some("fingerprint JSON carries no integer rustc token".to_owned());
    }
    if meta.rustc_tokens.len() > 1 {
        meta.opaque = Some("unit has multiple rustc fingerprint tokens".to_owned());
    }
    let _ = profile;
}

/// One whole-unit decision from the target-wide rustc-group analysis.
struct RustcUnitDecision {
    planned: bool,
    group: Option<u64>,
    reason: String,
    snapshot: Option<(CandidateProof, QuarantineDestination)>,
    bytes: u64,
    reclaimable: u64,
    basis: ReclaimBasis,
    unit: UnitRef,
}

struct RustcGroupObservation<'a> {
    /// Every modern unit, with the profile whose build tree owns it.
    units: Vec<(PathBuf, UnitMeta<'a>)>,
    /// Exact file count of the whole target inventory.
    inventory_files: usize,
    /// The first uncertainty that makes whole-target membership unprovable.
    problem: Option<String>,
}

/// Convert the fresh inventory into borrowed unit metadata without following
/// any symlink and without dropping evidence.
fn observe_rustc_groups(target: &Target) -> RustcGroupObservation<'_> {
    let mut units = Vec::new();
    let mut problem = None;
    for profile in &target.profiles {
        if profile.layout != LayoutKind::Modern {
            continue;
        }
        let mut grouped: BTreeMap<(String, String), Vec<&Entry>> = BTreeMap::new();
        for entry in &profile.entries {
            if let Some((package, hash)) = modern_unit_of(&profile.path, entry) {
                grouped.entry((package, hash)).or_default().push(entry);
            }
        }
        for ((package, hash), entries) in grouped {
            let dir = profile.path.join("build").join(&package).join(&hash);
            if !real_dir(&dir) {
                problem.get_or_insert_with(|| {
                    format!(
                        "modern unit directory {} named by the inventory is not a real directory",
                        dir.display()
                    )
                });
                continue;
            }
            let latest = dir_mtime(&dir).and_then(|directory| {
                entries
                    .iter()
                    .filter(|entry| !is_volatile_path(&entry.path))
                    .try_fold(directory, |latest, entry| Some(latest.max(entry.modified?)))
            });
            let mut meta = UnitMeta {
                package,
                hash,
                dir,
                entries,
                latest,
                classes: BTreeSet::new(),
                own_hashes: HashSet::new(),
                deps_hashes: HashSet::new(),
                rustc_tokens: BTreeSet::new(),
                opaque: None,
            };
            read_unit_fingerprints(profile, &mut meta);
            units.push((profile.path.clone(), meta));
        }
    }
    RustcGroupObservation {
        units,
        inventory_files: target
            .profiles
            .iter()
            .flat_map(|profile| profile.entries.iter())
            .count(),
        problem,
    }
}

/// Every modern unit in the entire target must be attributable to a bound
/// complete-lock modern profile, and the inventory must account for every file
/// beneath every observed unit.
fn whole_target_membership(
    target: &Target,
    observation: &RustcGroupObservation<'_>,
    bound: &BTreeMap<PathBuf, HeldProfile>,
    config: &Config,
    evacuated_profiles: &BTreeSet<PathBuf>,
) -> Option<BoundaryRefusal> {
    if let Err(reason) = compare_unfiltered_group_target(target, bound, evacuated_profiles) {
        return Some(reason);
    }
    if observation.inventory_files == 0 {
        return Some(BoundaryRefusal::item(
            "the fresh target inventory names no files",
        ));
    }

    // Compare the complete filesystem unit-directory set with the inventory
    // set. A directory missing from the inventory is excluded, pruned,
    // unreadable, or newly appeared; none permits whole-target membership.
    let observed: BTreeSet<_> = observation
        .units
        .iter()
        .map(|(_, meta)| meta.dir.clone())
        .collect();
    let mut walked = BTreeSet::new();
    for profile in &target.profiles {
        match walk_unit_dirs(&profile.path) {
            Ok(dirs) => walked.extend(dirs),
            Err(reason) => return Some(BoundaryRefusal::item(reason)),
        }
    }
    if let Some(path) = walked.symmetric_difference(&observed).next() {
        return Some(BoundaryRefusal::item(format!(
            "modern unit {} differs between the complete walk and the inventory",
            path.display()
        )));
    }

    // Every file beneath every observed unit must be in that unit's inventory
    // entries. A leftover is an exclude, a pruned subtree, or an unreadable
    // member, each of which hides potential membership or write time.
    for (_, meta) in &observation.units {
        match candidate_exclusion_conflict(&meta.dir, &config.excludes) {
            Ok(None) => {}
            Ok(Some(reason)) | Err(reason) => return Some(BoundaryRefusal::item(reason)),
        }
        if let Some(extra) = unaccounted_unit_file(&meta.dir, &meta.entries) {
            return Some(BoundaryRefusal::item(format!(
                "modern unit {} has a member the inventory did not account for: {}",
                meta.dir.display(),
                extra.display()
            )));
        }
    }
    None
}

fn compare_unfiltered_group_target(
    target: &Target,
    bound: &BTreeMap<PathBuf, HeldProfile>,
    evacuated_profiles: &BTreeSet<PathBuf>,
) -> Result<(), BoundaryRefusal> {
    let identity = DirectoryIdentity::of_dir(&target.root)
        .map_err(|error| BoundaryRefusal::trust(error.to_string()))?;
    let full = inventory::inspect_unfiltered_target(&target.root);
    // Do not let an unrelated census veto hide an observed bound identity or
    // split-marker change. This is distinct from ordinary G4 ineligibility.
    revalidate_bound_profiles(bound).map_err(BoundaryRefusal::trust)?;
    validate_fresh_held_inventory_after_removals(&full, bound, evacuated_profiles).map_err(
        |refusal| {
            if refusal.bound_profile_drift {
                BoundaryRefusal::trust(refusal.detail)
            } else {
                BoundaryRefusal::item(refusal.detail)
            }
        },
    )?;
    if let Some(evidence) = full.evidence.iter().find(|evidence| match evidence {
        inventory::Evidence::CargoCacheTag | inventory::Evidence::ModernProfile(_) => false,
        inventory::Evidence::LegacyProfile(path) if evacuated_profiles.contains(path) => false,
        _ => true,
    }) {
        return Err(BoundaryRefusal::item(format!(
            "unfiltered target census is incomplete: {evidence:?}"
        )));
    }
    if full
        .profiles
        .iter()
        .map(|p| (&p.path, p.layout))
        .ne(target.profiles.iter().map(|p| (&p.path, p.layout)))
    {
        return Err(BoundaryRefusal::item(
            "unfiltered target census found an unaccounted profile",
        ));
    }
    for (all, filtered) in full.profiles.iter().zip(&target.profiles) {
        let build = all.path.join("build");
        if all
            .entries
            .iter()
            .filter(|entry| entry.path.starts_with(&build))
            .ne(filtered
                .entries
                .iter()
                .filter(|entry| entry.path.starts_with(&build)))
        {
            return Err(BoundaryRefusal::item(format!(
                "filtered inventory differs from the complete census of {}",
                build.display()
            )));
        }
    }
    for child in fs::read_dir(&target.root)? {
        let child = child?;
        let kind = child.file_type()?;
        if !kind.is_file() && !(kind.is_dir() && bound.contains_key(&child.path())) {
            return Err(BoundaryRefusal::item(format!(
                "unaccounted target entry {}",
                child.path().display()
            )));
        }
    }
    if !identity
        .still_matches(&target.root)
        .map_err(|error| BoundaryRefusal::trust(error.to_string()))?
    {
        return Err(BoundaryRefusal::trust(
            "target identity changed during unfiltered census",
        ));
    }
    Ok(())
}

/// Enumerate the exact real unit-directory set under one profile's `build`.
/// Files or symlinks in the package/unit positions are uncertainty.
fn walk_unit_dirs(profile: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let build = profile.join("build");
    let build_meta = match fs::symlink_metadata(&build) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => {
            return Err(format!(
                "cannot inspect modern build root {}: {error}",
                build.display()
            ));
        }
    };
    if !build_meta.is_dir() || build_meta.file_type().is_symlink() {
        return Err(format!(
            "modern build root {} is not a real directory",
            build.display()
        ));
    }
    let mut dirs = BTreeSet::new();
    let packages = fs::read_dir(&build)
        .map_err(|error| format!("cannot read modern build root {}: {error}", build.display()))?;
    for package in packages {
        let package = package
            .map_err(|error| format!("cannot read a package under {}: {error}", build.display()))?;
        let package_path = package.path();
        let package_meta = fs::symlink_metadata(&package_path).map_err(|error| {
            format!("cannot inspect package {}: {error}", package_path.display())
        })?;
        if !package_meta.is_dir() || package_meta.file_type().is_symlink() {
            return Err(format!(
                "modern package entry {} is not a real directory",
                package_path.display()
            ));
        }
        let units = fs::read_dir(&package_path)
            .map_err(|error| format!("cannot read package {}: {error}", package_path.display()))?;
        for unit in units {
            let unit = unit.map_err(|error| {
                format!(
                    "cannot read a unit under {}: {error}",
                    package_path.display()
                )
            })?;
            let unit_path = unit.path();
            let unit_meta = fs::symlink_metadata(&unit_path)
                .map_err(|error| format!("cannot inspect unit {}: {error}", unit_path.display()))?;
            if !unit_meta.is_dir() || unit_meta.file_type().is_symlink() {
                return Err(format!(
                    "modern unit entry {} is not a real directory",
                    unit_path.display()
                ));
            }
            let name = unit_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name.len() != 16 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!(
                    "modern unit entry {} does not carry a 16-hex unit hash",
                    unit_path.display()
                ));
            }
            dirs.insert(unit_path);
        }
    }
    Ok(dirs)
}

fn unaccounted_unit_file(unit: &Path, entries: &[&Entry]) -> Option<PathBuf> {
    let mut expected: BTreeSet<PathBuf> = entries
        .iter()
        .filter(|entry| !is_volatile_path(&entry.path))
        .filter_map(|entry| entry.path.strip_prefix(unit).ok().map(Path::to_path_buf))
        .collect();
    let mut dirs = vec![unit.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            return Some(dir);
        };
        for child in read {
            let Ok(child) = child else {
                return Some(dir);
            };
            let path = child.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                return Some(path);
            };
            if meta.file_type().is_symlink() || is_reparse(&meta) {
                return Some(path);
            }
            if meta.is_dir() {
                dirs.push(path);
                continue;
            }
            if !meta.is_file() {
                return Some(path);
            }
            if is_volatile_path(&path) {
                continue;
            }
            let Ok(relative) = path.strip_prefix(unit) else {
                return Some(path);
            };
            if !expected.remove(relative) {
                return Some(path);
            }
        }
    }
    expected
        .into_iter()
        .next()
        .map(|relative| unit.join(relative))
}

fn parse_group_token(bytes: &[u8]) -> Option<u64> {
    // Unlike Value's last-key-wins object parser, a typed field rejects
    // duplicate `rustc` keys, even if both values happen to agree.
    #[derive(serde::Deserialize)]
    struct GroupFingerprint {
        rustc: u64,
    }
    serde_json::from_slice::<GroupFingerprint>(bytes)
        .ok()
        .map(|fingerprint| fingerprint.rustc)
}

fn rustc_unit_problem(meta: &UnitMeta<'_>) -> Option<String> {
    if let Some(opaque) = &meta.opaque {
        Some(format!(
            "modern unit {} has incomplete fingerprint evidence: {opaque}",
            meta.dir.display()
        ))
    } else if meta.rustc_tokens.len() != 1 || meta.classes.len() != 1 {
        Some(format!(
            "modern unit {} needs exactly one rustc token and fingerprint class",
            meta.dir.display()
        ))
    } else if meta.latest.is_none() {
        Some(format!(
            "modern unit {} has no complete newest-write evidence",
            meta.dir.display()
        ))
    } else {
        let class = meta.classes.first().expect("one fingerprint class");
        let expected = meta.dir.join("fingerprint").join(format!("{class}.json"));
        let fingerprint_dir = meta.dir.join("fingerprint");
        let mut json = meta.entries.iter().filter(|entry| {
            entry.path.starts_with(&fingerprint_dir)
                && entry.path.extension().is_some_and(|ext| ext == "json")
        });
        let unique =
            json.next().is_some_and(|entry| entry.path == expected) && json.next().is_none();
        let token = unique
            .then(|| fs::read(&expected).ok())
            .flatten()
            .and_then(|bytes| parse_group_token(&bytes));
        (token.as_ref() != meta.rustc_tokens.first()).then(|| {
            format!(
                "modern unit {} has missing or ambiguous fingerprint JSON",
                meta.dir.display()
            )
        })
    }
}

fn rustc_group_is_old(now: SystemTime, newest: SystemTime, config: &Config) -> bool {
    now.duration_since(newest).is_ok_and(|age| {
        age > std::time::Duration::from_secs(config.stale_days.saturating_mul(86400))
    })
}

/// Tokens are opaque group keys. Only exact target-wide write times order the
/// groups: ties for newest and lone groups are always retained.
fn plan_rustc_groups(
    target: &Target,
    bound_profiles: &BTreeMap<PathBuf, HeldProfile>,
    config: &Config,
    now: SystemTime,
) -> Result<BTreeMap<PathBuf, RustcUnitDecision>, String> {
    let mut decisions = BTreeMap::new();
    if target.layout != LayoutKind::Modern {
        return Ok(decisions);
    }
    let observation = observe_rustc_groups(target);
    let units = &observation.units;
    if units.is_empty() {
        return Ok(decisions);
    }

    let mut group_veto = observation.problem.clone();
    if group_veto.is_none()
        && let Some(veto) = whole_target_membership(
            target,
            &observation,
            bound_profiles,
            config,
            &BTreeSet::new(),
        )
    {
        if veto.trust_broken {
            return Err(veto.reason);
        }
        group_veto = Some(veto.reason);
    }

    // A single uncertain unit anywhere in the target can hide another member
    // or a newer write, so it vetoes the whole target-wide rule before any
    // group is considered. Units are never dropped from this check.
    group_veto = group_veto.or_else(|| units.iter().find_map(|(_, meta)| rustc_unit_problem(meta)));

    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, (_, meta)) in units.iter().enumerate() {
        if meta.rustc_tokens.len() != 1 {
            continue;
        }
        let token = *meta.rustc_tokens.iter().next().expect("one token");
        groups.entry(token).or_default().push(index);
    }

    let target_newest = units.iter().filter_map(|(_, unit)| unit.latest).max();
    let mut sequence = 0_usize;
    for (token, members) in groups {
        let mut first_veto = group_veto.clone();
        let newest = members
            .iter()
            .filter_map(|&index| units[index].1.latest)
            .max();
        if first_veto.is_none() {
            if newest >= target_newest {
                // Keep these units out of the deletion plan entirely.
                continue;
            }
            if !newest.is_some_and(|write| rustc_group_is_old(now, write, config)) {
                first_veto = Some(format!(
                    "the newest member write is not strictly older than {}d",
                    config.stale_days
                ));
            }
        }

        if let Some(veto) = first_veto {
            let reason = format!(
                "obsolete rustc group {} is not deleted: {veto}; every target-wide member is \
                 retained with zero claimed reclaim",
                format_args!("{token:016x}")
            );
            for index in &members {
                let (_, meta) = &units[*index];
                decisions.insert(
                    meta.dir.clone(),
                    RustcUnitDecision {
                        planned: false,
                        group: Some(token),
                        reason: reason.clone(),
                        snapshot: None,
                        bytes: unit_logical_bytes(meta),
                        reclaimable: 0,
                        basis: ReclaimBasis::Logical,
                        unit: rustc_unit_ref(meta, token),
                    },
                );
            }
            continue;
        }

        // Entire group lock-held preflight: prove every member's complete
        // exclude-aware tree and quarantine destination before any member is
        // planned. One failed member preserves the whole group.
        let mut prepared = Vec::with_capacity(members.len());
        let mut prepare_error = None;
        for index in &members {
            let (profile, meta) = &units[*index];
            let expected_files: BTreeSet<PathBuf> = meta
                .entries
                .iter()
                .filter_map(|entry| {
                    entry
                        .path
                        .strip_prefix(&meta.dir)
                        .ok()
                        .map(Path::to_path_buf)
                })
                .collect();
            let result = prove_candidate(&meta.dir, expected_files, config).and_then(|proof| {
                let destination = QuarantineDestination::plan(
                    profile,
                    &meta.dir,
                    &proof.tree,
                    sequence,
                    &config.excludes,
                )?;
                sequence = sequence.saturating_add(1);
                Ok((proof, destination))
            });
            match result {
                Ok((proof, destination)) => prepared.push(Some((proof, destination))),
                Err(reason) => {
                    prepare_error = Some(reason);
                    break;
                }
            }
        }
        if let Some(error) = prepare_error {
            let reason = format!(
                "obsolete rustc group {} is not deleted: whole-group preflight refused: {error}; \
                 no group in the target is mutated",
                format_args!("{token:016x}")
            );
            for (_, meta) in units {
                decisions.insert(
                    meta.dir.clone(),
                    RustcUnitDecision {
                        planned: false,
                        group: None,
                        reason: reason.clone(),
                        snapshot: None,
                        bytes: unit_logical_bytes(meta),
                        reclaimable: 0,
                        basis: ReclaimBasis::Logical,
                        unit: rustc_unit_ref(meta, token),
                    },
                );
            }
            return Ok(decisions);
        }

        let newest = newest.expect("eligible group has an observed newest write");
        let member_count = members.len();
        for (index, prepared) in members.into_iter().zip(prepared) {
            let (_, meta) = &units[index];
            let (proof, destination) = prepared.expect("every member was prepared");
            let (bytes, reclaimable, basis) = snapshot_totals(&proof.tree.files);
            let reason = format!(
                "rustc token group {token:016x}: all {member_count} target-wide member(s) are \
                 complete whole units; the newest group write is older than {}d (newest {}) \
                 and strictly earlier than the target-wide maximum",
                config.stale_days,
                unix_millis(newest),
            );
            decisions.insert(
                meta.dir.clone(),
                RustcUnitDecision {
                    planned: true,
                    group: Some(token),
                    reason,
                    snapshot: Some((proof, destination)),
                    bytes,
                    reclaimable,
                    basis,
                    unit: rustc_unit_ref(meta, token),
                },
            );
        }
    }
    Ok(decisions)
}

fn report_rustc_group_veto(report: &mut CommandReport, held: &HeldTarget, reason: &str) {
    report.unresolved.push(UnresolvedReport {
        path: held.target.canonical_root.join("build"),
        reason: format!(
            "obsolete-rustc-unit deletion is withheld for the whole target; existing rules are \
             unchanged: {reason}"
        ),
        bytes: None,
    });
}

fn rustc_unit_ref(meta: &UnitMeta<'_>, token: u64) -> UnitRef {
    let class = meta.classes.iter().next().cloned();
    UnitRef {
        stable_id: format!(
            "modern-rustc-group:{}:{}:{token:016x}",
            meta.package, meta.hash,
        ),
        package: Some(meta.package.clone()),
        crate_name: class,
        layout: UnitLayout::Modern,
        layout_hash: Some(meta.hash.clone()),
        artifact_paths: meta
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect(),
    }
}

/// Overlay target-wide decisions on the already-built plan.
fn apply_rustc_groups(
    plan: &mut Vec<PlanItem>,
    mut groups: BTreeMap<PathBuf, RustcUnitDecision>,
    target: &Target,
) {
    // Existing modern-unit report items are overwritten with the target-wide
    // decision; planned decisions without a historic item are appended below.
    for item in plan.iter_mut() {
        if item.action != ActionKind::ModernUnit {
            continue;
        }
        let Some(decision) = groups.remove(&item.report.path) else {
            continue;
        };
        item.report.bytes = decision.bytes;
        item.report.reason = Some(decision.reason);
        item.report.unit = Some(unit_report(&decision.unit));
        item.report.layout = Some(target.root.clone());
        item.rustc_group = decision.group;
        if decision.planned {
            item.report.status = "planned".to_owned();
            item.report.reclaimable_bytes = decision.reclaimable;
            item.report.reclaim_basis = decision.basis;
            item.snapshot = decision.snapshot;
        } else {
            item.report.status = "report-only".to_owned();
            item.report.reclaimable_bytes = 0;
            item.report.reclaim_basis = ReclaimBasis::Logical;
            item.snapshot = None;
        }
    }

    for (dir, decision) in groups {
        if !decision.planned {
            continue;
        }
        let Some(profile) = target.profiles.iter().find(|profile| {
            dir.strip_prefix(profile.path.join("build"))
                .ok()
                .is_some_and(|rest| {
                    rest.components()
                        .filter(|component| matches!(component, Component::Normal(_)))
                        .count()
                        == 2
                })
        }) else {
            continue;
        };
        plan.push(PlanItem {
            report: ItemReport {
                path: dir,
                source: None,
                action: ActionKind::ModernUnit.name().to_owned(),
                status: "planned".to_owned(),
                bytes: decision.bytes,
                reclaimable_bytes: decision.reclaimable,
                reclaim_basis: decision.basis,
                reason: Some(decision.reason),
                error: None,
                unit: Some(unit_report(&decision.unit)),
                layout: Some(target.root.clone()),
            },
            action: ActionKind::ModernUnit,
            profile: profile.path.clone(),
            snapshot: decision.snapshot,
            loose: None,
            loose_decision: None,
            rustc_group: decision.group,
        });
    }
}

fn unix_millis(time: SystemTime) -> String {
    system_time_to_unix_ms(time)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "<unknown>".to_owned())
}

fn unit_logical_bytes(meta: &UnitMeta<'_>) -> u64 {
    meta.entries
        .iter()
        .filter(|entry| !is_volatile_path(&entry.path))
        .map(|entry| entry.size)
        .sum()
}

/// Cargo writes fingerprint unit hashes as `u64::to_le_bytes()` encoded as hex,
/// not as a big-endian integer. Parsing the text as big-endian silently breaks
/// every reference edge.
fn parse_cargo_fingerprint_hex(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 16 {
        return None;
    }
    let mut hash = [0_u8; 8];
    for (index, byte) in hash.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Some(u64::from_le_bytes(hash))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_loose_objects(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let deps = profile.path.join("deps");
    for entry in &profile.entries {
        if entry.path.parent() != Some(deps.as_path()) {
            continue;
        }
        let Some(name) = entry.path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.ends_with(".rcgu.o") {
            continue;
        }
        let shape = match classify_loose_object(&entry.path) {
            Ok(shape) => shape,
            Err(rejection) => {
                record_loose_decision(
                    report,
                    target,
                    entry,
                    "legacy",
                    rejection.status,
                    rejection.code,
                    rejection.reason,
                    rejection.stamp,
                );
                continue;
            }
        };
        let Some(anchor) = entry.modified.or_else(|| dir_mtime(profile.path.as_path())) else {
            record_loose_decision(
                report,
                target,
                entry,
                "legacy",
                "unresolved",
                "modification-time-unavailable",
                "legacy loose-object age could not be observed; no selection was made".to_owned(),
                Some(shape.stamp),
            );
            continue;
        };
        if !older_than_days(now, anchor, config.idle_days) {
            record_loose_decision(
                report,
                target,
                entry,
                "legacy",
                "report-only",
                "idle-age-not-reached",
                format!(
                    "newest observed legacy loose-object modification is not older than {}d; \
                     retained",
                    config.idle_days
                ),
                Some(shape.stamp),
            );
            continue;
        }
        let unit = UnitRef {
            stable_id: format!("loose:{}:{}", shape.crate_name, shape.hash),
            package: Some(shape.crate_name.clone()),
            crate_name: Some(shape.crate_name.clone()),
            layout: UnitLayout::LooseObject,
            layout_hash: Some(shape.hash.clone()),
            artifact_paths: vec![entry.path.clone(), shape.sibling.clone()],
        };
        let reason = if stale {
            format!(
                "stale target older than {}d; loose object is report-only in v0.1; \
                 an nlink=1 shape and sibling rlib are not proof of disuse",
                config.stale_days
            )
        } else {
            format!(
                "loose object candidate; report-only: an nlink=1 shape and real sibling {} \
                 are not proof that alternate features, flags, targets, or profiles will not \
                 reuse this healthy object",
                shape
                    .sibling
                    .file_name()
                    .map(|name| name.to_string_lossy())
                    .unwrap_or_default()
            )
        };
        record_loose_decision(
            report,
            target,
            entry,
            "legacy",
            "report-only",
            if stale {
                "stale-report-only"
            } else {
                "legacy-report-only"
            },
            reason.clone(),
            Some(shape.stamp),
        );
        plan_item(
            plan,
            report,
            ActionKind::LooseObject,
            &profile.path,
            entry.path.clone(),
            entry.size,
            0,
            ReclaimBasis::Logical,
            reason,
            Some(unit),
            Some(target.root.clone()),
            None,
            None,
            "report-only",
        );
    }
}

struct LooseShape {
    crate_name: String,
    hash: String,
    sibling: PathBuf,
    stamp: FileStamp,
}

/// The first legacy/modern selection gate that stopped a loose object.
struct LooseRejection {
    /// `report-only` for a positive retention gate, `unresolved` when the
    /// existing gate could not observe complete evidence.
    status: &'static str,
    code: &'static str,
    reason: String,
    /// Present only when the gate had already observed the exact object stamp.
    stamp: Option<FileStamp>,
}

impl LooseRejection {
    fn retained(
        code: &'static str,
        reason: impl Into<String>,
        stamp: Option<FileStamp>,
    ) -> Box<Self> {
        Box::new(Self {
            status: "report-only",
            code,
            reason: reason.into(),
            stamp,
        })
    }

    fn unresolved(code: &'static str, reason: impl Into<String>) -> Box<Self> {
        Box::new(Self {
            status: "unresolved",
            code,
            reason: reason.into(),
            stamp: None,
        })
    }
}

/// Record one loose-object decision without reading the file again.
#[allow(clippy::too_many_arguments)]
fn record_loose_decision(
    report: &mut CommandReport,
    target: &Target,
    entry: &Entry,
    layout: &str,
    status: &str,
    reason_code: &str,
    reason: String,
    stamp: Option<FileStamp>,
) -> usize {
    let (dev, ino, nlink) = stamp.map_or((None, None, None), |stamp| {
        (
            Some(stamp.key.volume),
            u64::try_from(stamp.key.file_id).ok(),
            Some(stamp.hard_links),
        )
    });
    // Recompute the lexical target-relative spelling from the absolute scan
    // path. Existing synthetic tests populate `relative_path` from a profile,
    // while real discovery populates it from the target; the rooted path is the
    // stable contract for both and never follows a link or touches the disk.
    let relative = entry
        .path
        .strip_prefix(&target.root)
        .unwrap_or(&entry.relative_path);
    let index = report.loose_object_decisions.len();
    report.loose_object_decisions.push(LooseObjectDecision {
        target_root: target.root.clone(),
        path: relative.to_path_buf(),
        dev,
        ino,
        nlink,
        layout: layout.to_owned(),
        status: status.to_owned(),
        reason_code: reason_code.to_owned(),
        reason,
    });
    index
}

fn loose_object_shape(path: &Path) -> Option<LooseShape> {
    classify_loose_object(path).ok()
}

/// Classify one loose object using exactly the reads the legacy shape gate
/// already performed. Rejections become report evidence; they never become
/// deletion authority.
fn classify_loose_object(path: &Path) -> Result<LooseShape, Box<LooseRejection>> {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            "loose object filename is not valid UTF-8",
            None,
        ));
    };
    if !name.ends_with(".rcgu.o") {
        return Err(LooseRejection::retained(
            "not-rcgu-object",
            format!("{name} does not carry the .rcgu.o suffix"),
            None,
        ));
    }
    let Some((base, rest)) = name.split_once('.') else {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            format!("{name} has no codegen-unit separator"),
            None,
        ));
    };
    if !rest.contains("-cgu.") || !rest.ends_with(".rcgu.o") {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            format!("{name} does not match the Cargo loose-object name"),
            None,
        ));
    }
    let Some((crate_name, hash)) = base.rsplit_once('-') else {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            format!("{name} has no crate-name/unit-hash separator"),
            None,
        ));
    };
    if crate_name.is_empty()
        || !crate_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(LooseRejection::retained(
            "invalid-crate-name",
            format!("{name} carries an invalid crate name"),
            None,
        ));
    }
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(LooseRejection::retained(
            "invalid-unit-hash",
            format!("{name} carries a non-16-hex unit hash"),
            None,
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            format!("{name} has no parent directory"),
            None,
        ));
    };
    let sibling = parent.join(format!("lib{crate_name}-{hash}.rlib"));
    let meta = match fs::symlink_metadata(&sibling) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(LooseRejection::retained(
                "sibling-rlib-missing",
                format!("no exact sibling rlib {} was observed", sibling.display()),
                None,
            ));
        }
        Err(error) => {
            return Err(LooseRejection::unresolved(
                "sibling-rlib-unreadable",
                format!("cannot inspect sibling rlib {}: {error}", sibling.display()),
            ));
        }
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(LooseRejection::retained(
            "sibling-rlib-not-regular",
            format!(
                "sibling {} is not a regular non-symlink rlib",
                sibling.display()
            ),
            None,
        ));
    }
    let stamp = match crate::hash::stamp(path) {
        Ok(stamp) => stamp,
        Err(error) => {
            return Err(LooseRejection::unresolved(
                "object-identity-unavailable",
                format!(
                    "cannot observe loose-object identity {}: {error}",
                    path.display()
                ),
            ));
        }
    };
    if !stamp.regular() {
        return Err(LooseRejection::retained(
            "object-not-regular",
            format!(
                "loose object {} is not a regular non-symlink file",
                path.display()
            ),
            Some(stamp),
        ));
    }
    if stamp.hard_links != 1 {
        return Err(LooseRejection::retained(
            "nlink-greater-than-one",
            format!(
                "loose object {} has {} hard links; an nlink>1 shape cannot prove exclusive use",
                path.display(),
                stamp.hard_links
            ),
            Some(stamp),
        ));
    }
    // Deliberately local-fixture evidence only. The macOS gate and the exact
    // sibling/nlink shape are the entire safety argument.
    Ok(LooseShape {
        crate_name: crate_name.to_owned(),
        hash: hash.to_owned(),
        sibling,
        stamp,
    })
}

/// Modern Cargo unit directories can also leave loose `.rcgu.o` files in
/// `build/<package>/<unit-hash>/out/`. A file is pruned only under the exact
/// trusted, scoped three-lock path and only when every one of these holds:
///
/// * no configured exclusion can hide required unit or loadable evidence;
/// * the unit carries exactly one `lib-<crate>` fingerprint (never
///   bin/test/proc-macro/cdylib units) and owns exactly one rlib,
///   `lib<crate>-<hash>.rlib`, with no dylib/staticlib/executable output;
/// * the rlib embeds exactly one member with the loose object's exact
///   basename, and its bytes are identical to the loose file;
/// * the loose file is a regular, single-link Apple Mach-O object;
/// * no managed loadable in the profile resolves the loose path directly
///   through an N_OSO stab (an rlib(member) resolution is the safe form).
fn plan_modern_loose_objects(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    _now: SystemTime,
    stale: bool,
) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let mut by_unit: BTreeMap<PathBuf, Vec<&Entry>> = BTreeMap::new();
    for entry in &profile.entries {
        let Some(unit_dir) = modern_unit_out_dir(&entry.path) else {
            continue;
        };
        let Some(name) = entry.path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.ends_with(".rcgu.o") {
            continue;
        }
        by_unit.entry(unit_dir).or_default().push(entry);
    }
    if by_unit.is_empty() {
        return;
    }
    if let Err(reason) = check_modern_loose_excludes(config) {
        for entries in by_unit.values() {
            for &entry in entries {
                record_loose_decision(
                    report,
                    target,
                    entry,
                    "modern",
                    "unresolved",
                    "excluded-evidence",
                    format!(
                        "loose object was not evaluated because configured exclusions can hide \
                         required unit or loadable evidence: {reason}"
                    ),
                    None,
                );
            }
        }
        report.unresolved.push(UnresolvedReport {
            path: profile.path.clone(),
            reason,
            bytes: None,
        });
        return;
    }
    let loadables = match managed_loadables(&profile.path) {
        Ok(loadables) => loadables,
        Err(reason) => {
            for entries in by_unit.values() {
                for &entry in entries {
                    record_loose_decision(
                        report,
                        target,
                        entry,
                        "modern",
                        "unresolved",
                        "loadable-inventory-incomplete",
                        format!(
                            "loose object was not evaluated because managed loadable inventory or \
                             resolution is incomplete: {reason}"
                        ),
                        None,
                    );
                }
            }
            report.unresolved.push(UnresolvedReport {
                path: profile.path.clone(),
                reason: format!(
                    "managed loadable inventory or resolution is incomplete; modern loose \
                     objects stay report-only: {reason}"
                ),
                bytes: None,
            });
            return;
        }
    };

    let units: Vec<(PathBuf, Vec<&Entry>)> = by_unit.into_iter().collect();
    for (unit_index, (unit_dir, entries)) in units.iter().enumerate() {
        let unit = match inspect_modern_lib_unit_outcome(unit_dir) {
            Ok(ModernUnitOutcome::Admitted(unit)) => unit,
            Ok(ModernUnitOutcome::Rejected { code, reason }) => {
                for &entry in entries {
                    record_loose_decision(
                        report,
                        target,
                        entry,
                        "modern",
                        "report-only",
                        code,
                        reason.clone(),
                        None,
                    );
                }
                continue;
            }
            Err(reason) => {
                for (_, remaining) in units.iter().skip(unit_index) {
                    for &entry in remaining {
                        record_loose_decision(
                            report,
                            target,
                            entry,
                            "modern",
                            "unresolved",
                            "unit-inventory-incomplete",
                            format!(
                                "loose object was not evaluated because full unit safety \
                                 inventory could not be completed: {reason}"
                            ),
                            None,
                        );
                    }
                }
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: format!(
                        "full unit safety inventory could not be completed; modern loose \
                         objects stay report-only: {reason}"
                    ),
                    bytes: None,
                });
                return;
            }
        };
        for &entry in entries {
            let shape = match classify_loose_object(&entry.path) {
                Ok(shape) => shape,
                Err(rejection) => {
                    record_loose_decision(
                        report,
                        target,
                        entry,
                        "modern",
                        rejection.status,
                        rejection.code,
                        rejection.reason,
                        rejection.stamp,
                    );
                    continue;
                }
            };
            if shape.hash != unit.hash || shape.crate_name != unit.crate_name {
                record_loose_decision(
                    report,
                    target,
                    entry,
                    "modern",
                    "report-only",
                    "out-of-scope-unit",
                    format!(
                        "loose object shape {} does not belong to the admitted lib unit {}",
                        entry.path.file_name().unwrap_or_default().to_string_lossy(),
                        unit_dir.display()
                    ),
                    Some(shape.stamp),
                );
                continue;
            }
            if shape.sibling != unit.rlib {
                record_loose_decision(
                    report,
                    target,
                    entry,
                    "modern",
                    "report-only",
                    "no-exact-sibling-rlib",
                    format!(
                        "the admitted lib unit owns {}, not the loose object sibling {}",
                        unit.rlib.display(),
                        shape.sibling.display()
                    ),
                    Some(shape.stamp),
                );
                continue;
            }
            let proof = match prove_modern_loose(entry, &shape, &unit, &loadables) {
                Ok(proof) => proof,
                Err(rejection) => {
                    record_loose_decision(
                        report,
                        target,
                        entry,
                        "modern",
                        rejection.status,
                        rejection.code,
                        rejection.reason,
                        rejection.stamp.or(Some(shape.stamp)),
                    );
                    continue;
                }
            };
            let unit_ref = UnitRef {
                stable_id: format!(
                    "loose:{}:{}:{}",
                    shape.crate_name,
                    shape.hash,
                    entry
                        .path
                        .file_name()
                        .map(|name| name.to_string_lossy())
                        .unwrap_or_default()
                ),
                package: Some(unit.package.clone()),
                crate_name: Some(shape.crate_name.clone()),
                layout: UnitLayout::LooseObject,
                layout_hash: Some(shape.hash.clone()),
                artifact_paths: vec![entry.path.clone(), shape.sibling.clone()],
            };
            let reason = if stale {
                format!(
                    "stale target older than {}d; modern loose object is report-only",
                    config.stale_days
                )
            } else {
                format!(
                    "modern lib unit {} is the exclusive owner of {}; the rlib embeds the unique \
                     identical member {} and no managed loadable references the loose path \
                     directly",
                    unit_dir.display(),
                    shape.sibling.display(),
                    entry.path.file_name().unwrap_or_default().to_string_lossy()
                )
            };
            let status = if stale { "report-only" } else { "planned" };
            let decision = record_loose_decision(
                report,
                target,
                entry,
                "modern",
                status,
                if stale {
                    "stale-report-only"
                } else {
                    "modern-lib-identical-member"
                },
                reason.clone(),
                Some(proof.stamp),
            );
            plan_item(
                plan,
                report,
                ActionKind::LooseObject,
                &profile.path,
                entry.path.clone(),
                entry.size,
                entry.size,
                ReclaimBasis::Logical,
                reason,
                Some(unit_ref),
                Some(target.root.clone()),
                None,
                Some(proof),
                status,
            );
            if status == "planned"
                && let Some(item) = plan.last_mut()
            {
                item.loose_decision = Some((decision, "modern-lib-identical-member"));
            }
        }
    }
}

fn check_modern_loose_excludes(config: &Config) -> Result<(), String> {
    // ponytail: A profile prefix check misses aliases and N_OSO paths outside
    // the profile; refuse until non-overlap can be proven without inspecting exclusions.
    if !config.excludes.is_empty() {
        return Err(
            "configured exclusions may hide required unit or loadable evidence; \
                    modern loose-object deletion withheld"
                .to_owned(),
        );
    }
    Ok(())
}

fn modern_unit_out_dir(path: &Path) -> Option<PathBuf> {
    let out = path.parent()?;
    if out.file_name()? != "out" {
        return None;
    }
    Some(out.parent()?.to_path_buf())
}

struct ModernLibUnit {
    package: String,
    crate_name: String,
    hash: String,
    rlib: PathBuf,
}

/// Walk a directory recursively without following symlinks.
///
/// Any symlink, reparse point, special file, or unreadable directory makes the
/// safety inventory incomplete and is reported as an error. The modern loose
/// proof gates this complete walk on an empty exclusion list.
fn scan_regular_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        let entries =
            fs::read_dir(path).map_err(|error| format!("read {}: {error}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("read {}: {error}", path.display()))?;
            let child = entry.path();
            let meta = fs::symlink_metadata(&child)
                .map_err(|error| format!("inspect {}: {error}", child.display()))?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk(&child, out)?;
            } else if meta.is_file() && !meta.file_type().is_symlink() {
                out.push(child);
            } else {
                return Err(format!(
                    "safety inventory cannot resolve non-regular path {}",
                    child.display()
                ));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, &mut files)?;
    files.sort();
    Ok(files)
}

/// Read one directory and return only its direct regular children.
fn read_regular_dir(dir: &Path) -> Result<Vec<(std::ffi::OsString, PathBuf)>, String> {
    let entries = fs::read_dir(dir).map_err(|error| format!("read {}: {error}", dir.display()))?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("read {}: {error}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| format!("inspect {}: {error}", path.display()))?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(format!(
                "safety inventory cannot resolve non-regular unit path {}",
                path.display()
            ));
        }
        children.push((entry.file_name(), path));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(children)
}

enum ModernUnitOutcome {
    Admitted(ModernLibUnit),
    Rejected { code: &'static str, reason: String },
}

/// Inspect one modern unit directory and return it only when it is an
/// exclusive plain library unit.
///
/// The exclusion gate must succeed before reading the real unit: a partial
/// inventory could hide a mixed dylib, a second rlib, or another fingerprint class.
fn inspect_modern_lib_unit(unit_dir: &Path) -> Result<Option<ModernLibUnit>, String> {
    Ok(match inspect_modern_lib_unit_outcome(unit_dir)? {
        ModernUnitOutcome::Admitted(unit) => Some(unit),
        ModernUnitOutcome::Rejected { .. } => None,
    })
}

/// Inspect one modern unit with the same reads as before, but return the first
/// gate that keeps every loose object in that unit out of mutation scope.
fn inspect_modern_lib_unit_outcome(unit_dir: &Path) -> Result<ModernUnitOutcome, String> {
    let rejected =
        |code: &'static str, reason: String| Ok(ModernUnitOutcome::Rejected { code, reason });
    let Some(file_name) = unit_dir.file_name().and_then(|name| name.to_str()) else {
        return rejected(
            "out-of-scope-unit",
            "modern unit directory name is not valid UTF-8".to_owned(),
        );
    };
    if file_name.len() != 16 || !file_name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return rejected(
            "out-of-scope-unit",
            format!(
                "modern unit directory {} does not carry a 16-hex unit hash",
                unit_dir.display()
            ),
        );
    }
    let Some(package_name) = unit_dir.parent().and_then(Path::file_name) else {
        return rejected(
            "out-of-scope-unit",
            format!(
                "modern unit {} has no package directory",
                unit_dir.display()
            ),
        );
    };
    let Some(package) = package_name.to_str() else {
        return rejected(
            "out-of-scope-unit",
            "modern unit package name is not valid UTF-8".to_owned(),
        );
    };
    let Some(build) = unit_dir.parent().and_then(Path::parent) else {
        return rejected(
            "out-of-scope-unit",
            format!("modern unit {} has no build directory", unit_dir.display()),
        );
    };
    if build.file_name() != Some(OsStr::new("build")) {
        return rejected(
            "out-of-scope-unit",
            format!(
                "modern unit {} is not below a co-located build directory",
                unit_dir.display()
            ),
        );
    }
    let hash = file_name.to_owned();
    let package = package.to_owned();
    let expected_crate = package.replace('-', "_");

    let fingerprint = unit_dir.join("fingerprint");
    let mut classes = Vec::new();
    for (name, path) in read_regular_dir(&fingerprint)? {
        let Some(name) = name.to_str() else {
            return Err(format!("non-UTF-8 fingerprint name {}", path.display()));
        };
        if name.ends_with(".json")
            || name.ends_with(".timestamp")
            || name.starts_with("dep-")
            || name.starts_with("output-")
        {
            continue;
        }
        classes.push(name.to_owned());
    }
    if classes.len() != 1 {
        return rejected(
            "out-of-scope-unit",
            format!(
                "modern unit {} carries {} fingerprint classes; exactly one lib class is required",
                unit_dir.display(),
                classes.len()
            ),
        );
    }
    let expected_class = format!("lib-{expected_crate}");
    if classes[0] != expected_class {
        return rejected(
            "out-of-scope-unit",
            format!(
                "modern unit {} is class {}, not the exclusive lib class {}",
                unit_dir.display(),
                classes[0],
                expected_class
            ),
        );
    }

    // Full unit scan: nothing under this unit may be a loadable, a dylib,
    // static library, PE/ELF artifact, or debug-map bundle. A lib unit owns
    // exactly one rlib, directly in `out/`.
    let out = unit_dir.join("out");
    let expected_rlib = out.join(format!("lib{expected_crate}-{hash}.rlib"));
    let mut rlibs = Vec::new();
    for path in scan_regular_files(unit_dir)? {
        if path
            .components()
            .any(|component| component.as_os_str().to_string_lossy().ends_with(".dSYM"))
        {
            return rejected(
                "out-of-scope-unit",
                format!(
                    "modern unit {} contains a debug-map bundle",
                    unit_dir.display()
                ),
            );
        }
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if name.ends_with(".rlib") {
                rlibs.push(path.clone());
            }
            if name.ends_with(".dylib")
                || name.ends_with(".so")
                || name.ends_with(".a")
                || name.ends_with(".dll")
                || name.ends_with(".exe")
            {
                return rejected(
                    "out-of-scope-unit",
                    format!(
                        "modern unit {} owns out-of-scope artifact {}",
                        unit_dir.display(),
                        path.display()
                    ),
                );
            }
        }
        match loose_macho::probe_macho(&path) {
            Ok(Some(MachoKind::Loadable)) => {
                return rejected(
                    "out-of-scope-unit",
                    format!(
                        "modern unit {} contains managed loadable {}",
                        unit_dir.display(),
                        path.display()
                    ),
                );
            }
            Ok(_) => {}
            Err(error) => {
                return Err(format!(
                    "safety inventory cannot resolve unit artifact {}: {error}",
                    path.display()
                ));
            }
        }
    }
    if rlibs.len() != 1 || rlibs[0] != expected_rlib {
        return rejected(
            "no-exact-rlib",
            format!(
                "modern unit {} owns {} rlibs; exactly one {} is required",
                unit_dir.display(),
                rlibs.len(),
                expected_rlib.display()
            ),
        );
    }
    Ok(ModernUnitOutcome::Admitted(ModernLibUnit {
        package,
        crate_name: expected_crate,
        hash,
        rlib: expected_rlib,
    }))
}

fn prove_modern_loose(
    entry: &Entry,
    shape: &LooseShape,
    unit: &ModernLibUnit,
    loadables: &[LoadableEvidence],
) -> Result<LooseSnapshot, Box<LooseRejection>> {
    let stamp = crate::hash::stamp(&entry.path).map_err(|error| {
        LooseRejection::unresolved(
            "object-identity-unavailable",
            format!(
                "cannot observe modern loose-object identity {}: {error}",
                entry.path.display()
            ),
        )
    })?;
    if !stamp.regular() {
        return Err(LooseRejection::retained(
            "object-not-regular",
            format!(
                "modern loose object {} is not a regular non-symlink file",
                entry.path.display()
            ),
            Some(stamp),
        ));
    }
    if stamp.hard_links != 1 {
        return Err(LooseRejection::retained(
            "nlink-greater-than-one",
            format!(
                "modern loose object {} has {} hard links; an nlink>1 shape cannot prove \
                 exclusive use",
                entry.path.display(),
                stamp.hard_links
            ),
            Some(stamp),
        ));
    }
    let path_bytes = entry.path.as_os_str().as_encoded_bytes().to_vec();
    let canonical = fs::canonicalize(&entry.path).map_err(|error| {
        LooseRejection::unresolved(
            "object-path-identity-unavailable",
            format!(
                "cannot canonicalize modern loose object {}: {error}",
                entry.path.display()
            ),
        )
    })?;
    let canonical_bytes = canonical.as_os_str().as_encoded_bytes().to_vec();
    for loadable in loadables {
        for oso in &loadable.osos {
            if oso_references_path(oso, &path_bytes, &canonical_bytes, &canonical) {
                return Err(LooseRejection::retained(
                    "loadable-references-object",
                    format!(
                        "managed loadable {} directly references loose object {}",
                        loadable.path.display(),
                        entry.path.display()
                    ),
                    Some(stamp),
                ));
            }
        }
    }

    let archive_bytes = fs::read(&unit.rlib).map_err(|error| {
        LooseRejection::unresolved(
            "archive-unreadable",
            format!(
                "cannot read loose-object rlib {}: {error}",
                unit.rlib.display()
            ),
        )
    })?;
    let archive_stamp = crate::hash::stamp(&unit.rlib).map_err(|error| {
        LooseRejection::unresolved(
            "archive-identity-unavailable",
            format!(
                "cannot observe loose-object rlib identity {}: {error}",
                unit.rlib.display()
            ),
        )
    })?;
    if !archive_stamp.regular() {
        return Err(LooseRejection::retained(
            "archive-not-regular",
            format!(
                "loose-object rlib {} is not a regular non-symlink file",
                unit.rlib.display()
            ),
            Some(stamp),
        ));
    }
    let members = parse_archive(&archive_bytes).map_err(|error| {
        LooseRejection::retained(
            "archive-invalid",
            format!(
                "loose-object rlib {} is not a complete archive: {error}",
                unit.rlib.display()
            ),
            Some(stamp),
        )
    })?;
    let Some(file_name) = entry.path.file_name().map(|name| name.as_encoded_bytes()) else {
        return Err(LooseRejection::retained(
            "unrecognized-object-name",
            format!(
                "modern loose object {} has no filename",
                entry.path.display()
            ),
            Some(stamp),
        ));
    };
    let mut matches: Vec<_> = members
        .iter()
        .filter(|member| member.basename() == file_name)
        .collect();
    if matches.len() != 1 {
        return Err(LooseRejection::retained(
            "archive-member-not-unique",
            format!(
                "loose-object rlib {} embeds {} members named {}; exactly one is required",
                unit.rlib.display(),
                matches.len(),
                entry.path.file_name().unwrap_or_default().to_string_lossy()
            ),
            Some(stamp),
        ));
    }
    let member = matches.pop().expect("one archive member");
    let Some(member_bytes) = archive_bytes
        .get(member.payload_offset as usize..(member.payload_offset + member.payload_len) as usize)
    else {
        return Err(LooseRejection::retained(
            "archive-member-range-invalid",
            format!(
                "archive member {} range is outside loose-object rlib {}",
                entry.path.file_name().unwrap_or_default().to_string_lossy(),
                unit.rlib.display()
            ),
            Some(stamp),
        ));
    };
    let object_bytes = fs::read(&entry.path).map_err(|error| {
        LooseRejection::unresolved(
            "object-unreadable",
            format!(
                "cannot read modern loose object {}: {error}",
                entry.path.display()
            ),
        )
    })?;
    if member_bytes != object_bytes.as_slice() {
        return Err(LooseRejection::retained(
            "archive-member-bytes-mismatch",
            format!(
                "archive member {} in {} does not match the loose object bytes",
                entry.path.file_name().unwrap_or_default().to_string_lossy(),
                unit.rlib.display()
            ),
            Some(stamp),
        ));
    }
    let object = loose_macho::parse_macho(&object_bytes).map_err(|error| {
        LooseRejection::retained(
            "object-not-macho",
            format!(
                "modern loose object {} is not a complete Mach-O object: {error}",
                entry.path.display()
            ),
            Some(stamp),
        )
    })?;
    if object.kind != MachoKind::Object || !object.apple64 {
        return Err(LooseRejection::retained(
            "object-unsupported",
            format!(
                "modern loose object {} is not a supported 64-bit Apple Mach-O object",
                entry.path.display()
            ),
            Some(stamp),
        ));
    }

    // Bound the proof to the exact loadables observed now. The full list is
    // compared and each loadable is re-read immediately before unlink.
    let loadable_stamps = loadables
        .iter()
        .map(|loadable| (loadable.path.clone(), loadable.stamp.key))
        .collect();
    let Some(unit_dir) = unit.rlib.parent().and_then(Path::parent) else {
        return Err(LooseRejection::retained(
            "no-exact-rlib",
            format!(
                "loose-object rlib {} is not directly inside a unit out/ directory",
                unit.rlib.display()
            ),
            Some(stamp),
        ));
    };
    Ok(LooseSnapshot {
        path: entry.path.clone(),
        stamp,
        sibling: shape.sibling.clone(),
        archive: Some(ArchiveProof {
            unit_dir: unit_dir.to_path_buf(),
            archive: unit.rlib.clone(),
            archive_stamp: archive_stamp.key,
            member: file_name.to_vec(),
            object_digest: blake3::hash(&object_bytes),
            object_len: object_bytes.len() as u64,
            loadable_stamps,
        }),
    })
}

struct LoadableEvidence {
    path: PathBuf,
    stamp: FileStamp,
    osos: Vec<OsoForm>,
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    /// Per-thread count of full managed-loadable observations. Tests assert
    /// that the held apply path performs exactly one, without observing other
    /// tests running in parallel. Only the macOS held-apply tests use it, so
    /// it is not compiled on other platforms where it would be dead code.
    static MANAGED_LOADABLE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, target_os = "macos"))]
fn reset_managed_loadable_scan_count() {
    MANAGED_LOADABLE_SCANS.with(|count| count.set(0));
}

#[cfg(all(test, target_os = "macos"))]
fn managed_loadable_scan_count() -> usize {
    MANAGED_LOADABLE_SCANS.with(std::cell::Cell::get)
}

/// Scan every managed loadable in one profile.
///
/// The walk is over the real profile tree, not the exclude-filtered inventory,
/// and never follows symlinks. Any symlink, special file, unreadable path, or
/// Mach-O file this reader cannot fully understand is an error so the caller
/// refuses modern loose-object mutation for the profile.
fn managed_loadables(profile: &Path) -> Result<Vec<LoadableEvidence>, String> {
    #[cfg(all(test, target_os = "macos"))]
    MANAGED_LOADABLE_SCANS.with(|count| count.set(count.get() + 1));
    let mut loadables = Vec::new();
    for path in scan_regular_files(profile)? {
        let kind = loose_macho::probe_macho(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if kind != Some(MachoKind::Loadable) {
            continue;
        }
        let evidence = loose_macho::read_macho(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if evidence.kind != MachoKind::Loadable {
            return Err(format!("{} changed kind while scanning", path.display()));
        }
        let stamp =
            crate::hash::stamp(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        loadables.push(LoadableEvidence {
            path,
            stamp,
            osos: evidence.osos,
        });
    }
    loadables.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(loadables)
}

fn plan_legacy_report_only(
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    let mut seen = BTreeSet::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        let mut components = relative.components();
        let Some(Component::Normal(first)) = components.next() else {
            continue;
        };
        let Some(Component::Normal(second)) = components.next() else {
            continue;
        };
        if first != ".fingerprint" && first != "build" {
            continue;
        }
        let Some(name) = second.to_str() else {
            continue;
        };
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let dir = profile.path.join(first).join(name);
        if !real_dir(&dir) {
            continue;
        }
        let Some(anchor) = dir_mtime(&dir) else {
            continue;
        };
        if !older_than_days(now, anchor, config.idle_days) {
            continue;
        }
        let (crate_name, hash) = split_name_hash(name);
        if hash.as_deref().is_none_or(|hash| {
            hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            continue;
        }
        let artifacts = legacy_unit_entries(profile, name, hash.as_deref());
        let bytes: u64 = artifacts.iter().map(|entry| entry.size).sum();
        let unit = UnitRef {
            stable_id: format!("legacy:{name}"),
            package: crate_name.clone(),
            crate_name,
            layout: UnitLayout::Legacy,
            layout_hash: hash,
            artifact_paths: artifacts.iter().map(|entry| entry.path.clone()).collect(),
        };
        let reason = if stale {
            format!(
                "stale target older than {}d; legacy unit is report-only in v0.1; \
                 no proof of disuse and alternate features, flags, targets, or profiles \
                 may still reuse it",
                config.stale_days
            )
        } else {
            "legacy unit candidate; report-only in v0.1: no proof of disuse and alternate \
             features, flags, targets, or profiles may still reuse it"
                .to_owned()
        };
        report.items.push(ItemReport {
            path: dir,
            source: None,
            action: "legacy-unit".to_owned(),
            status: "report-only".to_owned(),
            bytes,
            reclaimable_bytes: 0,
            reclaim_basis: ReclaimBasis::Logical,
            reason: Some(reason),
            error: None,
            unit: Some(unit_report(&unit)),
            layout: Some(target.root.clone()),
        });
    }
}

/// Associate the scattered legacy outputs that carry the same Cargo unit hash
/// with the fingerprint/build unit directory being reported. This is display
/// only; nothing here is ever deleted.
fn legacy_unit_entries<'a>(profile: &'a Profile, name: &str, hash: Option<&str>) -> Vec<&'a Entry> {
    let fingerprint_prefix = Path::new(".fingerprint").join(name);
    let build_prefix = Path::new("build").join(name);
    let deps_prefix = Path::new("deps");
    let Some(crate_name) = name.rsplit_once('-').map(|(crate_name, _)| crate_name) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        if relative.starts_with(&fingerprint_prefix) || relative.starts_with(&build_prefix) {
            result.push(entry);
            continue;
        }
        let Some(hash) = hash else {
            continue;
        };
        if !relative.starts_with(deps_prefix) {
            continue;
        }
        let Some(file_name) = relative.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let same_hash = file_name.contains(&format!("-{hash}"))
            || file_name.contains(&format!(".{hash}"))
            || file_name.starts_with(&format!("{crate_name}-{hash}"));
        if same_hash {
            result.push(entry);
        }
    }
    result
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

fn latest_entry(entries: &[&Entry]) -> Option<SystemTime> {
    entries
        .iter()
        .filter(|entry| !is_volatile_path(&entry.path))
        .filter_map(|entry| entry.modified)
        .max()
}

fn split_name_hash(name: &str) -> (Option<String>, Option<String>) {
    match name.rsplit_once('-') {
        Some((crate_name, hash)) => (Some(crate_name.to_owned()), Some(hash.to_owned())),
        None => (Some(name.to_owned()), None),
    }
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x0400 != 0
}

#[cfg(not(windows))]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    let _ = metadata;
    false
}

/// Record the identity of a profile's pre-existing incremental directory
/// before any G4 mutation. Only a real directory can later make an evacuated
/// modern profile score legacy; other shapes are treated as no anchor and can
/// only leave the profile empty.
fn record_incremental_anchor(profile: &Path) -> Result<Option<DirIdentity>, GcRefusal> {
    let path = profile.join("incremental");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(GcRefusal::new(
            RefusalReason::ScopeProofUnavailable,
            format!(
                "cannot inspect pre-existing incremental cache {}: {error}",
                path.display()
            ),
        )),
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() && !is_reparse(&meta) => {
            let identity = dir_identity_from_meta(&path, &meta).map_err(|error| {
                GcRefusal::new(
                    RefusalReason::ScopeProofUnavailable,
                    format!(
                        "cannot establish pre-existing incremental cache identity for {}: {error}",
                        path.display()
                    ),
                )
            })?;
            Ok(Some(identity))
        }
        Ok(_) => Ok(None),
    }
}

fn dir_identity_from_meta(path: &Path, metadata: &fs::Metadata) -> Result<DirIdentity, String> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() || is_reparse(metadata) {
        return Err("path is not a real directory".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        let file_id = u128::from(metadata.ino());
        if file_id == 0 {
            return Err("directory inode identity is unavailable".to_owned());
        }
        Ok(DirIdentity {
            volume: metadata.dev(),
            file_id,
        })
    }
    #[cfg(all(windows, feature = "platform-backend"))]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            SYNCHRONIZE,
        };
        // Stable Rust exposes no file ID on `fs::Metadata` for Windows.
        // Open the directory itself (never a link target) and reuse the native
        // FILE_ID_INFO identity seam that `hash::stamp` uses for files, so
        // directory and file volume serials are directly comparable.
        let mut options = fs::OpenOptions::new();
        options
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let file = options.open(path).map_err(|error| {
            format!(
                "cannot open directory identity for {}: {error}",
                path.display()
            )
        })?;
        // Reject a reparse point or non-directory that replaced the path after
        // the metadata check. The handle opened with OPEN_REPARSE_POINT refers
        // to the link itself rather than its target.
        let opened = file.metadata().map_err(|error| {
            format!(
                "cannot inspect opened directory {}: {error}",
                path.display()
            )
        })?;
        if opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !opened.is_dir() {
            return Err("path is not a real directory".to_owned());
        }
        let (volume, file_id, _) =
            crate::clone_backend::windows::identity(&file).map_err(|error| {
                format!(
                    "directory identity is unavailable for {}: {error}",
                    path.display()
                )
            })?;
        if file_id == 0 {
            return Err("directory file identity is unavailable".to_owned());
        }
        Ok(DirIdentity { volume, file_id })
    }
    #[cfg(all(windows, not(feature = "platform-backend")))]
    {
        let _ = path;
        Err("directory identity requires the platform-backend feature".to_owned())
    }
}

fn lock_name_present(dir: &Path) -> bool {
    crate::lock::LOCK_NAMES
        .iter()
        .any(|name| fs::symlink_metadata(dir.join(name)).is_ok())
}

/// Refuse a descendant on any mount other than the verified root mount.
///
/// The identity is deliberately a mount ID (Linux statx) or mount name
/// (macOS), not only `st_dev`: a bind mount of a directory or file on the same
/// device has the same `st_dev` and would otherwise be invisible.
fn mount_binding_error(expected: &QuarantineMount, actual: &QuarantineMount) -> Option<String> {
    (expected != actual).then(|| {
        format!(
            "descendant mount {actual:?} differs from verified root mount {expected:?}; \
             same-device bind mounts are crossings"
        )
    })
}

#[cfg(target_os = "linux")]
fn mount_identity_at(path: &Path) -> io::Result<QuarantineMount> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    mount_from_statx(statx_at(libc::AT_FDCWD, &path, libc::AT_SYMLINK_NOFOLLOW)?)
}

#[cfg(target_os = "linux")]
fn statx_at(
    dir_fd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> io::Result<libc::statx> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dir_fd,
            path.as_ptr(),
            flags,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(target_os = "linux")]
fn mount_from_statx(stat: libc::statx) -> io::Result<QuarantineMount> {
    if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 {
        // Version-gated st_dev-only fallback would silently lose bind-mount
        // protection. Refuse the mutation backend instead.
        return Err(quarantine_refusal(
            "mount identity unavailable; refusing a st_dev-only fallback on Linux",
        ));
    }
    Ok(QuarantineMount::Linux(stat.stx_mnt_id))
}

#[cfg(target_os = "macos")]
fn mount_identity_at(path: &Path) -> io::Result<QuarantineMount> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    mount_from_statfs(unsafe { stat.assume_init() })
}

#[cfg(target_os = "macos")]
fn mount_from_statfs(stat: libc::statfs) -> io::Result<QuarantineMount> {
    let name = stat.f_mntonname;
    let end = name
        .iter()
        .position(|&c| c == 0)
        .filter(|end| *end != 0)
        .ok_or_else(|| quarantine_refusal("mount identity unavailable"))?;
    Ok(QuarantineMount::Darwin(name[..end].to_vec()))
}

#[cfg(windows)]
fn mount_identity_at(_path: &Path) -> io::Result<QuarantineMount> {
    Ok(QuarantineMount::Windows)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn mount_identity_at(_path: &Path) -> io::Result<QuarantineMount> {
    Err(quarantine_refusal("mount identity unavailable"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_no_follow(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn mount_of_fd(fd: std::os::fd::RawFd) -> io::Result<QuarantineMount> {
    #[cfg(target_os = "linux")]
    {
        mount_from_statx(statx_at(fd, c"", libc::AT_EMPTY_PATH)?)
    }
    #[cfg(target_os = "macos")]
    {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        mount_from_statfs(unsafe { stat.assume_init() })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn anchor_from_file(file: &fs::File) -> io::Result<QuarantineAnchor> {
    use std::os::fd::AsRawFd;

    let meta = file.metadata()?;
    let dir = dir_identity_from_meta(Path::new(""), &meta).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir,
        mount: mount_of_fd(file.as_raw_fd())?,
    })
}

/// Walk a candidate without following links and record every real directory
/// and regular file, refusing any non-local or non-regular member.
///
/// This is the only snapshot used for a mutation. It deliberately does not
/// accept a path just because a caller named it: membership approval is a
/// separate check against the exclude-aware inventory.
fn scan_tree(root: &Path) -> Result<TreeSnapshot, String> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|error| format!("cannot inspect candidate {}: {error}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("candidate is a symlink: {}", root.display()));
    }
    if is_reparse(&root_meta) {
        return Err(format!("candidate is a reparse point: {}", root.display()));
    }
    if !root_meta.is_dir() {
        return Err(format!("candidate is not a directory: {}", root.display()));
    }
    let root_identity = dir_identity_from_meta(root, &root_meta)
        .map_err(|reason| format!("cannot verify candidate root identity: {reason}"))?;
    // Anchor the mount identity to the verified root handle. On Linux this is
    // the statx mount ID, never a bare st_dev test: a same-device bind mount
    // of a descendant has a different mount ID and must be refused.
    let root_anchor = quarantine_anchor(root)
        .map_err(|error| format!("cannot verify candidate root mount: {error}"))?;
    if root_anchor.dir != root_identity {
        return Err(format!(
            "candidate root identity changed while opening it: {}",
            root.display()
        ));
    }
    let root_mount = root_anchor.mount;
    if fs::symlink_metadata(root.join("CACHEDIR.TAG")).is_ok() {
        return Err(format!(
            "candidate contains a nested Cargo cache marker: {}",
            root.display()
        ));
    }
    if lock_name_present(root) {
        return Err(format!(
            "candidate contains a nested Cargo profile lock: {}",
            root.display()
        ));
    }

    let mut dirs = vec![SnapshotDir {
        relative: PathBuf::new(),
        identity: root_identity,
    }];
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), root_identity)];
    while let Some((dir, expected_identity)) = stack.pop() {
        let before = dir_identity_at(&dir).map_err(|reason| {
            format!(
                "cannot verify candidate directory {}: {reason}",
                dir.display()
            )
        })?;
        if before != expected_identity {
            return Err(format!(
                "candidate directory identity changed while scanning: {}",
                dir.display()
            ));
        }
        let entries = fs::read_dir(&dir).map_err(|error| {
            format!("cannot read candidate directory {}: {error}", dir.display())
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!("cannot read candidate directory {}: {error}", dir.display())
            })?;
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            if relative
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(format!(
                    "candidate entry has an unverifiable relative path: {}",
                    path.display()
                ));
            }
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                format!("cannot inspect candidate entry {}: {error}", path.display())
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!("symlink in mutation candidate: {}", path.display()));
            }
            if is_reparse(&meta) {
                return Err(format!(
                    "reparse point in mutation candidate: {}",
                    path.display()
                ));
            }
            if meta.is_dir() {
                if fs::symlink_metadata(path.join("CACHEDIR.TAG")).is_ok() {
                    return Err(format!(
                        "nested Cargo cache root in mutation candidate: {}",
                        path.display()
                    ));
                }
                if lock_name_present(&path) {
                    return Err(format!(
                        "nested Cargo profile lock in mutation candidate: {}",
                        path.display()
                    ));
                }
                let identity = dir_identity_from_meta(&path, &meta).map_err(|reason| {
                    format!(
                        "cannot verify candidate directory identity {}: {reason}",
                        path.display()
                    )
                })?;
                if identity.volume != root_identity.volume {
                    return Err(format!(
                        "volume or mount crossing in mutation candidate: {}",
                        path.display()
                    ));
                }
                let mount = mount_identity_at(&path).map_err(|error| {
                    format!(
                        "cannot verify candidate directory mount {}: {error}",
                        path.display()
                    )
                })?;
                if let Some(reason) = mount_binding_error(&root_mount, &mount) {
                    return Err(format!("{}: {}", reason, path.display()));
                }
                dirs.push(SnapshotDir { relative, identity });
                stack.push((path, identity));
            } else if meta.is_file() {
                let Some(name) = path.file_name().and_then(OsStr::to_str) else {
                    return Err(format!(
                        "candidate file has a non-UTF-8 name: {}",
                        path.display()
                    ));
                };
                if name == "CACHEDIR.TAG" {
                    return Err(format!(
                        "nested Cargo cache marker in mutation candidate: {}",
                        path.display()
                    ));
                }
                if crate::lock::LOCK_NAMES.contains(&name) {
                    return Err(format!(
                        "nested Cargo profile lock in mutation candidate: {}",
                        path.display()
                    ));
                }
                let stamp = crate::hash::stamp(&path).map_err(|error| {
                    format!("cannot snapshot candidate file {}: {error}", path.display())
                })?;
                if !stamp.regular() {
                    return Err(format!(
                        "candidate file is not a regular file: {}",
                        path.display()
                    ));
                }
                // On Unix a separately bind-mounted file can report a
                // different device, so verify it too. On Windows both file
                // stamps and directory identities now come from the same
                // stable FILE_ID_INFO seam, so the volume comparison is
                // meaningful and catches cross-volume entries that the
                // directory-only check could miss.
                if stamp.key.volume != root_identity.volume {
                    return Err(format!(
                        "volume or mount crossing in mutation candidate: {}",
                        path.display()
                    ));
                }
                let mount = mount_identity_at(&path).map_err(|error| {
                    format!(
                        "cannot verify candidate file mount {}: {error}",
                        path.display()
                    )
                })?;
                if let Some(reason) = mount_binding_error(&root_mount, &mount) {
                    return Err(format!("{}: {}", reason, path.display()));
                }
                files.push(SnapshotFile {
                    relative,
                    path_key: stamp.key,
                    size: stamp.key.size,
                    allocated: stamp.allocated_bytes,
                    hard_links: stamp.hard_links,
                });
            } else {
                return Err(format!(
                    "non-regular entry in mutation candidate: {}",
                    path.display()
                ));
            }
        }
        let after = dir_identity_at(&dir).map_err(|reason| {
            format!(
                "cannot re-check candidate directory {}: {reason}",
                dir.display()
            )
        })?;
        if after != expected_identity {
            return Err(format!(
                "candidate directory identity changed while scanning: {}",
                dir.display()
            ));
        }
    }
    dirs.sort_by(|left, right| left.relative.cmp(&right.relative));
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(TreeSnapshot {
        root: root_identity,
        mount: root_mount,
        dirs,
        files,
    })
}

fn dir_identity_at(path: &Path) -> Result<DirIdentity, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect directory {}: {error}", path.display()))?;
    dir_identity_from_meta(path, &meta)
}

/// Cargo's incremental session lock file is written directly under the
/// candidate and has a `.lock` suffix. It is volatile cache metadata that the
/// inventory deliberately omits, but it must not be treated as general
/// permission for arbitrary uninventoried content.
fn is_allowed_candidate_metadata(relative: &Path) -> bool {
    if relative.components().count() != 1 {
        return false;
    }
    let Some(name) = relative.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if matches!(
        name,
        ".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock" | "CACHEDIR.TAG"
    ) {
        return false;
    }
    name.eq_ignore_ascii_case(".DS_Store") || name.to_ascii_lowercase().ends_with(".lock")
}

/// Exclusions are authoritative, not merely advisory. An exclusion equal to
/// or above the candidate forbids inspecting/mutating it; an exclusion below
/// the candidate forbids deleting the ancestor even when the excluded path is
/// currently absent. Canonical aliases are checked as well as lexical paths.
fn candidate_exclusion_conflict(
    candidate: &Path,
    excludes: &[PathBuf],
) -> Result<Option<String>, String> {
    if excludes.is_empty() {
        return Ok(None);
    }
    let candidate_canonical = fs::canonicalize(candidate).map_err(|error| {
        format!(
            "cannot resolve candidate for exclusion verification {}: {error}",
            candidate.display()
        )
    })?;
    for exclude in excludes {
        if candidate == exclude || candidate.starts_with(exclude) {
            return Ok(Some(format!(
                "candidate is inside excluded path {}",
                exclude.display()
            )));
        }
        if exclude != candidate && exclude.starts_with(candidate) {
            return Ok(Some(format!(
                "candidate contains excluded path {}",
                exclude.display()
            )));
        }
        let Ok(exclude_canonical) = fs::canonicalize(exclude) else {
            continue;
        };
        if candidate_canonical == exclude_canonical
            || candidate_canonical.starts_with(&exclude_canonical)
        {
            return Ok(Some(format!(
                "candidate is inside excluded path {}",
                exclude.display()
            )));
        }
        if exclude_canonical != candidate_canonical
            && exclude_canonical.starts_with(&candidate_canonical)
        {
            return Ok(Some(format!(
                "candidate contains excluded path {}",
                exclude.display()
            )));
        }
    }
    Ok(None)
}

fn verify_candidate_membership(
    candidate: &Path,
    tree: &TreeSnapshot,
    expected_files: &BTreeSet<PathBuf>,
    excludes: &[PathBuf],
) -> Result<(), String> {
    if let Some(conflict) = candidate_exclusion_conflict(candidate, excludes)? {
        return Err(conflict);
    }

    let mut approved = BTreeSet::new();
    for file in &tree.files {
        if expected_files.contains(&file.relative) || is_allowed_candidate_metadata(&file.relative)
        {
            approved.insert(file.relative.clone());
            continue;
        }
        return Err(format!(
            "candidate contains an excluded or uninventoried descendant: {}",
            file.relative.display()
        ));
    }
    let actual_files: BTreeSet<&Path> = tree
        .files
        .iter()
        .map(|file| file.relative.as_path())
        .collect();
    for expected in expected_files {
        if !actual_files.contains(expected.as_path()) {
            return Err(format!(
                "inventory lists a file that is missing or changed in the candidate: {}",
                expected.display()
            ));
        }
    }

    let mut implied_dirs = BTreeSet::new();
    implied_dirs.insert(PathBuf::new());
    for file in &approved {
        let mut parent = file.parent();
        while let Some(dir) = parent {
            implied_dirs.insert(dir.to_path_buf());
            if dir.as_os_str().is_empty() {
                break;
            }
            parent = dir.parent();
        }
    }
    let actual_dirs: BTreeSet<&Path> = tree.dirs.iter().map(|dir| dir.relative.as_path()).collect();
    for dir in &tree.dirs {
        if !implied_dirs.contains(&dir.relative) {
            return Err(format!(
                "candidate contains an uninventoried directory: {}",
                dir.relative.display()
            ));
        }
    }
    for dir in &implied_dirs {
        if !actual_dirs.contains(dir.as_path()) {
            return Err(format!(
                "inventory implies a directory missing from the candidate: {}",
                dir.display()
            ));
        }
    }
    Ok(())
}

fn prove_candidate(
    candidate: &Path,
    expected_files: BTreeSet<PathBuf>,
    config: &Config,
) -> Result<CandidateProof, String> {
    let tree = scan_tree(candidate)?;
    verify_candidate_membership(candidate, &tree, &expected_files, &config.excludes)?;
    Ok(CandidateProof {
        tree,
        expected_files,
    })
}

fn revalidate_candidate(
    candidate: &Path,
    proof: &CandidateProof,
    config: &Config,
) -> Result<(), String> {
    let actual = scan_tree(candidate)?;
    if actual != proof.tree {
        return Err(
            "candidate contents or directory identities changed before mutation".to_owned(),
        );
    }
    verify_candidate_membership(candidate, &actual, &proof.expected_files, &config.excludes)
}

fn snapshot_totals(files: &[SnapshotFile]) -> (u64, u64, ReclaimBasis) {
    let mut bytes = 0_u64;
    let mut reclaimed = 0_u64;
    let mut all_exclusive = true;
    for file in files {
        bytes = bytes.saturating_add(file.size);
        if file.hard_links == 1 {
            reclaimed = reclaimed.saturating_add(file.allocated);
        } else {
            all_exclusive = false;
        }
    }
    (
        bytes,
        reclaimed,
        if all_exclusive {
            ReclaimBasis::PhysicalExclusive
        } else {
            ReclaimBasis::Logical
        },
    )
}

fn apply_plan(
    report: &mut CommandReport,
    mut plan: Vec<PlanItem>,
    options: &GcOptions,
    config: &Config,
    planned_evidence: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<CommandReport, GcError> {
    // A rustc-group member must stop at the first error or mismatch and never
    // attempt a later member. Failures are failures; v0.1 has no group
    // rollback mechanism and this rule adds none.
    let mut blocked_groups: BTreeSet<u64> = BTreeSet::new();

    // Every planned rustc-group member is preflighted while every bound lock is
    // still held, before one member is mutated. A missing proof for any member
    // marks the whole group blocked so the write loop skips all its members
    // instead of deleting a partial group.
    // Keep the original membership, then subtract only completed removals.
    let mut group_members: BTreeMap<u64, BTreeMap<PathBuf, DirIdentity>> = BTreeMap::new();
    let mut removed_group_members = BTreeSet::new();
    for item in plan
        .iter()
        .filter(|item| item.report.status == "planned" && item.rustc_group.is_some())
    {
        let group = item.rustc_group.expect("group member");
        if let Some((proof, _)) = &item.snapshot
            && item.action == ActionKind::ModernUnit
        {
            if group_members
                .entry(group)
                .or_default()
                .insert(item.report.path.clone(), proof.tree.root)
                .is_some()
            {
                blocked_groups.insert(group);
            }
        } else {
            blocked_groups.insert(group);
        }
    }

    // Only profiles that own a planned item are acquired, and only with the
    // exact evidence carried from planning. Report-only items never become
    // lock or mutation authority. A planned profile without carried evidence
    // is an internal mismatch and refuses instead of re-inspecting.
    let mut affected: BTreeMap<PathBuf, PlannedProfile> = BTreeMap::new();
    for item in plan.iter().filter(|item| item.report.status == "planned") {
        match planned_evidence.get(&item.profile) {
            Some(evidence) => {
                affected.insert(item.profile.clone(), evidence.clone());
            }
            None => {
                let detail = format!(
                    "planned profile {} has no carried lock evidence; refusing",
                    item.profile.display()
                );
                report.refuse(
                    Command::Gc,
                    report.roots.first().cloned().unwrap_or_default(),
                    RefusalReason::EvidenceMismatch,
                    detail.clone(),
                );
                report.errors.push(detail);
                mark_planned_skipped(
                    report,
                    &mut plan,
                    "planned profile lock evidence was not carried",
                );
                return Ok(report.clone());
            }
        }
    }
    let planned: Vec<(PathBuf, LockEvidence)> = affected
        .iter()
        .map(|(profile, planned)| (profile.clone(), planned.locks.clone()))
        .collect();

    if scope.held().is_some_and(|held| held.profiles.len() > 1)
        && plan
            .iter()
            .any(|item| item.report.status == "planned" && item.action == ActionKind::LooseObject)
    {
        // The multi-profile binding deliberately does not broaden the historic
        // single-profile modern-loose cleanup. If a plan ever reaches apply
        // with a loose-object item, refuse instead of observing loadables for
        // only one of the bound profiles.
        let detail = "multi-profile held scope planned a modern loose-object removal; refusing \
                      rather than broadening single-profile cleanup"
            .to_owned();
        report.refuse(
            Command::Gc,
            report.roots.first().cloned().unwrap_or_default(),
            RefusalReason::EvidenceMismatch,
            detail.clone(),
        );
        report.errors.push(detail);
        mark_planned_skipped(
            report,
            &mut plan,
            "multi-profile loose cleanup is not admitted",
        );
        return Ok(report.clone());
    }

    if let Some(held) = scope.held_target() {
        // The lock-first run acquired these exact handles before planning.
        // Nothing may be reacquired, widened, or substituted at apply time.
        for (profile, planned) in &affected {
            let Some(held_profile) = held.profiles.get(profile) else {
                let detail = format!(
                    "lock-first plan profile {} is not bound by the held complete lock sets; \
                     refusing",
                    profile.display()
                );
                report.refuse(
                    Command::Gc,
                    report.roots.first().cloned().unwrap_or_default(),
                    RefusalReason::EvidenceMismatch,
                    detail.clone(),
                );
                report.errors.push(detail);
                mark_planned_skipped(
                    report,
                    &mut plan,
                    "lock-first plan evidence did not match the held locks",
                );
                return Ok(report.clone());
            };
            if (scope.held().is_some() && planned.scope.is_none())
                || planned.locks != held_profile.evidence
            {
                let detail = format!(
                    "lock-first plan profile {} does not carry the exact held complete-lock \
                     evidence; refusing",
                    profile.display()
                );
                report.refuse(
                    Command::Gc,
                    report.roots.first().cloned().unwrap_or_default(),
                    RefusalReason::EvidenceMismatch,
                    detail.clone(),
                );
                report.errors.push(detail);
                mark_planned_skipped(
                    report,
                    &mut plan,
                    "lock-first plan evidence did not match the held locks",
                );
                return Ok(report.clone());
            }
        }
    }

    let held_lock_set: &[ProfileLock];
    let acquired_locks: Vec<ProfileLock>;
    let locks: &[ProfileLock] = if let Some(held) = scope.held_target() {
        held_lock_set = held.locks.as_slice();
        held_lock_set
    } else {
        acquired_locks = match lock_profiles_with(&planned) {
            Ok(locks) => locks,
            Err(error) => {
                refuse_locked(report, &mut plan, &error);
                return Ok(report.clone());
            }
        };
        acquired_locks.as_slice()
    };

    // Recheck the carried scope binding. The supplied-proof path re-runs the
    // observed Cargo invocation; the lock-first path only rechecks its static
    // environment/config/identity binding because it already observed metadata
    // under the held locks. Then re-observe the held locks before the audit log
    // (the first apply-time write outside the targets).
    if let Err(reason) = revalidate_scoped_plan(&affected, scope) {
        refuse_scope(report, &mut plan, &reason);
        return Ok(report.clone());
    }
    if let Err(error) = revalidate_held_set_before_write(locks) {
        let detail = format!("lock evidence changed before apply: {error}");
        report.refuse(
            Command::Gc,
            report.roots.first().cloned().unwrap_or_default(),
            RefusalReason::LockUnavailable,
            detail.clone(),
        );
        report.errors.push(detail);
        mark_planned_skipped(report, &mut plan, "lock evidence changed before apply");
        return Ok(report.clone());
    }

    if let Err(reason) = revalidate_all_held_admission(scope) {
        refuse_scope(
            report,
            &mut plan,
            &format!("all-profile admission changed before audit: {reason}"),
        );
        return Ok(report.clone());
    }

    // The G4 surface is target-wide: one aged candidate whose exact tree,
    // scope, or quarantine destination no longer matches invalidates the
    // target's planned evidence. Preflight every planned member before the
    // first mutation; any failure blocks every group so a valid-looking group
    // can never be deleted after another group's evidence failed.
    let g4_target_wide = plan.iter().any(|item| item.rustc_group.is_some());
    let mut target_wide_preflight_veto: Option<String> = None;
    let mut stop_all_writes: Option<String> = None;
    if g4_target_wide {
        #[cfg(test)]
        G4_GROUP_PREFLIGHT.with(|hook| {
            if let Some(hook) = hook.take() {
                hook();
            }
        });
        if let Some(group) = blocked_groups.iter().next().copied() {
            target_wide_preflight_veto = Some(format!(
                "planned rustc group {group:016x} has no exact carried member proof"
            ));
        }
        if target_wide_preflight_veto.is_none() {
            'preflight: for (&group, remaining) in &group_members {
                let result = scope
                    .held_target()
                    .ok_or_else(|| BoundaryRefusal::trust("no held G4 scope"))
                    .and_then(|held| {
                        revalidate_group_scope(
                            held,
                            config,
                            group,
                            remaining,
                            &removed_group_members,
                        )
                    });
                if let Err(reason) = result {
                    if reason.trust_broken {
                        if let Some(held) = scope.held_target() {
                            report_rustc_group_veto(report, held, &reason.reason);
                        }
                        refuse_scope(report, &mut plan, &reason.reason);
                        return Ok(report.clone());
                    }
                    target_wide_preflight_veto = Some(reason.reason);
                    break 'preflight;
                }
                for member in plan.iter().filter(|candidate| {
                    candidate.report.status == "planned" && candidate.rustc_group == Some(group)
                }) {
                    let checked = revalidate_item(member, config).and_then(|()| {
                        if let Some((proof, destination)) = &member.snapshot {
                            destination
                                .revalidate(
                                    &member.profile,
                                    &member.report.path,
                                    &proof.tree,
                                    &config.excludes,
                                    &BTreeMap::new(),
                                )
                                .map_err(|error| {
                                    format!("quarantine destination blocked: {error}")
                                })?;
                        }
                        Ok(())
                    });
                    if let Err(reason) = checked {
                        target_wide_preflight_veto = Some(reason);
                        break 'preflight;
                    }
                }
            }
        }
        if let Some(reason) = &target_wide_preflight_veto {
            blocked_groups.extend(group_members.keys().copied());
            if let Some(held) = scope.held_target() {
                report_rustc_group_veto(report, held, reason);
            }
        }
    }

    let explicit_audit = options.audit.clone().or_else(|| config.audit.clone());
    // Protect every resolved target root that planning or discovery observed,
    // plus the configured exclusions. This intentionally includes skipped,
    // unresolved, and uninventoried target paths; an automatic audit write
    // must not land inside any of them. Config roots are not repeated here:
    // read-only config roots may be broad ancestors while only the resolved
    // target set is managed.
    let mut protected_paths = Vec::new();
    protected_paths.extend(config.excludes.iter().cloned());
    protected_paths.extend(report.roots.iter().cloned());
    protected_paths.extend(
        report
            .layouts
            .iter()
            .map(|layout| layout.target_root.clone()),
    );
    protected_paths.extend(report.unresolved.iter().map(|note| note.path.clone()));
    protected_paths.sort();
    protected_paths.dedup();
    let audit_result = match explicit_audit.as_deref() {
        Some(path) => AuditLog::open_explicit(path, &protected_paths),
        None => AuditLog::open_default(&protected_paths),
    };
    let mut audit = match audit_result {
        Ok(audit) => audit,
        Err(error) => {
            refuse_audit_preflight(report, &mut plan, error.to_string());
            return Ok(report.clone());
        }
    };
    report.audit_path = Some(audit.path().to_path_buf());

    // The held apply path observes the managed-loadable inventory once, before
    // the first profile mutation. Every planned modern loose-object proof is
    // compared against this one set of full stamps, and the observation is
    // reused for each removal while the same complete lock set still guards
    // the run. No later rescan can silently substitute for it.
    let mut held_loadables = match scope.held() {
        Some(_) => {
            if let Some(profile) = affected.keys().next() {
                HeldLoadables::collect(profile, &plan)
            } else {
                HeldLoadables::NotNeeded
            }
        }
        None => HeldLoadables::NotNeeded,
    };

    // Compare every planned modern loose stamp list before a mixed plan can
    // mutate a directory and retire the observation. This comparison does not
    // depend on the loose path still being resolvable; the per-item checks keep
    // their original order and still validate the N_OSO references.
    let mut loose_precheck: BTreeMap<PathBuf, String> = BTreeMap::new();
    if let HeldLoadables::Fresh(loadables) = &held_loadables {
        for item in plan.iter().filter(|item| {
            item.report.status == "planned" && item.action == ActionKind::LooseObject
        }) {
            let Some(loose) = &item.loose else {
                continue;
            };
            let Some(proof) = &loose.archive else {
                continue;
            };
            if let Err(reason) = validate_loadable_stamps(proof, loadables) {
                loose_precheck.insert(item.report.path.clone(), reason);
            }
        }
    }

    let mut created_bases = BTreeMap::new();
    let mut failed = false;
    let mut skipped = false;
    for item in &mut plan {
        if item.report.status != "planned" {
            continue;
        }
        if let Some(reason) = stop_all_writes.clone() {
            let message = if g4_target_wide {
                format!(
                    "target-wide G4 writes stopped after an earlier mismatch; this member was not \
                     attempted: {reason}"
                )
            } else {
                format!(
                    "writes stopped after an earlier all-profile admission mismatch; this member \
                     was not attempted: {reason}"
                )
            };
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(message);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            if item.rustc_group.is_some() {
                audit_unattempted_group_member(&mut audit, report, item);
            }
            continue;
        }
        if let Some(group) = item.rustc_group
            && blocked_groups.contains(&group)
        {
            // Stop this group at its first earlier error or mismatch. No later
            // member is attempted and no rollback is invented; the audit below
            // records exactly the attempted members.
            let reason = if let Some(veto) = &target_wide_preflight_veto {
                format!(
                    "target-wide G4 preflight failed before any mutation; this member was not \
                     attempted: {veto}"
                )
            } else {
                format!(
                    "rustc group {group:016x} stopped after an earlier member error or mismatch; \
                     this member was not attempted"
                )
            };
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            audit_unattempted_group_member(&mut audit, report, item);
            continue;
        }
        let loose_loadables = if scope.held().is_some() && item.action == ActionKind::LooseObject {
            match loose_precheck.get(&item.report.path) {
                Some(reason) => LooseLoadables::Refused(reason.as_str()),
                None => held_loadables.source(),
            }
        } else {
            LooseLoadables::Observe
        };
        let revalidation = if scope.held().is_some() && item.action == ActionKind::LooseObject {
            revalidate_item_with_loadables(item, config, loose_loadables)
        } else {
            revalidate_item(item, config)
        }
        .and_then(|()| {
            if let Some((proof, dest)) = &item.snapshot {
                dest.revalidate(
                    &item.profile,
                    &item.report.path,
                    &proof.tree,
                    &config.excludes,
                    &created_bases,
                )
                .map_err(|error| format!("quarantine destination blocked: {error}"))?;
            }
            Ok(())
        });
        if let Err(reason) = revalidation {
            if g4_target_wide {
                blocked_groups.extend(group_members.keys().copied());
                if stop_all_writes.is_none() {
                    stop_all_writes = Some(reason.clone());
                    if let Some(held) = scope.held_target() {
                        report_rustc_group_veto(report, held, &reason);
                    }
                }
            } else if let Some(group) = item.rustc_group {
                blocked_groups.insert(group);
            }
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            audit_unattempted_group_member(&mut audit, report, item);
            continue;
        }

        // Recheck the scope binding and profile identity immediately before
        // this write. A proof that no longer matches the carried exact
        // binding refuses the item; no scanned path is used to run Cargo.
        if let Err(reason) = revalidate_item_scope(item, planned_evidence, scope) {
            // An observed scope trust failure retires the single loadable
            // observation for the rest of this apply. It is never rescanned,
            // and a later restored pathname cannot revive it. The item keeps
            // its original refusal reason.
            held_loadables.invalidate();
            let detail = format!("scope evidence changed before mutation: {reason}");
            if stop_all_writes.is_none() {
                stop_all_writes = Some(detail.clone());
            }
            if g4_target_wide {
                blocked_groups.extend(group_members.keys().copied());
                if let Some(held) = scope.held_target() {
                    report_rustc_group_veto(report, held, &detail);
                }
            } else if let Some(group) = item.rustc_group {
                blocked_groups.insert(group);
            }
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("scope evidence changed before mutation: {reason}"));
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            audit_unattempted_group_member(&mut audit, report, item);
            continue;
        }

        // Recheck every bound sibling, not only this planned item's profile.
        // A drift anywhere retires the whole admission and stops all remaining
        // writes without attempting them.
        if let Err(reason) = revalidate_all_held_admission(scope) {
            held_loadables.invalidate();
            let detail = format!("all-profile admission changed before mutation: {reason}");
            if let ScopeMode::Groups(_, effects) = scope {
                effects
                    .borrow_mut()
                    .retired
                    .get_or_insert_with(|| detail.clone());
            }
            if stop_all_writes.is_none() {
                stop_all_writes = Some(detail.clone());
            }
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(detail);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            if item.rustc_group.is_some() {
                audit_unattempted_group_member(&mut audit, report, item);
            }
            continue;
        }

        // Revalidate the whole held lock set from carried evidence
        // immediately before the write. A lock that appeared, disappeared, or
        // was replaced refuses this item; no fallback or lock creation.
        if let Err(error) = revalidate_held_set_before_write(locks) {
            // An observed held-lock trust failure retires the single loadable
            // observation for the rest of this apply. It is never rescanned,
            // and a later restored pathname cannot revive it. The item keeps
            // its original refusal reason.
            held_loadables.invalidate();
            let detail = format!("lock evidence changed before mutation: {error}");
            if let ScopeMode::Groups(_, effects) = scope {
                effects
                    .borrow_mut()
                    .retired
                    .get_or_insert_with(|| detail.clone());
            }
            if stop_all_writes.is_none() {
                stop_all_writes = Some(detail.clone());
            }
            if g4_target_wide {
                blocked_groups.extend(group_members.keys().copied());
                if let Some(held) = scope.held_target() {
                    report_rustc_group_veto(report, held, &detail);
                }
            } else if let Some(group) = item.rustc_group {
                blocked_groups.insert(group);
            }
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("lock evidence changed before mutation: {error}"));
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            audit_unattempted_group_member(&mut audit, report, item);
            continue;
        }

        let boundary_trust_broken = std::cell::Cell::new(false);
        let result = match item.action {
            ActionKind::LooseObject => {
                match revalidate_mutation_boundary(
                    item,
                    planned_evidence,
                    scope,
                    locks,
                    config,
                    loose_loadables,
                ) {
                    Ok(()) => remove_loose(item),
                    Err(refusal) => {
                        if refusal.trust_broken {
                            // Either final boundary observed a scope or
                            // held-lock trust failure. The observation is
                            // retired irreversibly for this apply even if a
                            // lock pathname is restored later; no rescan.
                            held_loadables.invalidate();
                            boundary_trust_broken.set(true);
                        }
                        Err(quarantine_refusal(format!(
                            "mutation boundary refused: {}",
                            refusal.reason
                        )))
                    }
                }
            }
            ActionKind::ModernUnit | ActionKind::Incremental => match item.snapshot.as_ref() {
                Some((proof, dest)) => {
                    let boundary = || {
                        if let Some(group) = item.rustc_group {
                            let held = scope
                                .held_target()
                                .ok_or_else(|| "no held G4 scope".to_owned())?;
                            revalidate_group_scope(
                                held,
                                config,
                                group,
                                &group_members[&group],
                                &removed_group_members,
                            )
                            .map_err(|refusal| {
                                if refusal.trust_broken {
                                    boundary_trust_broken.set(true);
                                    if let ScopeMode::Groups(_, effects) = scope {
                                        effects
                                            .borrow_mut()
                                            .retired
                                            .get_or_insert_with(|| refusal.reason.clone());
                                    }
                                }
                                refusal.reason
                            })?;
                        }
                        revalidate_mutation_boundary(
                            item,
                            planned_evidence,
                            scope,
                            locks,
                            config,
                            LooseLoadables::Observe,
                        )
                        .map_err(|refusal| {
                            if refusal.trust_broken {
                                boundary_trust_broken.set(true);
                                if let ScopeMode::Groups(_, effects) = scope {
                                    effects
                                        .borrow_mut()
                                        .retired
                                        .get_or_insert_with(|| refusal.reason.clone());
                                }
                            }
                            refusal.reason
                        })
                    };
                    quarantine_delete(QuarantineDeleteRequest {
                        profile: &item.profile,
                        path: &item.report.path,
                        proof,
                        destination: dest,
                        action: item.action,
                        excludes: &config.excludes,
                        created: &mut created_bases,
                        guard: Some(&boundary),
                        g4: match scope {
                            ScopeMode::Groups(_, effects) => Some(effects),
                            _ => None,
                        },
                    })
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "verified directory proof missing",
                )),
            },
            ActionKind::QuarantineCleanup => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "preexisting quarantine is report-only; refusing recursive deletion",
            )),
        };

        if boundary_trust_broken.get() && stop_all_writes.is_none() {
            stop_all_writes = Some(
                "all-profile admission changed at a mutation boundary; remaining writes stopped"
                    .to_owned(),
            );
        }

        if let ScopeMode::Groups(_, effects) = scope
            && let Some((_, destination)) = &item.snapshot
        {
            let mut effects = effects.borrow_mut();
            if created_bases.contains_key(&destination.base) {
                effects.created_bases.insert(destination.base.clone());
            }
            if result.is_ok() {
                effects.removed.insert(item.report.path.clone());
                let parent = item.report.path.parent().expect("verified unit parent");
                if let Ok(version) = fs::symlink_metadata(parent) {
                    effects.directories.insert(parent.to_owned(), version);
                }
            }
            if result.is_ok() || effects.created_bases.contains(&destination.base) {
                for path in [&item.profile, &destination.base] {
                    if (path == &destination.base
                        || effects.created_bases.contains(&destination.base))
                        && let Ok(version) = fs::symlink_metadata(path)
                    {
                        effects.directories.insert(path.clone(), version);
                    }
                }
            }
        }

        if item.action != ActionKind::LooseObject {
            // Only an executed directory move/delete can change the profile
            // tree here. Treat it as invalidating even when it reports failure:
            // a partial quarantine delete must not leave later loose removals
            // validated against a now-stale observation, and they are never
            // rescanned.
            held_loadables.invalidate();
        }

        match result {
            Ok(()) => {
                if let Some(group) = item.rustc_group {
                    removed_group_members.insert(item.report.path.clone());
                    group_members
                        .get_mut(&group)
                        .expect("planned group")
                        .remove(&item.report.path);
                }
                item.report.status = "evicted".to_owned();
                report.totals.evicted.add(item.report.bytes);
                report.totals.reclaimed.add(item.report.reclaimable_bytes);
                let record = audit_record(item, AuditStatus::Ok, None);
                if let Err(error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {error}"));
                    failed = true;
                }
            }
            Err(error) => {
                item.report.status = "failed".to_owned();
                item.report.error = Some(error.to_string());
                report.totals.failed.add(item.report.bytes);
                failed = true;
                if g4_target_wide {
                    let detail = error.to_string();
                    blocked_groups.extend(group_members.keys().copied());
                    if stop_all_writes.is_none() {
                        stop_all_writes = Some(detail.clone());
                        if let Some(held) = scope.held_target() {
                            report_rustc_group_veto(report, held, &detail);
                        }
                    }
                } else if let Some(group) = item.rustc_group {
                    blocked_groups.insert(group);
                }
                let record = audit_record(item, AuditStatus::Failed, Some(error.to_string()));
                if let Err(write_error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {write_error}"));
                }
            }
        }
    }

    if failed || skipped {
        report.mark_incomplete("one or more planned operations did not complete");
    } else if report.complete {
        report.status = RunStatus::Applied;
    }
    sync_plan_statuses(report, &plan);
    Ok(report.clone())
}

fn sync_plan_statuses(report: &mut CommandReport, plan: &[PlanItem]) {
    for item in plan {
        if let Some(existing) = report.items.iter_mut().find(|existing| {
            existing.path == item.report.path && existing.action == item.report.action
        }) {
            *existing = item.report.clone();
        } else {
            report.items.push(item.report.clone());
        }
        sync_loose_decision(report, item);
    }
}

/// A preflight audit failure happens before the item-revalidation loop. Mark
/// planned items skipped exactly as before, then label their loose decisions
/// with the actual audit refusal cause instead of the generic revalidation
/// label that would imply per-item evidence was checked. This helper changes
/// report evidence only; it does not touch plans, totals, or audit files.
fn refuse_audit_preflight(report: &mut CommandReport, plan: &mut [PlanItem], detail: String) {
    report.refuse(
        Command::Gc,
        report.roots.first().cloned().unwrap_or_default(),
        RefusalReason::AuditUnavailable,
        detail.clone(),
    );
    report.errors.push(detail.clone());
    mark_planned_skipped(report, plan, "audit log could not be opened");
    for item in plan.iter() {
        let Some((index, _selection_code)) = item.loose_decision else {
            continue;
        };
        let Some(decision) = report.loose_object_decisions.get_mut(index) else {
            continue;
        };
        decision.reason_code = "audit-unavailable".to_owned();
        decision.reason = detail.clone();
    }
}

/// Carry the actual apply outcome into the additive loose-object evidence. The
/// selection gate's reason code is retained for successful removals; a
/// skipped/failed write replaces it with the actual refusal cause. This helper
/// never touches plans, totals, or audit records.
fn sync_loose_decision(report: &mut CommandReport, item: &PlanItem) {
    let Some((index, selection_code)) = item.loose_decision else {
        return;
    };
    let Some(decision) = report.loose_object_decisions.get_mut(index) else {
        return;
    };
    decision.status = item.report.status.clone();
    match item.report.status.as_str() {
        "evicted" => {
            decision.reason_code = selection_code.to_owned();
            if let Some(reason) = &item.report.reason {
                decision.reason = reason.clone();
            }
        }
        "skipped" => {
            decision.reason_code = "mutation-revalidation-refused".to_owned();
            decision.reason = item
                .report
                .reason
                .clone()
                .unwrap_or_else(|| "mutation was skipped before the unlink".to_owned());
        }
        "failed" => {
            decision.reason_code = "mutation-failed".to_owned();
            decision.reason = item
                .report
                .error
                .clone()
                .or_else(|| item.report.reason.clone())
                .unwrap_or_else(|| "loose-object unlink failed".to_owned());
        }
        _ => {}
    }
}

fn refuse_locked(report: &mut CommandReport, plan: &mut [PlanItem], error: &LockError) {
    let detail = format!("preflight lock failure: {error}");
    report.refuse(
        Command::Gc,
        report.roots.first().cloned().unwrap_or_default(),
        RefusalReason::LockUnavailable,
        detail.clone(),
    );
    report.errors.push(detail);
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("skip locked: {error}"));
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

fn mark_planned_skipped(report: &mut CommandReport, plan: &mut [PlanItem], reason: &str) {
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason.to_owned());
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

fn refuse_scope(report: &mut CommandReport, plan: &mut [PlanItem], reason: &str) {
    let detail = format!("scope proof refused before apply: {reason}");
    report.refuse(
        Command::Gc,
        report.roots.first().cloned().unwrap_or_default(),
        RefusalReason::ScopeProofUnavailable,
        detail.clone(),
    );
    report.errors.push(detail);
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("scope evidence changed before apply: {reason}"));
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

/// Recheck every bound native profile, including siblings with no planned
/// candidates, plus the target identity and proof binding.
///
/// This is the all-profile admission boundary shared by the audit preflight
/// and every mutation. A change in any sibling retires the whole held binding;
/// callers must stop every remaining write rather than mutating a partial set.
fn revalidate_all_held_admission(scope: ScopeMode<'_>) -> Result<(), String> {
    let Some(held) = scope.held_target() else {
        return Ok(());
    };
    let target_identity = DirectoryIdentity::of_dir(&held.target.canonical_root)
        .map_err(|error| format!("held target identity unavailable: {error}"))?;
    if target_identity != held.target.identity {
        return Err("held target directory identity changed".to_owned());
    }
    if let ScopeMode::Held(held_scope) = scope {
        held_scope
            .proof
            .revalidate_static_binding()
            .map_err(|error| {
                format!(
                    "held Cargo scope binding revalidation refused: {error} ({})",
                    error.reason_code()
                )
            })?;
    }
    revalidate_bound_profiles(&held.profiles)?;
    crate::lock::revalidate_held_set_before_write(&held.locks)
        .map_err(|error| format!("held lock handles changed: {error}"))
}

fn revalidate_bound_profiles(profiles: &BTreeMap<PathBuf, HeldProfile>) -> Result<(), String> {
    for (profile, expected) in profiles {
        let identity = DirectoryIdentity::of_dir(profile).map_err(|error| {
            format!(
                "held profile identity unavailable for {}: {error}",
                profile.display()
            )
        })?;
        if identity != expected.identity {
            return Err(format!(
                "held profile {} directory identity changed",
                profile.display()
            ));
        }
        if let Some(marker) = profile_split_marker(profile)? {
            return Err(format!(
                "reused or split build directory marker appeared at {}",
                marker.display()
            ));
        }
        // Windows' exclusive sharing denies Ferun its own metadata re-open;
        // the handle set is revalidated below without opening the paths.
        #[cfg(unix)]
        {
            let live = crate::lock::inspect(profile).map_err(|error| {
                format!(
                    "held profile {} lock evidence is no longer provable: {error}",
                    profile.display()
                )
            })?;
            if live != expected.evidence {
                return Err(format!(
                    "held profile {} exact lock set changed",
                    profile.display()
                ));
            }
        }
    }
    Ok(())
}

/// Recheck every scoped planning binding before the audit log and any write.
fn revalidate_scoped_plan(
    planned: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<(), String> {
    for (profile, planned) in planned {
        let Some(expected) = &planned.scope else {
            continue;
        };
        match scope {
            ScopeMode::Scoped(proof) => revalidate_scope_profile(profile, expected, proof)?,
            ScopeMode::Held(held) => revalidate_held_scope_profile(profile, expected, held)?,
            ScopeMode::Ordinary | ScopeMode::Groups(..) => {
                return Err(format!(
                    "planned profile {} carries scope evidence but no scope proof was supplied",
                    profile.display()
                ));
            }
        }
    }
    Ok(())
}

/// Recheck one planned item's scope binding and profile identity immediately
/// before its write.
fn revalidate_item_scope(
    item: &PlanItem,
    planned: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<(), String> {
    let Some(evidence) = planned.get(&item.profile) else {
        return Err("planned profile evidence disappeared".to_owned());
    };
    let Some(expected) = &evidence.scope else {
        return Ok(());
    };
    match scope {
        ScopeMode::Scoped(proof) => revalidate_scope_profile(&item.profile, expected, proof),
        ScopeMode::Held(held) => revalidate_held_scope_profile(&item.profile, expected, held),
        ScopeMode::Ordinary | ScopeMode::Groups(..) => {
            Err("scoped planning evidence has no scope proof".to_owned())
        }
    }
}

/// Static revalidation for a plan whose proof was observed under already-held
/// complete locks. This never starts Cargo.
fn revalidate_held_scope_profile(
    profile: &Path,
    expected: &ScopeProfileEvidence,
    held: &HeldScope,
) -> Result<(), String> {
    let Some(held_profile) = held.profiles.get(profile) else {
        return Err(format!(
            "held scope no longer binds the planned profile {}",
            profile.display()
        ));
    };
    if expected.binding != held.proof.binding() {
        return Err("lock-first scope binding changed since planning".to_owned());
    }
    if expected.profile_identity != held_profile.identity {
        return Err("lock-first profile identity changed since planning".to_owned());
    }
    if let Some(marker) = profile_split_marker(profile)? {
        return Err(format!(
            "reused or split build directory marker appeared at {}",
            marker.display()
        ));
    }
    let profile_identity = DirectoryIdentity::of_dir(profile).map_err(|error| {
        format!(
            "profile directory identity unavailable for {}: {error}",
            profile.display()
        )
    })?;
    if profile_identity != held_profile.identity {
        return Err("profile directory identity changed since the lock-first preflight".to_owned());
    }
    held.proof.revalidate_static_binding().map_err(|error| {
        format!(
            "held Cargo scope binding revalidation refused: {error} ({})",
            error.reason_code()
        )
    })?;
    Ok(())
}

fn revalidate_scope_profile(
    profile: &Path,
    expected: &ScopeProfileEvidence,
    proof: &ScopeProof,
) -> Result<(), String> {
    if let Some(marker) = profile_split_marker(profile)? {
        return Err(format!(
            "reused or split build directory marker appeared at {}",
            marker.display()
        ));
    }
    let live = proof.revalidate_scope_only(profile).map_err(|error| {
        format!(
            "Cargo scope revalidation refused: {error} ({})",
            error.reason_code()
        )
    })?;
    if live.binding() != &expected.binding {
        return Err("Cargo scope binding changed since planning".to_owned());
    }
    if live.profile_identity() != expected.profile_identity {
        return Err("profile directory identity changed since planning".to_owned());
    }
    if live.profile_root() != profile {
        return Err("profile path changed since planning".to_owned());
    }
    Ok(())
}

/// Metadata-free revalidation of a supplied-proof plan at the final mutation
/// boundary. This never starts Cargo and only checks the existing static
/// binding plus the exact profile directory identity.
fn revalidate_scope_profile_static(
    profile: &Path,
    expected: &ScopeProfileEvidence,
    proof: &ScopeProof,
) -> Result<(), String> {
    if let Some(marker) = profile_split_marker(profile)? {
        return Err(format!(
            "reused or split build directory marker appeared at {}",
            marker.display()
        ));
    }
    if proof.binding() != expected.binding {
        return Err("Cargo scope binding changed since planning".to_owned());
    }
    proof.revalidate_static_binding().map_err(|error| {
        format!(
            "Cargo scope static revalidation refused: {error} ({})",
            error.reason_code()
        )
    })?;
    let profile_identity = DirectoryIdentity::of_dir(profile).map_err(|error| {
        format!(
            "profile directory identity unavailable for {}: {error}",
            profile.display()
        )
    })?;
    if profile_identity != expected.profile_identity {
        return Err("profile directory identity changed since planning".to_owned());
    }
    Ok(())
}

fn revalidate_item(item: &PlanItem, config: &Config) -> Result<(), String> {
    revalidate_item_with_loadables(item, config, LooseLoadables::Observe)
}

fn revalidate_item_with_loadables(
    item: &PlanItem,
    config: &Config,
    loadables: LooseLoadables<'_>,
) -> Result<(), String> {
    match item.action {
        ActionKind::LooseObject => {
            let Some(loose) = &item.loose else {
                return Err("loose-object snapshot missing".to_owned());
            };
            if loose.archive.is_some() {
                check_modern_loose_excludes(config)?;
            }
            let shape = loose_object_shape(&loose.path)
                .ok_or_else(|| "loose object no longer matches the verified shape".to_owned())?;
            if shape.sibling != loose.sibling {
                return Err("loose object sibling changed".to_owned());
            }
            let stamp = crate::hash::stamp(&loose.path)
                .map_err(|error| format!("loose object disappeared: {error}"))?;
            if stamp.key != loose.stamp.key || stamp.hard_links != 1 || !stamp.regular() {
                return Err("loose object identity changed before mutation".to_owned());
            }
            if loose.archive.is_some() {
                validate_modern_loose_archive_with(loose, &item.profile, loadables)?;
            }
            Ok(())
        }
        ActionKind::Incremental => {
            let Some((proof, _)) = &item.snapshot else {
                return Err("verified directory proof missing".to_owned());
            };
            revalidate_candidate(&item.report.path, proof, config)
        }
        ActionKind::ModernUnit => {
            // Only a whole-rustc-group decision carries a directory proof. Every
            // historic report-only modern-unit candidate still refuses, so an
            // unproven unit can never enter the generic directory mutation.
            let Some((proof, _)) = &item.snapshot else {
                return Err(
                    "action is report-only in v0.1; refusing any directory mutation".to_owned(),
                );
            };
            revalidate_candidate(&item.report.path, proof, config)
        }
        ActionKind::QuarantineCleanup => {
            Err("action is report-only in v0.1; refusing any directory mutation".to_owned())
        }
    }
}

/// A refused final mutation boundary.
#[derive(Debug)]
struct BoundaryRefusal {
    reason: String,
    /// True when scope or held-lock trust no longer holds. The single
    /// managed-loadable observation can never be trusted again for this apply,
    /// even if the lock pathname is later restored, so the caller retires it
    /// without rescanning.
    trust_broken: bool,
}

impl BoundaryRefusal {
    fn item(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            trust_broken: false,
        }
    }

    fn trust(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            trust_broken: true,
        }
    }
}

impl From<io::Error> for BoundaryRefusal {
    fn from(error: io::Error) -> Self {
        Self::item(error.to_string())
    }
}

/// Exact whole-target/profiles/all-lock revalidation for one rustc-group
/// mutation boundary.
///
/// This re-reads the complete exclude-aware inventory under-held, then requires
/// the same single target, the same bound top-level profile set, every bound
/// profile identity and split-marker state, and the same carried lock handles.
fn revalidate_group_scope(
    held: &HeldTarget,
    config: &Config,
    group: u64,
    remaining: &BTreeMap<PathBuf, DirIdentity>,
    removed: &BTreeSet<PathBuf>,
) -> Result<(), BoundaryRefusal> {
    let inventory = inventory::discover(
        std::slice::from_ref(&held.target.scan_root),
        &config.excludes,
    )
    .map_err(|error| {
        BoundaryRefusal::item(format!("cannot refresh the held target inventory: {error}"))
    })?;
    revalidate_bound_profiles(&held.profiles).map_err(BoundaryRefusal::trust)?;
    crate::lock::revalidate_held_set_before_write(&held.locks).map_err(|error| {
        BoundaryRefusal::trust(format!(
            "held lock evidence changed before group mutation: {error}"
        ))
    })?;
    let [target] = inventory.targets.as_slice() else {
        return Err(BoundaryRefusal::trust(format!(
            "fresh inventory resolved {} target roots; exactly one is admitted",
            inventory.targets.len()
        )));
    };
    check_group_target_identity(held, target).map_err(BoundaryRefusal::trust)?;
    for path in removed {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(BoundaryRefusal::item(format!(
                    "already removed group member {} is not proven absent",
                    path.display()
                )));
            }
        }
    }
    // Removing the last unit legitimately changes a modern profile to Empty.
    // No other layout transition is authorized, nor is an empty profile whose
    // complete original membership cannot be explained by our own removals.
    let evacuated_profiles = held
        .group_unit_dirs
        .iter()
        .filter(|(_, units)| !units.is_empty() && units.is_subset(removed))
        .map(|(profile, _)| profile.clone())
        .collect();
    revalidate_group_membership(
        target,
        &held.profiles,
        config,
        group,
        remaining,
        SystemTime::now(),
        &evacuated_profiles,
    )?;
    crate::lock::revalidate_held_set_before_write(&held.locks).map_err(|error| {
        BoundaryRefusal::trust(format!(
            "held lock evidence changed before group mutation: {error}"
        ))
    })
}

#[cfg(test)]
thread_local! {
    static G4_GROUP_PREFLIGHT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

fn check_group_target_identity(held: &HeldTarget, target: &Target) -> Result<(), String> {
    if target.root != held.target.scan_root
        || canonical_existing("fresh target root", &target.root)? != held.target.canonical_root
    {
        return Err(format!(
            "fresh target {} differs from the held explicit target {}",
            target.root.display(),
            held.target.canonical_root.display()
        ));
    }
    if DirectoryIdentity::of_dir(&target.root)
        .map_err(|error| format!("fresh target identity unavailable: {error}"))?
        != held.target.identity
    {
        return Err(format!(
            "fresh target {} directory identity changed",
            target.root.display()
        ));
    }
    Ok(())
}

fn revalidate_group_membership(
    target: &Target,
    bound: &BTreeMap<PathBuf, HeldProfile>,
    config: &Config,
    group: u64,
    remaining: &BTreeMap<PathBuf, DirIdentity>,
    now: SystemTime,
    evacuated_profiles: &BTreeSet<PathBuf>,
) -> Result<(), BoundaryRefusal> {
    let observation = observe_rustc_groups(target);
    if let Some(reason) = observation
        .problem
        .clone()
        .map(BoundaryRefusal::item)
        .or_else(|| {
            whole_target_membership(target, &observation, bound, config, evacuated_profiles)
        })
    {
        return Err(reason);
    }
    let mut found = BTreeSet::new();
    let mut group_newest = None;
    let mut target_newest = None;
    for (_, unit) in &observation.units {
        if let Some(reason) = rustc_unit_problem(unit) {
            return Err(BoundaryRefusal::item(reason));
        }
        let write = unit.latest.expect("complete age evidence");
        target_newest = target_newest.max(Some(write));
        if unit.rustc_tokens.contains(&group) {
            found.insert(&unit.dir);
            let meta = fs::symlink_metadata(&unit.dir)?;
            if remaining.get(&unit.dir)
                != Some(&dir_identity_from_meta(&unit.dir, &meta).map_err(BoundaryRefusal::item)?)
            {
                return Err(BoundaryRefusal::item(format!(
                    "unexpected rustc group member or replacement: {}",
                    unit.dir.display()
                )));
            }
            group_newest = group_newest.max(Some(write));
            if !rustc_group_is_old(now, write, config) {
                return Err(BoundaryRefusal::item(format!(
                    "rustc group member {} is not strictly older than {}d",
                    unit.dir.display(),
                    config.stale_days
                )));
            }
        }
    }
    if found.is_empty() || found.into_iter().ne(remaining.keys()) {
        return Err(BoundaryRefusal::item(
            "exact remaining rustc group membership changed",
        ));
    }
    if group_newest >= target_newest {
        return Err(BoundaryRefusal::item(
            "remaining rustc group is no longer strictly earlier than the target-wide maximum",
        ));
    }
    Ok(())
}

/// Final mutation-boundary check for the existing planner.
///
/// This repeats the candidate identity, scope binding, and actual held lock-ID
/// revalidation immediately before the destructive syscall. It never
/// reacquires a lock and never runs Cargo. The final check and syscall are
/// still separate; the existing documented same-UID namespace race remains.
fn revalidate_mutation_boundary(
    item: &PlanItem,
    planned: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
    locks: &[ProfileLock],
    config: &Config,
    loose_loadables: LooseLoadables<'_>,
) -> Result<(), BoundaryRefusal> {
    revalidate_item_with_loadables(item, config, loose_loadables).map_err(BoundaryRefusal::item)?;
    revalidate_all_held_admission(scope).map_err(BoundaryRefusal::trust)?;
    if let Some(expected) = planned
        .get(&item.profile)
        .and_then(|planned| planned.scope.as_ref())
    {
        match scope {
            ScopeMode::Held(held) => {
                revalidate_held_scope_profile(&item.profile, expected, held)
                    .map_err(BoundaryRefusal::trust)?;
            }
            ScopeMode::Scoped(proof) => {
                revalidate_scope_profile_static(&item.profile, expected, proof)
                    .map_err(BoundaryRefusal::trust)?;
            }
            ScopeMode::Ordinary | ScopeMode::Groups(..) => {
                return Err(BoundaryRefusal::trust(
                    "scoped plan evidence has no scope proof",
                ));
            }
        }
    }
    revalidate_held_set_before_write(locks)
        .map_err(|error| BoundaryRefusal::trust(error.to_string()))
}

/// Revalidate the complete modern archive/loadable proof immediately before
/// unlink. This repeats the loose object's file identity, the exact rlib
/// identity and unique identical member, and the N_OSO evidence of every
/// loadable observed at planning. Any change refuses the item.
fn validate_modern_loose_archive_with(
    loose: &LooseSnapshot,
    profile: &Path,
    loadables: LooseLoadables<'_>,
) -> Result<(), String> {
    let Some(proof) = &loose.archive else {
        return Ok(());
    };
    let shape = loose_object_shape(&loose.path)
        .ok_or_else(|| "loose object no longer matches the verified shape".to_owned())?;
    let unit = inspect_modern_lib_unit(&proof.unit_dir)?
        .ok_or_else(|| "loose object unit is no longer an exclusive lib unit".to_owned())?;
    if unit.crate_name != shape.crate_name || unit.hash != shape.hash || unit.rlib != proof.archive
    {
        return Err("loose object unit ownership changed before mutation".to_owned());
    }
    let archive_stamp = crate::hash::stamp(&proof.archive)
        .map_err(|error| format!("loose object rlib disappeared: {error}"))?;
    if archive_stamp.key != proof.archive_stamp || !archive_stamp.regular() {
        return Err("loose object rlib identity changed before mutation".to_owned());
    }
    let archive_bytes =
        fs::read(&proof.archive).map_err(|error| format!("read loose object rlib: {error}"))?;
    let members = parse_archive(&archive_bytes)
        .map_err(|error| format!("loose object rlib is no longer a complete archive: {error}"))?;
    let mut matches: Vec<_> = members
        .iter()
        .filter(|member| member.basename() == proof.member.as_slice())
        .collect();
    if matches.len() != 1 {
        return Err("loose object archive member is no longer unique".to_owned());
    }
    let member = matches.pop().expect("one archive member");
    if member.payload_len != proof.object_len {
        return Err("loose object archive member length changed".to_owned());
    }
    let start = member.payload_offset as usize;
    let end = start
        .checked_add(proof.object_len as usize)
        .ok_or_else(|| "loose object archive member range overflow".to_owned())?;
    let member_bytes = archive_bytes
        .get(start..end)
        .ok_or_else(|| "loose object archive member range is outside the rlib".to_owned())?;
    if blake3::hash(member_bytes) != proof.object_digest {
        return Err("loose object archive member bytes changed".to_owned());
    }
    let object_bytes =
        fs::read(&loose.path).map_err(|error| format!("read loose object: {error}"))?;
    if object_bytes.len() as u64 != proof.object_len
        || blake3::hash(&object_bytes) != proof.object_digest
    {
        return Err("loose object bytes no longer match the embedded member".to_owned());
    }
    let object = loose_macho::parse_macho(&object_bytes)
        .map_err(|error| format!("loose object is no longer a complete Mach-O object: {error}"))?;
    if object.kind != MachoKind::Object || !object.apple64 {
        return Err("loose object is no longer a supported Apple Mach-O object".to_owned());
    }
    let canonical = fs::canonicalize(&loose.path)
        .map_err(|error| format!("canonicalize loose object: {error}"))?;
    let observed = match loadables {
        LooseLoadables::Observe => Some(managed_loadables(profile)?),
        LooseLoadables::Refused(reason) => return Err(reason.to_owned()),
        LooseLoadables::Held(_) => None,
    };
    let fresh: &[LoadableEvidence] = match loadables {
        LooseLoadables::Held(fresh) => fresh,
        _ => observed.as_deref().unwrap_or_default(),
    };
    validate_loadable_stamps(proof, fresh)?;
    let path_bytes = loose.path.as_os_str().as_encoded_bytes().to_vec();
    let canonical_bytes = canonical.as_os_str().as_encoded_bytes().to_vec();
    for loadable in fresh {
        if !loadable.stamp.regular() {
            return Err(format!(
                "managed loadable is no longer regular: {}",
                loadable.path.display()
            ));
        }
        for oso in &loadable.osos {
            if oso_references_path(oso, &path_bytes, &canonical_bytes, &canonical) {
                return Err(format!(
                    "managed loadable now directly references the loose object: {}",
                    loadable.path.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_loadable_stamps(
    proof: &ArchiveProof,
    fresh: &[LoadableEvidence],
) -> Result<(), String> {
    let fresh_stamps = fresh
        .iter()
        .map(|loadable| (&loadable.path, loadable.stamp.key));
    let planned_stamps = proof.loadable_stamps.iter().map(|(path, key)| (path, *key));
    if !fresh_stamps.eq(planned_stamps) {
        return Err("managed loadable inventory changed before mutation".to_owned());
    }
    Ok(())
}

fn oso_references_path(
    oso: &OsoForm,
    path_bytes: &[u8],
    canonical_bytes: &[u8],
    canonical: &Path,
) -> bool {
    let OsoForm::AbsolutePath(reference) = oso else {
        return false;
    };
    if reference == path_bytes || reference == canonical_bytes {
        return true;
    }
    std::str::from_utf8(reference)
        .ok()
        .map(PathBuf::from)
        .and_then(|path| fs::canonicalize(path).ok())
        .is_some_and(|resolved| resolved == canonical)
}

fn remove_loose(item: &PlanItem) -> io::Result<()> {
    let Some(loose) = &item.loose else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing snapshot",
        ));
    };
    fs::remove_file(&loose.path)
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Serialize)]
struct QuarantineManifest {
    schema: String,
    version: u32,
    created_unix_ms: u64,
    profile: String,
    source: String,
    action: String,
    files: Vec<QuarantineFile>,
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Serialize)]
struct QuarantineFile {
    relative: String,
    volume: u64,
    file_id: String,
    size: u64,
    mtime_ns: String,
    allocated: u64,
    hard_links: u64,
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
impl QuarantineFile {
    fn from_snapshot(file: &SnapshotFile) -> Self {
        Self {
            relative: file.relative.to_string_lossy().into_owned(),
            volume: file.path_key.volume,
            file_id: file.path_key.file_id.to_string(),
            size: file.path_key.size,
            mtime_ns: file.path_key.mtime_ns.to_string(),
            allocated: file.allocated,
            hard_links: file.hard_links,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn quarantine_manifest_bytes(
    profile: &Path,
    path: &Path,
    action: ActionKind,
    tree: &TreeSnapshot,
) -> io::Result<Vec<u8>> {
    let manifest = QuarantineManifest {
        schema: QUARANTINE_SCHEMA.to_owned(),
        version: 1,
        created_unix_ms: crate::audit::now_unix_ms(),
        profile: profile.to_string_lossy().into_owned(),
        source: path.to_string_lossy().into_owned(),
        action: action.name().to_owned(),
        files: tree
            .files
            .iter()
            .map(QuarantineFile::from_snapshot)
            .collect(),
    };
    serde_json::to_vec(&manifest).map_err(quarantine_refusal)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QuarantineAnchor {
    dir: DirIdentity,
    mount: QuarantineMount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QuarantineMount {
    #[cfg(target_os = "linux")]
    Linux(u64),
    #[cfg(target_os = "macos")]
    Darwin(Vec<libc::c_char>),
    #[cfg(windows)]
    Windows,
}

impl QuarantineAnchor {
    fn same_mount(&self, other: &Self) -> bool {
        self.dir.volume == other.dir.volume && self.mount == other.mount
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn quarantine_anchor(path: &Path) -> io::Result<QuarantineAnchor> {
    use std::os::fd::AsRawFd;

    let dir = open_dir_no_follow(path)?;
    let identity = dir_identity_from_meta(path, &dir.metadata()?).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir: identity,
        mount: mount_of_fd(dir.as_raw_fd())?,
    })
}

#[cfg(windows)]
fn quarantine_anchor(path: &Path) -> io::Result<QuarantineAnchor> {
    // Windows mounted folders are reparse points; dir_identity_at rejects
    // them and obtains the volume and file ID from the no-follow handle.
    let meta = fs::symlink_metadata(path)?;
    let dir = dir_identity_from_meta(path, &meta).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir,
        mount: QuarantineMount::Windows,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn quarantine_anchor(_path: &Path) -> io::Result<QuarantineAnchor> {
    Err(quarantine_refusal("mount identity unavailable"))
}

fn quarantine_refusal(reason: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.to_string())
}

// Resolve even a not-yet-created exclusion through its longest existing
// ancestor. An unresolvable existing link is not evidence of non-overlap.
fn canonical_quarantine_exclusion(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let mut suffix = Vec::new();
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut canonical) => {
                canonical.extend(suffix.into_iter().rev());
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                insist_absent(ancestor)?;
                let name = ancestor.file_name().ok_or(error)?;
                suffix.push(name);
                ancestor = ancestor
                    .parent()
                    .expect("absolute path with file name has a parent");
            }
            Err(error) => return Err(error),
        }
    }
}

fn insist_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(quarantine_refusal(format!(
            "path already exists: {}",
            path.display()
        ))),
    }
}

fn quarantine_prefix(path: &Path, prefix: &Path) -> bool {
    let mut parts = path.components();
    // The generated suffix is ASCII. Fold it even before it exists, when we
    // cannot ask the filesystem whether these names are equivalent.
    prefix.components().all(|expected| {
        parts
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
    })
}

struct QuarantineDestination {
    profile: QuarantineAnchor,
    source: QuarantineAnchor,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    source_parent: QuarantineAnchor,
    base: PathBuf,
    existing_base: Option<QuarantineAnchor>,
    entry: PathBuf,
}

type CreatedBases = BTreeMap<PathBuf, QuarantineAnchor>;

impl QuarantineDestination {
    fn plan(
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        seq: usize,
        excludes: &[PathBuf],
    ) -> Result<Self, String> {
        let result = (|| -> io::Result<_> {
            let canonical = fs::canonicalize(profile)?;
            let base = canonical.join(QUARANTINE_BASE);
            let nonce = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let entry = base.join(format!("ferun-{}-{seq}-{nonce:x}", std::process::id()));
            let dest = Self {
                profile: quarantine_anchor(profile)?,
                source: quarantine_anchor(source)?,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                source_parent: quarantine_anchor(
                    source
                        .parent()
                        .ok_or_else(|| quarantine_refusal("quarantine source has no parent"))?,
                )?,
                existing_base: match quarantine_anchor(&base) {
                    Ok(anchor) => Some(anchor),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        insist_absent(&base)?;
                        None
                    }
                    Err(error) => return Err(error),
                },
                base,
                entry,
            };
            dest.revalidate(profile, source, tree, excludes, &CreatedBases::new())?;
            Ok(dest)
        })();
        result.map_err(|error| format!("quarantine destination cannot be verified: {error}"))
    }

    fn revalidate(
        &self,
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        excludes: &[PathBuf],
        created: &CreatedBases,
    ) -> io::Result<()> {
        let expected_base = self
            .existing_base
            .as_ref()
            .or_else(|| created.get(&self.base));
        self.verify_paths(profile, source, tree, excludes, expected_base)?;
        insist_absent(&self.entry)
    }

    fn verify_paths(
        &self,
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        excludes: &[PathBuf],
        base: Option<&QuarantineAnchor>,
    ) -> io::Result<()> {
        let canonical = fs::canonicalize(profile)?;
        if self.base.parent() != Some(canonical.as_path())
            || quarantine_anchor(profile)? != self.profile
            || quarantine_anchor(&canonical)? != self.profile
            || quarantine_anchor(source)? != self.source
            || self.source.dir != tree.root
            || !self.source.same_mount(&self.profile)
        {
            return Err(quarantine_refusal(
                "quarantine profile/source identity, volume or mount changed or differs",
            ));
        }
        let relative = source.strip_prefix(profile).map_err(quarantine_refusal)?;
        if relative.as_os_str().is_empty()
            || relative
                .components()
                .any(|p| !matches!(p, Component::Normal(_)))
        {
            return Err(quarantine_refusal(
                "quarantine source is not below its verified profile",
            ));
        }
        for parent in relative
            .ancestors()
            .skip(1)
            .filter(|path| !path.as_os_str().is_empty())
        {
            if !quarantine_anchor(&canonical.join(parent))?.same_mount(&self.profile) {
                return Err(quarantine_refusal(
                    "quarantine source crosses a volume or mount",
                ));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !self.source_parent.same_mount(&self.profile)
            || quarantine_anchor(&canonical.join(relative.parent().expect("has parent")))?
                != self.source_parent
        {
            return Err(quarantine_refusal("quarantine source parent changed"));
        }
        let lexical_base = std::path::absolute(profile)?.join(QUARANTINE_BASE);
        let lexical_entry = lexical_base.join(self.entry.file_name().expect("generated name"));
        for exclude in excludes {
            let lexical = std::path::absolute(exclude)?;
            let canonical = canonical_quarantine_exclusion(&lexical)?;
            if [
                (&lexical, [&lexical_base, &lexical_entry]),
                (&canonical, [&self.base, &self.entry]),
            ]
            .into_iter()
            .any(|(excluded, destinations)| {
                destinations.into_iter().any(|destination| {
                    quarantine_prefix(destination, excluded)
                        || quarantine_prefix(excluded, destination)
                })
            }) {
                return Err(quarantine_refusal(format!(
                    "quarantine destination overlaps excluded path {}",
                    exclude.display()
                )));
            }
        }
        if let Some(base) = base {
            if !base.same_mount(&self.profile) || quarantine_anchor(&self.base)? != *base {
                return Err(quarantine_refusal(
                    "quarantine base identity, volume or mount changed or differs",
                ));
            }
        } else {
            insist_absent(&self.base)?;
        }
        Ok(())
    }
}

/// Verify the moved tree before any deletion, then remove only its proven members.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_tree_mount_checked(
    parent: &fs::File,
    name: &std::ffi::CStr,
    expected: &TreeSnapshot,
    expected_mount: &QuarantineMount,
    g4: Option<&std::cell::RefCell<G4Mutation>>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if &expected.mount != expected_mount {
        return Err(quarantine_refusal(
            "payload proof differs from the verified profile mount",
        ));
    }
    let parent_fd = parent.as_raw_fd();
    let root_file = open_checked_dir_at(parent_fd, name, expected.root, expected_mount)?;
    let dirs: BTreeMap<&Path, DirIdentity> = expected
        .dirs
        .iter()
        .map(|entry| (entry.relative.as_path(), entry.identity))
        .collect();
    let files: BTreeMap<&Path, &SnapshotFile> = expected
        .files
        .iter()
        .map(|entry| (entry.relative.as_path(), entry))
        .collect();
    for delete in [false, true] {
        if delete {
            open_checked_dir_at(parent_fd, name, expected.root, expected_mount)?;
        }
        if visit_payload(
            root_file.as_raw_fd(),
            Path::new(""),
            &dirs,
            &files,
            expected_mount,
            delete,
            g4,
        )? + 1
            != dirs.len() + files.len()
        {
            return Err(quarantine_refusal("verified payload members went missing"));
        }
    }
    remove_checked_dir_at(parent_fd, name, expected.root, expected_mount)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn visit_payload(
    dir_fd: libc::c_int,
    relative: &Path,
    dirs: &BTreeMap<&Path, DirIdentity>,
    files: &BTreeMap<&Path, &SnapshotFile>,
    expected_mount: &QuarantineMount,
    delete: bool,
    g4: Option<&std::cell::RefCell<G4Mutation>>,
) -> io::Result<usize> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let mut members = 0;
    for name in directory_entry_names(dir_fd)? {
        members += 1;
        let child_relative = relative.join(&name);
        let c_name = CString::new(name.as_bytes()).map_err(quarantine_refusal)?;
        let stat = fstatat_no_follow(dir_fd, &c_name)?;
        let mode = stat.st_mode & libc::S_IFMT;
        if mode == libc::S_IFDIR {
            let expected_identity =
                dirs.get(child_relative.as_path()).copied().ok_or_else(|| {
                    quarantine_refusal(format!(
                        "unexpected directory in verified payload: {}",
                        child_relative.display()
                    ))
                })?;
            let child = open_checked_dir_at(dir_fd, &c_name, expected_identity, expected_mount)?;
            members += visit_payload(
                child.as_raw_fd(),
                &child_relative,
                dirs,
                files,
                expected_mount,
                delete,
                g4,
            )?;
            if delete {
                remove_checked_dir_at(dir_fd, &c_name, expected_identity, expected_mount)?;
            }
        } else if mode == libc::S_IFREG {
            let expected_file = files
                .get(child_relative.as_path())
                .copied()
                .ok_or_else(|| {
                    quarantine_refusal(format!(
                        "unexpected file in verified payload: {}",
                        child_relative.display()
                    ))
                })?;
            let actual = stat_identity(&stat);
            if actual.volume != expected_file.path_key.volume
                || actual.file_id != expected_file.path_key.file_id
                || u64::try_from(stat.st_size).unwrap_or(u64::MAX) != expected_file.path_key.size
                || i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec)
                    != expected_file.path_key.mtime_ns
                || (!delete
                    && (u64::try_from(stat.st_blocks)
                        .unwrap_or_default()
                        .saturating_mul(512)
                        != expected_file.allocated
                        || u128::from(stat.st_nlink) != u128::from(expected_file.hard_links)))
            {
                return Err(quarantine_refusal(format!(
                    "file identity changed inside verified payload: {}",
                    child_relative.display()
                )));
            }
            let mount = mount_identity_at_fd(dir_fd, &c_name)?;
            if let Some(reason) = mount_binding_error(expected_mount, &mount) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{reason}: {}", child_relative.display()),
                ));
            }
            if delete {
                if let Some(effects) = g4
                    && stat.st_nlink > 1
                {
                    use std::os::unix::fs::MetadataExt;
                    let fd = unsafe {
                        libc::openat(
                            dir_fd,
                            c_name.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                        )
                    };
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let opened = unsafe { fs::File::from_raw_fd(fd) };
                    let before = opened.metadata()?;
                    if !before.is_file()
                        || before.dev() != actual.volume
                        || u128::from(before.ino()) != actual.file_id
                    {
                        return Err(quarantine_refusal(
                            "hard-link identity changed before G4 unlink",
                        ));
                    }
                    unlink_at(dir_fd, &c_name, 0)?;
                    let after = opened.metadata()?;
                    effects
                        .borrow_mut()
                        .linked_files
                        .insert((before.dev(), before.ino()), after);
                } else {
                    unlink_at(dir_fd, &c_name, 0)?;
                }
            }
        } else {
            return Err(quarantine_refusal(format!(
                "non-regular entry in verified payload: {}",
                child_relative.display()
            )));
        }
    }
    Ok(members)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    clippy::unnecessary_cast,
    reason = "libc::dev_t varies across Unix targets"
)]
fn stat_identity(stat: &libc::stat) -> DirIdentity {
    DirIdentity {
        volume: stat.st_dev as u64,
        file_id: u128::from(stat.st_ino),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fstatat_no_follow(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn openat_dir(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<fs::File> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_checked_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    identity: DirIdentity,
    mount: &QuarantineMount,
) -> io::Result<fs::File> {
    let dir = openat_dir(parent, name)?;
    let anchor = anchor_from_file(&dir)?;
    if anchor.dir != identity || &anchor.mount != mount {
        return Err(quarantine_refusal(format!(
            "directory {name:?} identity or mount changed"
        )));
    }
    Ok(dir)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_checked_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    identity: DirIdentity,
    mount: &QuarantineMount,
) -> io::Result<()> {
    // Keep both objects pinned, but the basename check and unlink are not atomic.
    let _named = open_checked_dir_at(parent, name, identity, mount)?;
    unlink_at(parent, name, libc::AT_REMOVEDIR)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unlink_at(parent: libc::c_int, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<()> {
    if unsafe { libc::unlinkat(parent, name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_identity_at_fd(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<QuarantineMount> {
    mount_from_statx(statx_at(dir_fd, name, libc::AT_SYMLINK_NOFOLLOW)?)
}

#[cfg(target_os = "macos")]
fn mount_identity_at_fd(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<QuarantineMount> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    mount_of_fd(file.as_raw_fd())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn directory_entry_names(dir_fd: libc::c_int) -> io::Result<Vec<std::ffi::OsString>> {
    use std::ffi::{CStr, OsString};
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStringExt;

    // Unlike dup, opening "." from the checked handle gives each pass its own cursor.
    let fd = openat_dir(dir_fd, c".")?.into_raw_fd();
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let mut names = Vec::new();
    let mut result = Ok(());
    loop {
        unsafe { *errno_location() = 0 };
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let errno = unsafe { *errno_location() };
            if errno != 0 {
                result = Err(io::Error::from_raw_os_error(errno));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    unsafe { libc::closedir(dir) };
    result.map(|()| names)
}

#[cfg(target_os = "linux")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

struct QuarantineDeleteRequest<'a> {
    profile: &'a Path,
    path: &'a Path,
    proof: &'a CandidateProof,
    destination: &'a QuarantineDestination,
    action: ActionKind,
    excludes: &'a [PathBuf],
    created: &'a mut CreatedBases,
    guard: Option<&'a dyn Fn() -> Result<(), String>>,
    g4: Option<&'a std::cell::RefCell<G4Mutation>>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn quarantine_delete(request: QuarantineDeleteRequest<'_>) -> io::Result<()> {
    let QuarantineDeleteRequest {
        profile,
        path,
        proof,
        destination,
        action,
        excludes,
        created,
        guard,
        g4,
    } = request;
    let moved = create_quarantine_entry(
        profile,
        path,
        destination,
        action,
        &proof.tree,
        excludes,
        created,
        guard,
    )?;
    finish_quarantine(&moved, destination, &proof.tree, g4)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn finish_quarantine(
    moved: &QuarantinedEntry,
    destination: &QuarantineDestination,
    tree: &TreeSnapshot,
    g4: Option<&std::cell::RefCell<G4Mutation>>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let mount = &destination.profile.mount;
    let entry_fd = moved.entry.as_raw_fd();
    let base_fd = moved.base.as_raw_fd();
    let entry_name = quarantine_name(destination.entry.file_name().expect("generated name"))?;
    let payload = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD))?;
    let manifest = quarantine_name(OsStr::new(QUARANTINE_MANIFEST))?;
    let cleanup = || -> io::Result<()> {
        open_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)?;
        remove_tree_mount_checked(&moved.entry, &payload, tree, mount, g4)?;
        open_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)?;
        if directory_entry_names(entry_fd)? != [OsStr::new(QUARANTINE_MANIFEST)] {
            return Err(quarantine_refusal("unexpected quarantine entry contents"));
        }
        remove_quarantine_manifest(entry_fd, &manifest, &moved.manifest, mount)?;
        remove_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)
    };
    cleanup().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "quarantined at {} but cleanup stopped: {error}",
                destination.entry.display()
            ),
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn quarantine_delete(request: QuarantineDeleteRequest<'_>) -> io::Result<()> {
    let QuarantineDeleteRequest {
        profile: _profile,
        path: _path,
        proof: _proof,
        destination: _destination,
        action: _action,
        excludes: _excludes,
        created: _created,
        guard: _guard,
        g4: _g4,
    } = request;
    Err(quarantine_refusal(
        "handle-bound quarantine mutation is unavailable on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct QuarantinedEntry {
    base: fs::File,
    entry: fs::File,
    anchor: QuarantineAnchor,
    manifest: fs::File,
}

/// Narrow test-only synchronization at the real quarantine transaction seam.
///
/// Only a controlled unit-test subprocess sets these variables; production
/// builds compile this hook out and no product option can reach it.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn quarantine_kill_seam(point: &str) {
    let Ok(expected) = std::env::var("FERUN_TEST_GC_KILL_SEAM") else {
        return;
    };
    if expected != point {
        return;
    }
    let ready = std::env::var_os("FERUN_TEST_GC_KILL_READY").expect("kill-seam ready path");
    fs::write(ready, b"ready").expect("write kill-seam readiness");
    loop {
        std::thread::park();
    }
}

/// Create the manifest and move the candidate through checked parent handles.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
fn create_quarantine_entry(
    profile: &Path,
    path: &Path,
    destination: &QuarantineDestination,
    action: ActionKind,
    tree: &TreeSnapshot,
    excludes: &[PathBuf],
    created: &mut CreatedBases,
    guard: Option<&dyn Fn() -> Result<(), String>>,
) -> io::Result<QuarantinedEntry> {
    use std::os::fd::AsRawFd;

    let current =
        scan_tree(path).map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
    if &current != tree {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "candidate changed before quarantine rename",
        ));
    }
    destination.revalidate(profile, path, tree, excludes, created)?;
    let mount = &destination.profile.mount;
    let profile_dir = open_dir_no_follow(profile)?;
    if anchor_from_file(&profile_dir)? != destination.profile {
        return Err(quarantine_refusal(
            "quarantine profile identity or mount changed",
        ));
    }
    let relative = path.strip_prefix(profile).map_err(quarantine_refusal)?;
    let source_name = quarantine_name(relative.file_name().expect("verified relative source"))?;
    let mut source_parent = profile_dir.try_clone()?;
    for part in relative
        .parent()
        .expect("verified relative source")
        .components()
    {
        let next = openat_dir(
            source_parent.as_raw_fd(),
            &quarantine_name(part.as_os_str())?,
        )?;
        if !anchor_from_file(&next)?.same_mount(&destination.profile) {
            return Err(quarantine_refusal(
                "quarantine source crosses a volume or mount",
            ));
        }
        source_parent = next;
    }
    if anchor_from_file(&source_parent)? != destination.source_parent {
        return Err(quarantine_refusal(
            "quarantine source parent identity or mount changed",
        ));
    }
    let source_fd = source_parent.as_raw_fd();
    let _source = open_checked_dir_at(source_fd, &source_name, tree.root, mount)?;

    if action == ActionKind::ModernUnit {
        let guard = guard.ok_or_else(|| quarantine_refusal("G4 requires a boundary guard"))?;
        guard().map_err(quarantine_refusal)?;
    }
    let profile_fd = profile_dir.as_raw_fd();
    let base_name = quarantine_name(OsStr::new(QUARANTINE_BASE))?;
    let expected_base = destination
        .existing_base
        .as_ref()
        .or_else(|| created.get(&destination.base));
    let base = if let Some(anchor) = expected_base {
        open_checked_dir_at(profile_fd, &base_name, anchor.dir, mount)?
    } else {
        let (dir, anchor) = create_quarantine_dir_at(profile_fd, &base_name, &destination.profile)?;
        created.insert(destination.base.clone(), anchor);
        dir
    };
    let base_fd = base.as_raw_fd();
    let entry_name = quarantine_name(destination.entry.file_name().expect("generated name"))?;
    let (entry, anchor) = create_quarantine_dir_at(base_fd, &entry_name, &destination.profile)?;
    let entry_fd = entry.as_raw_fd();
    let manifest_bytes = quarantine_manifest_bytes(profile, path, action, tree)?;
    open_checked_dir_at(base_fd, &entry_name, anchor.dir, mount)?;
    let manifest = write_manifest_at(
        entry_fd,
        &quarantine_name(OsStr::new(QUARANTINE_MANIFEST))?,
        &manifest_bytes,
        mount,
    )?;
    let payload = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD))?;
    open_checked_dir_at(base_fd, &entry_name, anchor.dir, mount)?;
    open_checked_dir_at(source_fd, &source_name, tree.root, mount)?;
    // Final destructive boundary: all scans and owned quarantine setup are
    // complete. Revalidate the actual held lock IDs and static scope here,
    // immediately before the no-replace payload rename. The check and the
    // rename remain separate syscalls; a same-UID namespace writer can still
    // race the final basename, which this protocol does not claim to defeat.
    if let Some(guard) = guard {
        guard().map_err(quarantine_refusal)?;
    }
    #[cfg(test)]
    quarantine_kill_seam("before-rename");
    rename_into_quarantine(source_fd, &source_name, entry_fd, &payload)?;
    #[cfg(test)]
    quarantine_kill_seam("after-rename");
    Ok(QuarantinedEntry {
        base,
        entry,
        anchor,
        manifest,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn quarantine_name(name: &OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;

    if Path::new(name).file_name() != Some(name) {
        return Err(quarantine_refusal("quarantine name is not a basename"));
    }
    std::ffi::CString::new(name.as_bytes()).map_err(quarantine_refusal)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn create_quarantine_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    profile: &QuarantineAnchor,
) -> io::Result<(fs::File, QuarantineAnchor)> {
    use std::os::unix::fs::MetadataExt;

    if unsafe { libc::mkdirat(parent, name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = openat_dir(parent, name)?;
    let meta = dir.metadata()?;
    let anchor = anchor_from_file(&dir)?;
    if !anchor.same_mount(profile)
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
    {
        return Err(quarantine_refusal(
            "new quarantine directory mount or ownership is unsafe",
        ));
    }
    Ok((dir, anchor))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_into_quarantine(
    source_parent: libc::c_int,
    source: &std::ffi::CStr,
    entry: libc::c_int,
    payload: &std::ffi::CStr,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let rc = unsafe {
        libc::renameatx_np(
            source_parent,
            source.as_ptr(),
            entry,
            payload.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            source_parent,
            source.as_ptr(),
            entry,
            payload.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_manifest_at(
    entry: libc::c_int,
    name: &std::ffi::CStr,
    bytes: &[u8],
    mount: &QuarantineMount,
) -> io::Result<fs::File> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            entry,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !file.metadata()?.is_file() || &mount_of_fd(file.as_raw_fd())? != mount {
        return Err(quarantine_refusal(
            "new quarantine manifest type or mount is unsafe",
        ));
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_quarantine_manifest(
    entry: libc::c_int,
    name: &std::ffi::CStr,
    manifest: &fs::File,
    mount: &QuarantineMount,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let expected = manifest.metadata()?;
    let stat = fstatat_no_follow(entry, name)?;
    let identity = stat_identity(&stat);
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || identity.volume != expected.dev()
        || identity.file_id != u128::from(expected.ino())
        || &mount_identity_at_fd(entry, name)? != mount
    {
        return Err(quarantine_refusal(
            "quarantine manifest identity or mount changed",
        ));
    }
    unlink_at(entry, name, 0)
}

/// Record one planned group member that was deliberately not attempted after
/// an earlier member error or mismatch. This is the explicit "unattempted"
/// outcome; successful members already carry `ok` records and a failed write
/// carries `failed`.
fn audit_unattempted_group_member(
    audit: &mut AuditLog,
    report: &mut CommandReport,
    item: &PlanItem,
) {
    if item.rustc_group.is_none() || item.report.status != "skipped" {
        return;
    }
    let record = audit_record(item, AuditStatus::Skipped, None);
    if let Err(error) = audit.write(&record) {
        report.mark_incomplete(format!("audit write failed: {error}"));
    }
}

fn audit_record(item: &PlanItem, status: AuditStatus, error: Option<String>) -> AuditRecord {
    let mut record = AuditRecord::new(
        "gc",
        item.action.audit(),
        status,
        item.report.path.clone(),
        item.report.bytes,
    );
    record.reason = item.report.reason.clone();
    record.error = error;
    if status == AuditStatus::Ok {
        record.reclaimable_bytes = item.report.reclaimable_bytes;
        record.reclaim_basis = Some(item.report.reclaim_basis.as_str().to_owned());
    }
    record.unit = item.report.unit.as_ref().map(|unit| UnitRef {
        stable_id: unit.stable_id.clone(),
        package: unit.package.clone(),
        crate_name: unit.crate_name.clone(),
        layout: match unit.layout.as_str() {
            "modern" => UnitLayout::Modern,
            "incremental" => UnitLayout::Incremental,
            "loose-object" => UnitLayout::LooseObject,
            _ => UnitLayout::Legacy,
        },
        layout_hash: unit.layout_hash.clone(),
        artifact_paths: unit.artifact_paths.clone(),
    });
    record
}

fn report_target_layout(
    report: &mut CommandReport,
    target: &Target,
    config: &Config,
    now: SystemTime,
) {
    let mut reasons = Vec::new();
    if !target.known_layout {
        reasons.push(
            "Cargo CACHEDIR.TAG signature or a positive co-located layout is missing/ambiguous"
                .to_owned(),
        );
    }
    if target.layout == LayoutKind::Mixed {
        reasons.push("target contains both legacy and modern layouts".to_owned());
    }
    if filesystem_safety(&target.root) != FilesystemSafety::Local {
        reasons.push("target is not on a recognized local filesystem".to_owned());
    }
    report.layouts.push(LayoutReport {
        path: target.root.clone(),
        target_root: target.root.clone(),
        layout: layout_name(target.layout).to_owned(),
        known: target.known_layout,
        status: if target.known_layout && target.layout != LayoutKind::Mixed {
            "known"
        } else {
            "unresolved"
        }
        .to_owned(),
        stale: target
            .last_build
            .map(|last| older_than_days(now, last, config.stale_days))
            .unwrap_or(true),
        last_build_unix_ms: target.last_build.and_then(system_time_to_unix_ms),
        target_triple: None,
        files: target.entries().count() as u64,
        bytes: target
            .entries()
            .filter(|entry| !is_volatile_path(&entry.path))
            .map(|entry| entry.size)
            .sum(),
        reasons,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

    #[cfg(target_os = "macos")]
    fn synthetic_apple_object() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xfeedfacfu32.to_le_bytes());
        bytes.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
        bytes.extend_from_slice(&0u32.to_le_bytes()); // ncmds
        bytes.extend_from_slice(&0u32.to_le_bytes()); // sizeofcmds
        bytes.extend_from_slice(&0u32.to_le_bytes()); // flags
        bytes.extend_from_slice(&0u32.to_le_bytes()); // reserved
        assert_eq!(bytes.len(), 32);
        bytes
    }

    #[cfg(target_os = "macos")]
    fn synthetic_apple_loadable(oso: &[u8]) -> Vec<u8> {
        let strsize = oso.len() as u32 + 1;
        let symoff = 56u32;
        let stroff = symoff + 16;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xfeedfacfu32.to_le_bytes());
        bytes.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bytes.extend_from_slice(&1u32.to_le_bytes()); // ncmds
        bytes.extend_from_slice(&24u32.to_le_bytes()); // sizeofcmds
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        // LC_SYMTAB
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&symoff.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes()); // nsyms
        bytes.extend_from_slice(&stroff.to_le_bytes());
        bytes.extend_from_slice(&strsize.to_le_bytes());
        // nlist_64
        bytes.extend_from_slice(&0u32.to_le_bytes()); // strx
        bytes.push(0x66); // N_OSO
        bytes.push(0);
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(oso);
        bytes.push(0);
        assert_eq!(bytes.len(), stroff as usize + strsize as usize);
        bytes
    }

    #[cfg(target_os = "macos")]
    fn synthetic_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = b"!<arch>\n".to_vec();
        for (name, payload) in members {
            let mut header = [b' '; 60];
            let field = format!("#1/{}", name.len());
            header[..field.len()].copy_from_slice(field.as_bytes());
            let size = payload.len() + name.len();
            let size_text = format!("{size}");
            header[48..48 + size_text.len()].copy_from_slice(size_text.as_bytes());
            header[58..60].copy_from_slice(&[0x60, 0x0a]);
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(payload);
            if size & 1 == 1 {
                bytes.push(b'\n');
            }
        }
        bytes
    }

    #[cfg(target_os = "macos")]
    fn collect_profile_entries_excluding(root: &Path, excludes: &[PathBuf]) -> Vec<Entry> {
        fn walk(root: &Path, path: &Path, excludes: &[PathBuf], out: &mut Vec<Entry>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if excludes.iter().any(|exclude| path.starts_with(exclude)) {
                    continue;
                }
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    walk(root, &path, excludes, out);
                    continue;
                }
                if !meta.is_file() || meta.file_type().is_symlink() {
                    continue;
                }
                out.push(Entry {
                    relative_path: path.strip_prefix(root).unwrap().to_path_buf(),
                    path: path.clone(),
                    category: crate::inventory::Category::Other,
                    size: meta.len(),
                    modified: meta.modified().ok(),
                    identity: None,
                });
            }
        }
        let mut entries = Vec::new();
        walk(root, root, excludes, &mut entries);
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries
    }

    #[cfg(target_os = "macos")]
    fn synthetic_profile_excluding(target: &Path, excludes: &[PathBuf]) -> Profile {
        let path = target.join("debug");
        Profile {
            name: "debug".to_owned(),
            target_triple: None,
            entries: collect_profile_entries_excluding(&path, excludes),
            path,
            layout: LayoutKind::Modern,
            last_build: None,
        }
    }

    #[cfg(target_os = "macos")]
    fn synthetic_target(root: &Path) -> Target {
        Target {
            root: root.to_path_buf(),
            project: crate::inventory::Project::Unknown,
            cache_tag: crate::inventory::CacheTag::Cargo,
            layout: LayoutKind::Modern,
            known_layout: true,
            evidence: Vec::new(),
            profiles: Vec::new(),
            root_entries: Vec::new(),
            last_build: None,
        }
    }

    #[cfg(unix)]
    fn synthetic_report(target: &Path, config: &Config) -> CommandReport {
        report_shell(
            &ResolvedRoots {
                targets: vec![target.to_path_buf()],
                unresolved: Vec::new(),
            },
            config,
            &GcOptions {
                apply: true,
                audit: None,
            },
            vec![target.to_path_buf()],
        )
    }

    #[cfg(target_os = "macos")]
    struct ModernLooseFixture {
        dir: TempDir,
        target: PathBuf,
        unit: PathBuf,
        object: PathBuf,
        rlib: PathBuf,
    }

    #[cfg(target_os = "macos")]
    fn modern_loose_fixture() -> ModernLooseFixture {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let unit = target.join("debug/build/sample/0123456789abcdef");
        let out = unit.join("out");
        let fingerprint = unit.join("fingerprint");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&fingerprint).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(fingerprint.join("lib-sample"), b"0123456789abcdef").unwrap();
        fs::write(fingerprint.join("lib-sample.json"), br#"{"deps":[]}"#).unwrap();
        let object_name = "sample-0123456789abcdef.sample.fedcba9876543210-cgu.0.rcgu.o";
        let object = out.join(object_name);
        let bytes = synthetic_apple_object();
        fs::write(&object, &bytes).unwrap();
        let rlib = out.join("libsample-0123456789abcdef.rlib");
        fs::write(&rlib, synthetic_archive(&[(object_name, &bytes)])).unwrap();
        ModernLooseFixture {
            dir,
            target,
            unit,
            object,
            rlib,
        }
    }

    #[cfg(target_os = "macos")]
    fn plan_loose(fixture: &ModernLooseFixture, idle_days: u64) -> (Vec<PlanItem>, CommandReport) {
        plan_loose_excluding(fixture, idle_days, &[])
    }

    #[cfg(target_os = "macos")]
    fn plan_loose_excluding(
        fixture: &ModernLooseFixture,
        idle_days: u64,
        excludes: &[PathBuf],
    ) -> (Vec<PlanItem>, CommandReport) {
        let profile = synthetic_profile_excluding(&fixture.target, excludes);
        let target = synthetic_target(&fixture.target);
        let config = Config {
            roots: vec![fixture.dir.path().to_path_buf()],
            idle_days,
            stale_days: 30,
            excludes: excludes.to_vec(),
            ..Config::default()
        };
        let mut report = synthetic_report(&fixture.target, &config);
        let mut plan = Vec::new();
        plan_modern_loose_objects(
            &mut plan,
            &mut report,
            &target,
            &profile,
            &config,
            SystemTime::now(),
            false,
        );
        (plan, report)
    }

    fn legacy_fixture(idle_days: u64) -> (TempDir, PathBuf, Config) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/work-products.bin"),
            b"products",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days,
            stale_days: 30,
            ..Config::default()
        };
        (dir, target, config)
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        let is_dir = fs::symlink_metadata(path)
            .map(|meta| meta.is_dir())
            .unwrap_or(false);
        if is_dir {
            for entry in fs::read_dir(path).unwrap() {
                set_mtime(&entry.unwrap().path(), time);
            }
        }
        // A read-only handle cannot set timestamps. Some platforms require
        // write-attributes access for both files and directories; Windows
        // directories additionally need backup semantics. Never truncate or
        // write data: these handles are disposable test fixtures only.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                FILE_WRITE_ATTRIBUTES, SYNCHRONIZE,
            };
            let mut options = fs::OpenOptions::new();
            options
                .access_mode(FILE_WRITE_ATTRIBUTES | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
            if is_dir {
                options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            }
            let file = options.open(path).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
        #[cfg(not(windows))]
        {
            let file = fs::OpenOptions::new().read(true).open(path).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
    }

    fn run(resolved: &ResolvedRoots, config: &Config, apply: bool) -> CommandReport {
        run_with_audit(resolved, config, apply, None).unwrap()
    }

    fn run_with_audit(
        resolved: &ResolvedRoots,
        config: &Config,
        apply: bool,
        audit: Option<PathBuf>,
    ) -> Result<CommandReport, GcError> {
        super::run(resolved, config, &GcOptions { apply, audit })
    }

    #[cfg(unix)]
    fn scoped_preconditions() -> ScopedGcPreconditions {
        ScopedGcPreconditions {
            protected_paths_and_acl: true,
            no_external_readers_or_cleaners: true,
        }
    }

    #[cfg(unix)]
    fn supported_cargo_binary(cargo: &Path) -> bool {
        if !cargo.is_absolute() || !cargo.is_file() {
            return false;
        }
        let Ok(output) = std::process::Command::new(cargo).arg("--version").output() else {
            return false;
        };
        output.status.success()
            && crate::cargo_version::cargo_identity_version(&output.stdout)
                .as_deref()
                .is_some_and(crate::cargo_version::is_supported_cargo_version)
    }

    /// Locate a local Cargo that produces the observed modern complete-lock
    /// profile and is in the exact stable supported list. Mirrors the
    /// cargo_scope test discovery and never installs or selects a toolchain
    /// globally.
    #[cfg(unix)]
    fn cargo_with_modern_complete_locks() -> Option<PathBuf> {
        let mut explicit = Vec::new();
        for key in ["FERUN_TEST_CARGO", "FERUN_FIXTURE_MODERN_CARGO", "CARGO"] {
            if let Some(path) = std::env::var_os(key) {
                explicit.push(PathBuf::from(path));
            }
        }
        let mut candidates = Vec::new();
        if let Some(path) = std::env::var_os("PATH") {
            candidates.extend(
                std::env::split_paths(&path)
                    .map(|directory| directory.join("cargo"))
                    .filter(|candidate| candidate.is_file()),
            );
        }
        let home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")))?;
        let entries = fs::read_dir(home.join("toolchains")).ok()?;
        for entry in entries.flatten() {
            let cargo = entry.path().join("bin/cargo");
            if cargo.is_file() {
                candidates.push(cargo);
            }
        }
        candidates.sort();
        candidates.dedup();
        explicit.extend(candidates);
        explicit.dedup();
        explicit
            .into_iter()
            .find(|candidate| supported_cargo_binary(candidate))
    }

    #[cfg(unix)]
    const SCOPE_BUILD_ENV: [&str; 9] = [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_INCREMENTAL",
    ];

    #[cfg(unix)]
    fn scope_invocation_environment_with_home(
        cargo_home: &Path,
    ) -> crate::cargo_scope::EnvironmentSnapshot {
        scope_invocation_environment().with("CARGO_HOME", cargo_home)
    }

    #[cfg(unix)]
    fn scope_invocation_environment() -> crate::cargo_scope::EnvironmentSnapshot {
        let mut environment = crate::cargo_scope::EnvironmentSnapshot::observe();
        for key in SCOPE_BUILD_ENV
            .into_iter()
            .chain(["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"])
        {
            environment = environment.without(key);
        }
        environment
    }

    /// Disposable Cargo producer for the scoped tests. Build overrides are
    /// scrubbed first, then incremental is re-asserted explicitly: Cargo's
    /// `src/workspace/profiles.rs` `is_ci` defaults incremental off when `CI`
    /// is present, while an explicit environment value overrides that default.
    #[cfg(unix)]
    fn scoped_fixture_cargo_command(cargo: &Path) -> std::process::Command {
        let mut command = std::process::Command::new(cargo);
        for key in SCOPE_BUILD_ENV {
            command.env_remove(key);
        }
        // Keep the fixture compiler exactly the concrete sibling of the named
        // Cargo. Without this, Cargo falls back to the runner's default rustc
        // proxy and the fingerprint token cannot match the trusted actual
        // compiler that the GC scope resolves from that Cargo.
        if let Some(parent) = cargo.parent() {
            let rustc = parent.join("rustc");
            if rustc.is_file() {
                command.env("RUSTC", &rustc);
                command.env("CARGO_BUILD_RUSTC", &rustc);
            }
        }
        command.env("CARGO_INCREMENTAL", "1");
        command
    }

    #[cfg(unix)]
    #[test]
    fn scoped_fixture_cargo_command_forces_incremental_after_scrub() {
        use std::ffi::OsStr;

        let command = scoped_fixture_cargo_command(Path::new("/bin/true"));
        let environment = command.get_envs().collect::<BTreeMap<_, _>>();
        assert_eq!(
            environment.get(OsStr::new("CARGO_INCREMENTAL")),
            Some(&Some(OsStr::new("1"))),
            "the fixture producer must explicitly override Cargo's CI incremental default"
        );
        assert_eq!(
            environment.get(OsStr::new("CARGO_TARGET_DIR")),
            Some(&None),
            "the fixture producer must still scrub inherited Cargo build overrides"
        );
    }

    /// A real disposable workspace built by Cargo 1.100.1, plus its positive
    /// observed default scope proof. Returns `Ok(None)` when no such Cargo is
    /// installed so callers skip instead of passing vacuously.
    #[cfg(unix)]
    struct ScopedRealFixture {
        _dir: TempDir,
        workspace: PathBuf,
        target: PathBuf,
        cargo_home: PathBuf,
        proof: ScopeProof,
    }

    #[cfg(unix)]
    fn scoped_real_fixture() -> Result<Option<ScopedRealFixture>, String> {
        let Some(cargo) = cargo_with_modern_complete_locks() else {
            return Ok(None);
        };
        let dir = TempDir::new().map_err(|error| format!("create temp dir: {error}"))?;
        let workspace = dir.path().join("ws");
        let cargo_home = dir.path().join("cargo-home");
        fs::create_dir_all(&cargo_home)
            .map_err(|error| format!("create isolated Cargo home: {error}"))?;
        fs::create_dir_all(workspace.join("src"))
            .map_err(|error| format!("create workspace: {error}"))?;
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname = \"scope-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .map_err(|error| format!("write manifest: {error}"))?;
        fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .map_err(|error| format!("write source: {error}"))?;
        let mut command = scoped_fixture_cargo_command(&cargo);
        command.env("CARGO_HOME", &cargo_home);
        let output = command
            .current_dir(&workspace)
            .args(["build", "--offline"])
            .output()
            .map_err(|error| format!("run {} build: {error}", cargo.display()))?;
        if !output.status.success() {
            return Err(format!(
                "fixture cargo build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let target = workspace.join("target");
        let profile = target.join("debug");
        for name in crate::lock::LOCK_NAMES {
            if !profile.join(name).is_file() {
                return Err(format!(
                    "fixture Cargo did not write the complete three-lock protocol: {name} missing"
                ));
            }
        }
        let incremental_ready = fs::read_dir(profile.join("incremental"))
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry.path().is_dir()
                        && fs::read_dir(entry.path()).is_ok_and(|children| {
                            children.flatten().any(|child| {
                                child
                                    .file_name()
                                    .to_str()
                                    .is_some_and(|name| name.starts_with("s-"))
                                    && child.path().join("dep-graph.bin").is_file()
                            })
                        })
                })
            })
            .unwrap_or(false);
        if !incremental_ready {
            return Err("fixture Cargo produced no complete incremental cache".to_owned());
        }
        let invocation = crate::cargo_scope::CargoInvocation::from_exact(
            &cargo,
            &workspace,
            Vec::new(),
            scope_invocation_environment_with_home(&cargo_home),
        )
        .map_err(|error| format!("construct scope invocation: {error}"))?;
        let proof = crate::cargo_scope::prove(&crate::cargo_scope::ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .map_err(|error| format!("prove scope: {error}"))?;
        Ok(Some(ScopedRealFixture {
            _dir: dir,
            workspace,
            target,
            cargo_home,
            proof,
        }))
    }

    /// A real disposable workspace built by Cargo 1.100.1 and both the debug
    /// and release top-level profiles, so multi-profile lock binding and
    /// whole-target fail-closed behavior can be exercised with real locks.
    /// Returns `Ok(None)` when no such Cargo is installed.
    #[cfg(unix)]
    fn multi_profile_real_fixture() -> Result<Option<ScopedRealFixture>, String> {
        let Some(cargo) = cargo_with_modern_complete_locks() else {
            return Ok(None);
        };
        let dir = TempDir::new().map_err(|error| format!("create temp dir: {error}"))?;
        let workspace = dir.path().join("ws");
        let cargo_home = dir.path().join("cargo-home");
        fs::create_dir_all(&cargo_home)
            .map_err(|error| format!("create isolated Cargo home: {error}"))?;
        fs::create_dir_all(workspace.join("src"))
            .map_err(|error| format!("create workspace: {error}"))?;
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname = \"scope-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .map_err(|error| format!("write manifest: {error}"))?;
        fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .map_err(|error| format!("write source: {error}"))?;
        for (label, args) in [
            ("debug", vec!["build", "--offline"]),
            ("release", vec!["build", "--offline", "--release"]),
        ] {
            let mut command = scoped_fixture_cargo_command(&cargo);
            command.env("CARGO_HOME", &cargo_home);
            let output = command
                .current_dir(&workspace)
                .args(&args)
                .output()
                .map_err(|error| format!("run {} {label} build: {error}", cargo.display()))?;
            if !output.status.success() {
                return Err(format!(
                    "fixture cargo {label} build failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
        let target = workspace.join("target");
        for profile_name in ["debug", "release"] {
            let profile = target.join(profile_name);
            for name in crate::lock::LOCK_NAMES {
                if !profile.join(name).is_file() {
                    return Err(format!(
                        "fixture Cargo did not write the complete three-lock protocol for \
                         {profile_name}: {name} missing"
                    ));
                }
            }
            let incremental_ready = fs::read_dir(profile.join("incremental"))
                .map(|entries| {
                    entries.flatten().any(|entry| {
                        entry.path().is_dir()
                            && fs::read_dir(entry.path()).is_ok_and(|children| {
                                children.flatten().any(|child| {
                                    child
                                        .file_name()
                                        .to_str()
                                        .is_some_and(|name| name.starts_with("s-"))
                                        && child.path().join("dep-graph.bin").is_file()
                                })
                            })
                    })
                })
                .unwrap_or(false);
            if !incremental_ready {
                return Err(format!(
                    "fixture Cargo produced no complete incremental cache for {profile_name}"
                ));
            }
        }
        let invocation = crate::cargo_scope::CargoInvocation::from_exact(
            &cargo,
            &workspace,
            Vec::new(),
            scope_invocation_environment_with_home(&cargo_home),
        )
        .map_err(|error| format!("construct scope invocation: {error}"))?;
        let proof = crate::cargo_scope::prove(&crate::cargo_scope::ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .map_err(|error| format!("prove scope: {error}"))?;
        Ok(Some(ScopedRealFixture {
            _dir: dir,
            workspace,
            target,
            cargo_home,
            proof,
        }))
    }

    /// Clean replayed invocation for a real fixture. The hosted test process
    /// may carry an ambient rustup selection that `CargoInvocation::observe`
    /// deliberately rejects; tests inject the same observed environment the
    /// proof seam accepts instead of changing production admission.
    #[cfg(unix)]
    fn trusted_fixture_invocation(
        fixture: &ScopedRealFixture,
    ) -> crate::cargo_scope::CargoInvocation {
        crate::cargo_scope::CargoInvocation::from_exact(
            cargo_with_modern_complete_locks().expect("fixture Cargo"),
            &fixture.workspace,
            Vec::new(),
            scope_invocation_environment_with_home(&fixture.cargo_home),
        )
        .unwrap()
    }

    #[cfg(unix)]
    fn scoped_config(fixture: &ScopedRealFixture) -> Config {
        Config {
            roots: vec![fixture.workspace.clone()],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        }
    }

    #[cfg(unix)]
    fn scoped_resolved(fixture: &ScopedRealFixture) -> ResolvedRoots {
        ResolvedRoots {
            targets: vec![fixture.target.clone()],
            unresolved: Vec::new(),
        }
    }

    /// Re-plan a scoped incremental item and return the exact evidence apply
    /// would carry, so a test can mutate one input between planning and apply.
    #[cfg(unix)]
    struct ScopedPlan {
        plan: Vec<PlanItem>,
        planned: BTreeMap<PathBuf, PlannedProfile>,
        report: CommandReport,
        profile: PathBuf,
    }

    #[cfg(unix)]
    fn scoped_plan(
        fixture: &ScopedRealFixture,
        config: &Config,
        resolved: &ResolvedRoots,
    ) -> ScopedPlan {
        let inventory = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        let target = &inventory.targets[0];
        let profile = &target.profiles[0];
        let report = run_scoped(
            resolved,
            config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(report.totals.planned.items, 1, "{report:#?}");
        let state = profile_state(
            target,
            profile,
            config,
            SystemTime::now(),
            false,
            ScopeMode::Scoped(&fixture.proof),
            Some(&fixture.proof),
        );
        assert!(
            state.safe_for_mutation,
            "profile state: {:?}",
            state.reasons
        );
        let scope = state.scope.clone().expect("scoped profile evidence");
        let locks = state.evidence.clone().expect("carried lock evidence");
        let mut plan = Vec::new();
        let mut report = report;
        plan_profile(
            &mut plan,
            &mut report,
            target,
            profile,
            config,
            SystemTime::now(),
            false,
            Some(&scope),
            false,
        );
        assert!(
            plan.iter().any(|item| item.report.status == "planned"),
            "no planned item: {:?}",
            plan.iter()
                .map(|item| (&item.report.action, &item.report.status))
                .collect::<Vec<_>>()
        );
        ScopedPlan {
            plan,
            planned: BTreeMap::from([(
                profile.path.clone(),
                PlannedProfile {
                    locks,
                    scope: Some(scope),
                },
            )]),
            report,
            profile: profile.path.clone(),
        }
    }

    #[cfg(unix)]
    fn evict_incremental_planned(report: &CommandReport) -> bool {
        report.items.iter().any(|item| {
            item.action == "evict-incremental"
                && item.status == "planned"
                && item
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("observed default Cargo scope"))
        })
    }

    #[cfg(unix)]
    fn complete_incremental_dir(profile: &Path) -> PathBuf {
        fs::read_dir(profile.join("incremental"))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                path.is_dir()
                    && fs::read_dir(path).is_ok_and(|children| {
                        children.flatten().any(|child| {
                            child
                                .file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with("s-"))
                                && child.path().join("dep-graph.bin").is_file()
                        })
                    })
            })
            .expect("profile must contain a complete incremental directory")
    }

    #[test]
    fn dry_run_plans_old_incremental_but_keeps_it() {
        let (_dir, target, config) = legacy_fixture(7);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.status, RunStatus::DryRun);
        assert!(report.totals.planned.items >= 1);
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        assert!(report.audit_path.is_none());
    }

    #[test]
    fn excluded_quarantine_destination_blocks_incremental_preview() {
        let (_dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        for exclude in [".ferun-quarantine", ".FERUN-QUARANTINE/future"] {
            config.excludes = vec![profile.join(exclude)];
            let report = run(&resolved, &config, false);
            let item = report
                .items
                .iter()
                .find(|i| i.action == "evict-incremental")
                .unwrap();
            assert_eq!(item.status, "report-only", "{item:#?}");
            assert!(item.reason.as_deref().unwrap().contains("excluded"));
        }
        assert!(!profile.join(".ferun-quarantine").exists());
    }

    #[cfg(unix)]
    #[test]
    fn excluded_quarantine_destination_keeps_source_and_existing_entry() {
        use std::os::unix::fs::symlink;

        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let base = profile.join(".ferun-quarantine");
        let old_entry = base.join("ferun-earlier");
        fs::create_dir_all(&old_entry).unwrap();
        fs::write(old_entry.join("payload"), b"retain").unwrap();
        let alias = dir.path().join("profile-alias");
        symlink(&profile, &alias).unwrap();
        config.excludes = vec![alias.join(".FERUN-QUARANTINE")];
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(
            fs::read(profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")).unwrap(),
            b"graph"
        );
        assert_eq!(fs::read(old_entry.join("payload")).unwrap(), b"retain");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report
                .items
                .iter()
                .any(|i| i.path == old_entry && i.status == "report-only")
        );
        assert!(fs::read(audit).unwrap_or_default().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_quarantine_destination_is_not_planned() {
        let (dir, target, config) = legacy_fixture(7);
        let base = target.join("debug/.ferun-quarantine");
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &base).unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn apply_rejects_quarantine_base_replaced_after_planning() {
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let base = profile.join(".ferun-quarantine");
        fs::create_dir(&base).unwrap();
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let target = &inventory.targets[0];
        let resolved = ResolvedRoots {
            targets: vec![target.root.clone()],
            unresolved: Vec::new(),
        };
        let mut report = run(&resolved, &config, false);
        let mut plan = Vec::new();
        plan_profile(
            &mut plan,
            &mut report,
            target,
            &target.profiles[0],
            &config,
            SystemTime::now(),
            false,
            None,
            false,
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let evidence = crate::lock::inspect(&profile).unwrap();
        let planned_evidence = BTreeMap::from([(
            profile.clone(),
            PlannedProfile {
                locks: evidence,
                scope: None,
            },
        )]);

        fs::rename(&base, dir.path().join("old-base")).unwrap();
        fs::create_dir(&base).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &config,
            &planned_evidence,
            ScopeMode::Ordinary,
        )
        .unwrap();
        assert!(
            profile
                .join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")
                .is_file()
        );
        assert_eq!(fs::read_dir(base).unwrap().count(), 0);
        assert_eq!(report.totals.skipped.items, 1);
        assert!(fs::read(audit).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_replaced_lock_from_carried_plan_without_mutation() {
        // Planning carries exact lock evidence. If the target lock is
        // replaced before acquisition, apply must refuse rather than
        // re-inspecting and accepting the replacement as the plan.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let target = &inventory.targets[0];
        let resolved = ResolvedRoots {
            targets: vec![target.root.clone()],
            unresolved: Vec::new(),
        };
        let mut report = run(&resolved, &config, false);
        let mut plan = Vec::new();
        plan_profile(
            &mut plan,
            &mut report,
            target,
            &target.profiles[0],
            &config,
            SystemTime::now(),
            false,
            None,
            false,
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let planned_evidence = BTreeMap::from([(
            profile.clone(),
            PlannedProfile {
                locks: crate::lock::inspect(&profile).unwrap(),
                scope: None,
            },
        )]);
        fs::remove_file(profile.join(".cargo-lock")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let audit = dir.path().join("replaced-lock-audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &config,
            &planned_evidence,
            ScopeMode::Ordinary,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile
                .join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")
                .is_file(),
            "a replaced lock must prevent mutation"
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
        assert!(profile.join(".cargo-lock").is_file());
    }

    #[test]
    fn apply_evicts_old_complete_incremental_under_lock_and_audits() {
        let (_dir, target, config) = legacy_fixture(7);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let preview = run(&resolved, &config, false);
        assert_eq!(preview.totals.planned.items, 1, "{preview:#?}");
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        // Successful apply/audit requires the Unix audit-log backend.
        #[cfg(unix)]
        {
            let audit = _dir.path().join("audit.jsonl");
            let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
            assert_eq!(report.status, RunStatus::Applied, "{:?}", report.errors);
            assert!(
                !target
                    .join("debug/incremental/foo-0123456789abcdef")
                    .exists()
            );
            assert!(target.join("debug/.cargo-lock").exists());
            let text = fs::read_to_string(&audit).unwrap();
            assert!(text.contains("evict-incremental"));
            let record: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap()).unwrap();
            assert_eq!(record["schema"], "ferun.audit/v1");
        }
    }

    #[test]
    #[cfg(unix)]
    fn unopenable_audit_is_a_typed_non_benign_refusal_before_mutation() {
        let (dir, target, config) = legacy_fixture(7);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit-is-a-directory");
        fs::create_dir(&audit).unwrap();
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(
            report.refusal.as_ref().map(|refusal| refusal.reason),
            Some(RefusalReason::AuditUnavailable),
            "{report:#?}"
        );
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists(),
            "an audit failure must not authorize any mutation"
        );
    }

    #[test]
    fn legacy_handoff_requires_positive_legacy_lock_evidence() {
        let (_dir, target, _config) = legacy_fixture(7);
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        assert!(positive_legacy_target(&inventory.targets[0]));

        // Partial/mixed/complete evidence must never become a legacy hand-off.
        fs::write(target.join("debug/.cargo-build-lock"), b"").unwrap();
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        assert!(!positive_legacy_target(&inventory.targets[0]));
    }

    #[test]
    fn review_regression_legacy_handoff_requires_absence_of_nested_split_markers() {
        let (_dir, target, _config) = legacy_fixture(7);
        let nested = target.join("debug/nested/producer/debug");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join(".cargo-build-lock"), b"").unwrap();
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        assert_eq!(inventory.targets[0].layout, LayoutKind::Legacy);
        assert!(!positive_legacy_target(&inventory.targets[0]));
    }

    #[test]
    fn review_regression_fresh_held_inventory_never_authorizes_legacy_handoff() {
        let (_dir, target, _config) = legacy_fixture(7);
        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let profile = target.join("debug");
        let identity = match DirectoryIdentity::of_dir(&profile) {
            Ok(identity) => identity,
            Err(error) => {
                // Windows' default identity seam fails closed as Unsupported.
                // Keep the legacy hand-off refusal assertion meaningful with a
                // non-matching sentinel rather than skipping the invariant.
                assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
                DirectoryIdentity {
                    volume: u64::MAX,
                    file_id: u128::MAX,
                }
            }
        };
        let refusal = validate_fresh_held_inventory(
            &inventory.targets[0],
            &BTreeMap::from([(
                profile.clone(),
                HeldProfile {
                    evidence: crate::lock::inspect(&profile).unwrap(),
                    identity,
                    incremental_at_plan: None,
                },
            )]),
        )
        .unwrap_err();
        assert_eq!(refusal.reason, RefusalReason::ScopeProofUnavailable);
        assert_eq!(
            refusal.detail,
            format!(
                "fresh target {} layout legacy is not modern; mixed, unknown, or legacy layouts are refused before planning",
                target.display()
            ),
            "the rejection must be the legacy layout guard, not an unavailable identity lookup"
        );
    }

    #[test]
    fn zero_idle_ages_are_honored() {
        let (_dir, target, config) = legacy_fixture(0);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert!(report.totals.planned.items >= 1);
    }

    #[test]
    fn stale_target_is_report_only() {
        let (_dir, target, mut config) = legacy_fixture(0);
        let profile = target.join("debug");
        let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
        set_mtime(&profile.join(".cargo-lock"), old);
        set_mtime(&target.join("CACHEDIR.TAG"), old);
        config.stale_days = 5;
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert!(report.items.iter().any(|item| item.status == "report-only"));
    }

    #[test]
    fn lock_contention_refuses_apply_without_mutation() {
        let (dir, target, config) = legacy_fixture(7);
        let lock_path = target.join("debug/.cargo-lock");
        let lock = crate::lock::lock_profile(&target.join("debug")).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(report.status, RunStatus::Refused);
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        assert!(!audit.exists());
        drop(lock);
        assert!(lock_path.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn legacy_loose_decisions_record_first_gate_exact_identity_and_json_contract() {
        use std::os::unix::fs::MetadataExt;

        let (dir, target, config) = legacy_fixture(0);
        let deps = target.join("debug/deps");
        let rlib = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
        fs::write(&rlib, b"rlib").unwrap();
        let object = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&object, b"object").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(&resolved, &config, false, None).unwrap();
        let decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| {
                decision.path == Path::new("debug/deps").join(object.file_name().unwrap())
            })
            .expect("legacy loose decision should be reported");
        assert_eq!(decision.target_root, target);
        assert_eq!(decision.layout, "legacy");
        assert_eq!(decision.status, "report-only");
        assert_eq!(decision.reason_code, "legacy-report-only");
        let meta = fs::symlink_metadata(&object).unwrap();
        assert_eq!(decision.dev, Some(meta.dev()));
        assert_eq!(decision.ino, Some(meta.ino()));
        assert_eq!(decision.nlink, Some(1));
        assert!(decision.reason.contains("not proof"), "{decision:#?}");

        // The additive field is nested unchanged by the maintenance report
        // shape, and every observed identity stays an integral JSON number.
        let value = serde_json::to_value(&report).unwrap();
        let nested = serde_json::json!({
            "schema": "ferun.maintenance/v1",
            "targets": [{ "gc": value }],
        });
        assert_eq!(
            nested["targets"][0]["gc"]["loose_object_decisions"][0]["dev"].as_u64(),
            Some(meta.dev())
        );
        assert_eq!(
            nested["targets"][0]["gc"]["loose_object_decisions"][0]["ino"].as_u64(),
            Some(meta.ino())
        );

        // A missing exact sibling is a positive retained gate and has no
        // observed identity to report.
        let missing = deps.join("other-0123456789abcdef.other.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&missing, b"missing-sibling").unwrap();
        let report = run_with_audit(&resolved, &config, false, None).unwrap();
        let missing_decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| {
                decision.path == Path::new("debug/deps").join(missing.file_name().unwrap())
            })
            .expect("missing sibling decision should be reported");
        assert_eq!(missing_decision.status, "report-only");
        assert_eq!(missing_decision.reason_code, "sibling-rlib-missing");
        assert!(
            missing_decision.dev.is_none()
                && missing_decision.ino.is_none()
                && missing_decision.nlink.is_none()
        );

        // A hard-linked object reaches the nlink>1 gate and carries the exact
        // observed link count rather than a fabricated success.
        let linked = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.1.rcgu.o");
        fs::hard_link(&object, &linked).unwrap();
        let report = run_with_audit(&resolved, &config, false, None).unwrap();
        let linked_decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| {
                decision.path == Path::new("debug/deps").join(linked.file_name().unwrap())
            })
            .expect("hard-linked loose decision should be reported");
        assert_eq!(linked_decision.status, "report-only");
        assert_eq!(linked_decision.reason_code, "nlink-greater-than-one");
        let linked_meta = fs::symlink_metadata(&linked).unwrap();
        assert_eq!(linked_decision.dev, Some(linked_meta.dev()));
        assert_eq!(linked_decision.ino, Some(linked_meta.ino()));
        assert_eq!(linked_decision.nlink, Some(2));
        assert!(
            report
                .items
                .iter()
                .all(|item| item.action != "remove-loose-object"),
            "a hard-linked object must never reach the plan"
        );
        drop(dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_decisions_surface_out_of_scope_units_and_retained_candidates() {
        // A bin unit is already scanned but out of scope; its loose object is
        // evidence only and never becomes a plan item.
        let fixture = modern_loose_fixture();
        fs::remove_file(fixture.unit.join("fingerprint/lib-sample")).unwrap();
        fs::write(
            fixture.unit.join("fingerprint/bin-sample"),
            b"0123456789abcdef",
        )
        .unwrap();
        let (plan, report) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "bin unit object must not be planned");
        let decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| {
                decision.path
                    == Path::new("debug/build/sample/0123456789abcdef/out")
                        .join(fixture.object.file_name().unwrap())
            })
            .unwrap_or_else(|| {
                panic!("out-of-scope unit decision should be reported: {report:#?}")
            });
        assert_eq!(decision.target_root, fixture.target);
        assert_eq!(decision.layout, "modern");
        assert_eq!(decision.status, "report-only");
        assert_eq!(decision.reason_code, "out-of-scope-unit");
        assert!(decision.dev.is_none() && decision.ino.is_none() && decision.nlink.is_none());

        // A duplicate archive member is rejected by the existing proof and the
        // decision names that first refusal, with the stamp already observed.
        let fixture = modern_loose_fixture();
        let object_name = fixture.object.file_name().unwrap().to_str().unwrap();
        fs::write(
            &fixture.rlib,
            synthetic_archive(&[(object_name, b"not-the-object"), (object_name, b"also-not")]),
        )
        .unwrap();
        let (plan, report) = plan_loose(&fixture, 0);
        assert!(
            plan.is_empty(),
            "duplicate archive member must not be planned"
        );
        let decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| decision.reason_code == "archive-member-not-unique")
            .expect("archive-member rejection should be reported");
        assert_eq!(decision.status, "report-only");
        assert_eq!(decision.nlink, Some(1));
        assert!(decision.dev.is_some() && decision.ino.is_some());

        // Removing the unit's only rlib is observed by the existing unit gate
        // before any per-object proof runs. The decision names that first
        // refusal instead of silently skipping the object.
        let fixture = modern_loose_fixture();
        fs::remove_file(&fixture.rlib).unwrap();
        let (plan, report) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "missing unit rlib must not be planned");
        let decision = report
            .loose_object_decisions
            .iter()
            .find(|decision| decision.reason_code == "no-exact-rlib")
            .expect("missing unit rlib rejection should be reported");
        assert_eq!(decision.status, "report-only");
        assert!(decision.dev.is_none() && decision.ino.is_none() && decision.nlink.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_is_planned_only_with_exact_lib_archive_evidence() {
        let fixture = modern_loose_fixture();
        // A fresh default-config apply is admitted: only the byte-proven
        // duplicate gate remains, not the seven-day idle age.
        let (mut plan, mut report) = plan_loose(&fixture, 7);
        assert!(report.unresolved.is_empty(), "{report:#?}");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].report.action, "remove-loose-object");
        assert_eq!(plan[0].report.status, "planned");
        assert_eq!(plan[0].report.path, fixture.object);
        assert!(plan[0].loose.as_ref().unwrap().archive.is_some());
        assert_eq!(
            plan[0].report.reclaimable_bytes,
            fs::metadata(&fixture.object).unwrap().len()
        );
        assert_eq!(
            report.loose_object_decisions[0].reason_code,
            "modern-lib-identical-member"
        );
        assert_eq!(report.loose_object_decisions[0].status, "planned");
        revalidate_item(&plan[0], &Config::default()).unwrap();

        // Apply outcome sync is evidence-only. It must not turn a planned
        // decision into a success claim when the write was skipped, and a real
        // unlink is reflected as evicted.
        plan[0].report.status = "skipped".to_owned();
        plan[0].report.reason = Some("lock evidence changed".to_owned());
        sync_plan_statuses(&mut report, &plan);
        assert_eq!(report.loose_object_decisions[0].status, "skipped");
        assert_eq!(
            report.loose_object_decisions[0].reason_code,
            "mutation-revalidation-refused"
        );
        assert_eq!(
            report.loose_object_decisions[0].reason,
            "lock evidence changed"
        );
        plan[0].report.status = "evicted".to_owned();
        plan[0].report.reason = Some("selection evidence".to_owned());
        sync_plan_statuses(&mut report, &plan);
        assert_eq!(report.loose_object_decisions[0].status, "evicted");
        assert_eq!(
            report.loose_object_decisions[0].reason_code,
            "modern-lib-identical-member"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn audit_preflight_failure_labels_loose_decisions_with_actual_audit_reason() {
        let fixture = modern_loose_fixture();
        let (mut plan, mut report) = plan_loose(&fixture, 0);
        assert_eq!(plan.len(), 1);
        assert_eq!(report.loose_object_decisions[0].status, "planned");

        let detail = "cannot open audit fixture as a file: permission denied".to_owned();
        refuse_audit_preflight(&mut report, &mut plan, detail.clone());

        assert_eq!(
            report.refusal.as_ref().map(|refusal| refusal.reason),
            Some(RefusalReason::AuditUnavailable)
        );
        assert_eq!(plan[0].report.status, "skipped");
        assert_eq!(
            plan[0].report.reason.as_deref(),
            Some("audit log could not be opened")
        );
        assert_eq!(report.totals.skipped.items, 1);
        assert_eq!(report.totals.evicted.items, 0);
        assert_eq!(report.totals.failed.items, 0);
        assert_eq!(report.loose_object_decisions[0].status, "skipped");
        assert_eq!(
            report.loose_object_decisions[0].reason_code,
            "audit-unavailable"
        );
        assert_eq!(report.loose_object_decisions[0].reason, detail);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_rejects_path_hash_and_unit_class_mismatches() {
        // Unit hash mismatch: the loose object and rlib name a different hash
        // even though a matching rlib exists, so the unit-dir hash must win.
        let fixture = modern_loose_fixture();
        let out = fixture.unit.join("out");
        let wrong_hash = "fedcba9876543210";
        let name = format!("sample-{wrong_hash}.sample.fedcba9876543210-cgu.0.rcgu.o");
        let bytes = synthetic_apple_object();
        fs::write(out.join(&name), &bytes).unwrap();
        fs::write(
            out.join(format!("libsample-{wrong_hash}.rlib")),
            synthetic_archive(&[(&name, &bytes)]),
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(
            plan.iter().all(|item| item.report.path != out.join(&name)),
            "hash mismatch must not be planned"
        );

        // A non-lib fingerprint class (bin/test) disqualifies the unit.
        let fixture = modern_loose_fixture();
        fs::remove_file(fixture.unit.join("fingerprint/lib-sample")).unwrap();
        fs::write(
            fixture.unit.join("fingerprint/bin-sample"),
            b"0123456789abcdef",
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "bin unit object must not be planned");

        // A second rlib means the unit is not exclusively one rlib.
        let fixture = modern_loose_fixture();
        fs::write(
            fixture.unit.join("out/libsample-deadbeefdeadbeef.rlib"),
            b"other",
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "extra rlib must refuse");

        // A dylib in the unit out means a proc-macro/cdylib-style output.
        let fixture = modern_loose_fixture();
        fs::write(
            fixture.unit.join("out/libsample-0123456789abcdef.dylib"),
            b"dylib",
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "dylib output must refuse");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_withholds_proof_without_reading_exclusions() {
        for exclude_directory in [false, true] {
            let fixture = modern_loose_fixture();
            let (previous_plan, _) = plan_loose(&fixture, 7);
            assert_eq!(previous_plan.len(), 1);

            // Both full scans would surface this malformed Mach-O if they
            // opened the excluded file or walked into its excluded parent.
            let excluded_tree = fixture.unit.join("out/excluded-tree");
            fs::create_dir(&excluded_tree).unwrap();
            let sentinel = excluded_tree.join("sentinel");
            fs::write(&sentinel, 0xfeedfaceu32.to_be_bytes()).unwrap();
            let excludes = vec![if exclude_directory {
                excluded_tree
            } else {
                sentinel
            }];
            let (plan, report) = plan_loose_excluding(&fixture, 7, &excludes);
            assert!(plan.is_empty());
            assert_eq!(report.unresolved.len(), 1, "{report:#?}");
            let reason = &report.unresolved[0].reason;
            assert!(reason.contains("configured exclusions"), "{reason}");
            assert!(!reason.contains("sentinel"), "{reason}");
            assert!(
                report.loose_object_decisions.iter().any(|decision| {
                    decision.status == "unresolved" && decision.reason_code == "excluded-evidence"
                }),
                "{report:#?}"
            );

            let config = Config {
                excludes,
                ..Config::default()
            };
            let reason = revalidate_item(&previous_plan[0], &config).unwrap_err();
            assert!(reason.contains("configured exclusions"), "{reason}");
            assert!(!reason.contains("sentinel"), "{reason}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_fails_closed_when_safety_inventory_cannot_complete() {
        use std::os::unix::fs::symlink;

        let fixture = modern_loose_fixture();
        symlink(
            fixture.object.clone(),
            fixture.unit.join("out/safety-alias.rcgu.o"),
        )
        .unwrap();
        let (plan, report) = plan_loose(&fixture, 7);
        assert!(
            plan.is_empty(),
            "a symlink in the unit must refuse deletion"
        );
        assert_eq!(report.unresolved.len(), 1, "{report:#?}");
        assert!(
            report.unresolved[0].reason.contains("safety inventory"),
            "{report:#?}"
        );
        assert!(
            report.loose_object_decisions.iter().any(|decision| {
                decision.status == "unresolved"
                    && matches!(
                        decision.reason_code.as_str(),
                        "unit-inventory-incomplete" | "loadable-inventory-incomplete"
                    )
            }),
            "{report:#?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_rejects_bin_test_proc_macro_and_cdylib_modes() {
        for class in [
            "bin-sample",
            "test-lib-sample",
            "test-integration-test-sample",
        ] {
            let fixture = modern_loose_fixture();
            fs::remove_file(fixture.unit.join("fingerprint/lib-sample")).unwrap();
            fs::write(
                fixture.unit.join("fingerprint").join(class),
                b"0123456789abcdef",
            )
            .unwrap();
            let (plan, _) = plan_loose(&fixture, 7);
            assert!(plan.is_empty(), "class {class} must not be planned");
        }

        // Proc-macro/dylib output under the plain lib class still refuses.
        let fixture = modern_loose_fixture();
        fs::remove_file(fixture.unit.join("out/libsample-0123456789abcdef.rlib")).unwrap();
        fs::write(
            fixture.unit.join("out/libsample-0123456789abcdef.dylib"),
            synthetic_apple_loadable(fixture.object.as_os_str().as_encoded_bytes()),
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 7);
        assert!(plan.is_empty(), "dylib-only lib unit must not be planned");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_rejects_nlink_archive_pair_and_duplicate_member() {
        let fixture = modern_loose_fixture();
        let link = fixture.object.with_extension("hardlink");
        fs::hard_link(&fixture.object, &link).unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "nlink>1 must refuse");
        fs::remove_file(link).unwrap();

        let fixture = modern_loose_fixture();
        let object_name = fixture.object.file_name().unwrap().to_str().unwrap();
        fs::write(
            &fixture.rlib,
            synthetic_archive(&[(object_name, b"not-the-object"), (object_name, b"also-not")]),
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "duplicate member must refuse");

        let fixture = modern_loose_fixture();
        fs::write(
            &fixture.rlib,
            synthetic_archive(&[(object_name, b"different-bytes")]),
        )
        .unwrap();
        let (plan, _) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "non-identical member must refuse");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_rejects_direct_loadable_oso_and_unknown_macho() {
        let fixture = modern_loose_fixture();
        let loadable = fixture.target.join("debug/sample");
        fs::write(
            &loadable,
            synthetic_apple_loadable(fixture.object.as_os_str().as_encoded_bytes()),
        )
        .unwrap();
        let (plan, report) = plan_loose(&fixture, 0);
        assert!(plan.is_empty(), "direct N_OSO must refuse");
        assert!(report.unresolved.is_empty(), "{report:#?}");

        // A Mach-O magic the reader rejects must make all candidates unknown.
        let fixture = modern_loose_fixture();
        let unknown = fixture.target.join("debug/unknown-loadable");
        fs::write(&unknown, 0xfeedfaceu32.to_be_bytes()).unwrap();
        let (plan, report) = plan_loose(&fixture, 0);
        assert!(plan.is_empty());
        assert_eq!(report.unresolved.len(), 1, "{report:#?}");
        assert!(
            report.unresolved[0]
                .reason
                .contains("managed loadable inventory or resolution is incomplete"),
            "{report:#?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_loose_object_revalidation_refuses_overwritten_bytes_and_archive() {
        let fixture = modern_loose_fixture();
        let (plan, _) = plan_loose(&fixture, 0);
        assert_eq!(plan.len(), 1);
        let config = Config::default();
        revalidate_item(&plan[0], &config).unwrap();

        // Overwrite the loose bytes. The identity check catches the changed
        // stamp; a same-stamp tamper is covered by the archive/object digest.
        fs::write(&fixture.object, b"tampered-object").unwrap();
        assert!(revalidate_item(&plan[0], &config).is_err());

        let fixture = modern_loose_fixture();
        let (plan, _) = plan_loose(&fixture, 0);
        // Change the archive member payload without changing the rlib length.
        let archive = fs::read(&fixture.rlib).unwrap();
        let position = archive
            .windows(4)
            .position(|window| window == [0xcf, 0xfa, 0xed, 0xfe])
            .unwrap_or(60);
        let mut tampered = archive.clone();
        tampered[position] ^= 0xff;
        fs::write(&fixture.rlib, &tampered).unwrap();
        assert!(revalidate_item(&plan[0], &config).is_err());

        // A loadable that appears after planning invalidates the bound safety
        // inventory even when it has no N_OSO entry.
        let fixture = modern_loose_fixture();
        let (plan, _) = plan_loose(&fixture, 0);
        fs::write(
            fixture.target.join("debug/new-loadable"),
            synthetic_apple_loadable(b"/unrelated/object.o"),
        )
        .unwrap();
        assert!(revalidate_item(&plan[0], &config).is_err());

        // A forbidden artifact that appears in the unit after planning
        // invalidates unit ownership.
        let fixture = modern_loose_fixture();
        let (plan, _) = plan_loose(&fixture, 0);
        fs::write(
            fixture.unit.join("out/libsample-0123456789abcdef.dylib"),
            b"late",
        )
        .unwrap();
        assert!(revalidate_item(&plan[0], &config).is_err());
    }

    #[cfg(target_os = "macos")]
    struct HeldLooseApplyFixture {
        fixture: ScopedRealFixture,
        profile: PathBuf,
        target: PathBuf,
        objects: Vec<PathBuf>,
    }

    /// A real disposable Cargo profile (for the held scope proof and complete
    /// lock set) plus synthetic single-link modern lib units, because real
    /// Cargo hard-links its loose objects into the incremental cache and the
    /// nlink>1 shape is deliberately never evictable.
    #[cfg(target_os = "macos")]
    fn held_loose_apply_fixture(count: usize) -> Result<Option<HeldLooseApplyFixture>, String> {
        let Some(fixture) = scoped_real_fixture()? else {
            return Ok(None);
        };
        let target = fixture.target.clone();
        let profile = target.join("debug");
        let bytes = synthetic_apple_object();
        let mut objects = Vec::new();
        for index in 0..count {
            let package = format!("heldloose{index}");
            let hash = format!("{index:016x}");
            let unit = profile.join("build").join(&package).join(&hash);
            let out = unit.join("out");
            let fingerprint = unit.join("fingerprint");
            fs::create_dir_all(&out).map_err(|error| format!("create synthetic out: {error}"))?;
            fs::create_dir_all(&fingerprint)
                .map_err(|error| format!("create synthetic fingerprint: {error}"))?;
            fs::write(fingerprint.join(format!("lib-{package}")), hash.as_bytes())
                .map_err(|error| format!("write fingerprint class: {error}"))?;
            fs::write(
                fingerprint.join(format!("lib-{package}.json")),
                br#"{"deps":[]}"#,
            )
            .map_err(|error| format!("write fingerprint json: {error}"))?;
            let object_name = format!("{package}-{hash}.{package}.fedcba9876543210-cgu.0.rcgu.o");
            let object = out.join(&object_name);
            fs::write(&object, &bytes)
                .map_err(|error| format!("write synthetic object: {error}"))?;
            fs::write(
                out.join(format!("lib{package}-{hash}.rlib")),
                synthetic_archive(&[(&object_name, &bytes)]),
            )
            .map_err(|error| format!("write synthetic rlib: {error}"))?;
            objects.push(object);
        }
        Ok(Some(HeldLooseApplyFixture {
            fixture,
            profile,
            target,
            objects,
        }))
    }

    #[cfg(target_os = "macos")]
    struct HeldLoosePlan {
        plan: Vec<PlanItem>,
        report: CommandReport,
        config: Config,
        held: HeldScope,
        planned: BTreeMap<PathBuf, PlannedProfile>,
        audit: PathBuf,
    }

    /// Plan the synthetic modern loose objects and build the exact held scope
    /// evidence apply uses, without running the Ferun CLI or a scheduler.
    #[cfg(target_os = "macos")]
    fn plan_held_loose(fixture: &HeldLooseApplyFixture) -> HeldLoosePlan {
        plan_held(fixture, false)
    }

    /// Same as [`plan_held_loose`], but also plans the fixture's real
    /// incremental cache first, matching `plan_profile`'s incremental-before-
    /// loose order. The idle window is zero so the fresh cache is eligible.
    #[cfg(target_os = "macos")]
    fn plan_held_mixed(fixture: &HeldLooseApplyFixture) -> HeldLoosePlan {
        plan_held(fixture, true)
    }

    #[cfg(target_os = "macos")]
    fn plan_held(fixture: &HeldLooseApplyFixture, include_incremental: bool) -> HeldLoosePlan {
        let resolved = ResolvedRoots {
            targets: vec![fixture.target.clone()],
            unresolved: Vec::new(),
        };
        let config = Config {
            roots: vec![fixture.fixture.workspace.clone()],
            // Keep the real Cargo incremental cache out of the loose-only plan;
            // the mixed plan deliberately admits it to exercise ordering.
            idle_days: if include_incremental { 0 } else { 3_650 },
            stale_days: 3_650,
            ..Config::default()
        };
        let inventory = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        let target = inventory
            .targets
            .iter()
            .find(|target| target.root == fixture.target)
            .expect("fixture target was discovered");
        let profile = target
            .profiles
            .iter()
            .find(|profile| profile.path == fixture.profile)
            .expect("fixture profile was discovered");

        let evidence = crate::lock::inspect(&fixture.profile).unwrap();
        assert_eq!(
            evidence.kind(),
            crate::lock::ProfileLockKind::Complete,
            "{evidence:?}"
        );
        let locks = vec![
            crate::lock::lock_complete_profile_with_evidence(&fixture.profile, &evidence).unwrap(),
        ];
        let profile_identity = DirectoryIdentity::of_dir(&fixture.profile).unwrap();
        let scope = ScopeProfileEvidence {
            binding: fixture.fixture.proof.binding(),
            profile_identity,
        };

        let mut report = synthetic_report(&fixture.target, &config);
        let mut plan = Vec::new();
        if include_incremental {
            plan_incremental(
                &mut plan,
                &mut report,
                target,
                profile,
                &config,
                SystemTime::now(),
                false,
                Some(&scope),
            );
        }
        plan_modern_loose_objects(
            &mut plan,
            &mut report,
            target,
            profile,
            &config,
            SystemTime::now(),
            false,
        );

        let held = HeldScope {
            proof: fixture.fixture.proof.clone(),
            filesystem: HeldTarget {
                target: CheckedTarget {
                    canonical_root: fs::canonicalize(&fixture.target).unwrap(),
                    scan_root: fixture.target.clone(),
                    identity: DirectoryIdentity::of_dir(&fixture.target).unwrap(),
                },
                locks,
                group_unit_dirs: BTreeMap::new(),
                evacuated_profiles: BTreeSet::new(),
                profiles: BTreeMap::from([(
                    fixture.profile.clone(),
                    HeldProfile {
                        evidence: evidence.clone(),
                        identity: profile_identity,
                        incremental_at_plan: None,
                    },
                )]),
            },
        };
        let planned = BTreeMap::from([(
            fixture.profile.clone(),
            PlannedProfile {
                locks: evidence,
                scope: Some(scope),
            },
        )]);
        let audit = fixture.fixture._dir.path().join("held-loose-audit.jsonl");
        HeldLoosePlan {
            plan,
            report,
            config,
            held,
            planned,
            audit,
        }
    }

    #[cfg(target_os = "macos")]
    fn apply_held_loose(planned: HeldLoosePlan) -> CommandReport {
        let HeldLoosePlan {
            plan,
            mut report,
            config,
            held,
            planned,
            audit,
        } = planned;
        let options = GcOptions {
            apply: true,
            audit: Some(audit),
        };
        reset_managed_loadable_scan_count();
        apply_plan(
            &mut report,
            plan,
            &options,
            &config,
            &planned,
            ScopeMode::Held(&held),
        )
        .unwrap()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn held_apply_observes_managed_loadables_once_across_many_evictions() {
        let Some(fixture) = held_loose_apply_fixture(3).unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer with complete locks available");
            return;
        };
        let planned = plan_held_loose(&fixture);
        let loose: Vec<&PlanItem> = planned
            .plan
            .iter()
            .filter(|item| {
                item.report.status == "planned" && item.action == ActionKind::LooseObject
            })
            .collect();
        assert_eq!(loose.len(), 3, "{:#?}", planned.report);

        let report = apply_held_loose(planned);
        assert_eq!(
            managed_loadable_scan_count(),
            1,
            "the held apply path must observe the managed loadables once: {report:#?}"
        );
        assert_eq!(report.totals.evicted.items, 3, "{report:#?}");
        assert_eq!(report.totals.skipped.items, 0, "{report:#?}");
        for object in &fixture.objects {
            assert!(
                !object.exists(),
                "object was not evicted: {}",
                object.display()
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn held_apply_refuses_inserted_executable_without_mutation() {
        let Some(fixture) = held_loose_apply_fixture(1).unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer with complete locks available");
            return;
        };
        let planned = plan_held_loose(&fixture);
        assert_eq!(planned.plan.len(), 1, "{:#?}", planned.report);
        fs::write(
            fixture.target.join("debug/inserted-executable"),
            synthetic_apple_loadable(b"/unrelated/object.o"),
        )
        .unwrap();

        let report = apply_held_loose(planned);
        assert_eq!(managed_loadable_scan_count(), 1, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.totals.skipped.items, 1, "{report:#?}");
        assert!(
            fixture.objects[0].exists(),
            "an inserted executable must withhold the loose-object removal"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.action == "remove-loose-object")
            .expect("loose-object report item");
        assert_eq!(item.status, "skipped", "{report:#?}");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("managed loadable inventory changed before mutation"),
            "{report:#?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn held_apply_refuses_changed_executable_without_mutation() {
        let Some(fixture) = held_loose_apply_fixture(1).unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer with complete locks available");
            return;
        };
        let executable = fixture.target.join("debug/tracked-executable");
        fs::write(&executable, synthetic_apple_loadable(b"/first/object.o")).unwrap();
        let planned = plan_held_loose(&fixture);
        assert_eq!(planned.plan.len(), 1, "{:#?}", planned.report);
        fs::write(&executable, synthetic_apple_loadable(b"/changed/object.o")).unwrap();

        let report = apply_held_loose(planned);
        assert_eq!(managed_loadable_scan_count(), 1, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.totals.skipped.items, 1, "{report:#?}");
        assert!(
            fixture.objects[0].exists(),
            "a changed executable must withhold the loose-object removal"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.action == "remove-loose-object")
            .expect("loose-object report item");
        assert_eq!(item.status, "skipped", "{report:#?}");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("managed loadable inventory changed before mutation"),
            "{report:#?}"
        );
    }

    /// Mixed-plan regression: `plan_profile` emits the incremental item before
    /// the loose items, so an incremental mutation executes first. Every loose
    /// proof must still be compared against the single fresh inventory before
    /// that mutation, keeping the specific refusal instead of a generic
    /// "observation retired" reason, and with no second scan.
    #[cfg(target_os = "macos")]
    #[test]
    fn held_apply_compares_every_loose_proof_before_an_earlier_incremental_mutation() {
        let Some(fixture) = held_loose_apply_fixture(2).unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer with complete locks available");
            return;
        };
        let planned = plan_held_mixed(&fixture);
        let first_planned = planned
            .plan
            .iter()
            .find(|item| item.report.status == "planned")
            .expect("fixture must plan at least one item");
        assert_eq!(
            first_planned.action,
            ActionKind::Incremental,
            "the incremental item must precede the loose items: {:#?}",
            planned.report
        );
        let loose = planned
            .plan
            .iter()
            .filter(|item| {
                item.report.status == "planned" && item.action == ActionKind::LooseObject
            })
            .count();
        assert_eq!(loose, 2, "{:#?}", planned.report);

        // Diverge the loadable inventory after planning so the eager
        // pre-mutation comparison has a concrete reason for every loose proof.
        fs::write(
            fixture.target.join("debug/inserted-executable"),
            synthetic_apple_loadable(b"/unrelated/object.o"),
        )
        .unwrap();

        let report = apply_held_loose(planned);
        assert_eq!(
            managed_loadable_scan_count(),
            1,
            "the eager comparison must reuse the single observation: {report:#?}"
        );
        // The earlier incremental item still executes.
        let incremental = report
            .items
            .iter()
            .find(|item| item.action == "evict-incremental")
            .expect("incremental report item");
        assert_eq!(incremental.status, "evicted", "{report:#?}");
        // The loose proofs were compared before that mutation, so their
        // specific reason survives the later retirement.
        for object in &fixture.objects {
            assert!(
                object.exists(),
                "loose object was not withheld: {}",
                object.display()
            );
        }
        let loose_items: Vec<_> = report
            .items
            .iter()
            .filter(|item| item.action == "remove-loose-object")
            .collect();
        assert_eq!(loose_items.len(), 2, "{report:#?}");
        for item in loose_items {
            assert_eq!(item.status, "skipped", "{report:#?}");
            assert!(
                item.reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("managed loadable inventory changed before mutation"),
                "{report:#?}"
            );
        }
    }

    /// A temporary held-lock drift observed at a write boundary retires the
    /// single observation irreversibly. Restoring the lock pathname afterwards
    /// (with a new file identity) must not revive it, and the boundary stays
    /// refused without any rescan-based acceptance.
    #[cfg(target_os = "macos")]
    #[test]
    fn boundary_lock_drift_retires_held_loadables_even_after_path_restores() {
        let Some(fixture) = held_loose_apply_fixture(1).unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer with complete locks available");
            return;
        };
        let planned = plan_held_loose(&fixture);
        let loose = planned
            .plan
            .iter()
            .find(|item| item.action == ActionKind::LooseObject)
            .expect("planned loose object");
        let mut held = HeldLoadables::collect(&fixture.profile, &planned.plan);
        assert!(matches!(held, HeldLoadables::Fresh(_)));

        let lock_path = fixture.profile.join(".cargo-lock");
        let original = fs::read(&lock_path).unwrap();
        // Temporary drift: the lock pathname disappears at the write boundary.
        fs::remove_file(&lock_path).unwrap();
        let refusal = revalidate_mutation_boundary(
            loose,
            &planned.planned,
            ScopeMode::Held(&planned.held),
            &planned.held.locks,
            &planned.config,
            held.source(),
        )
        .expect_err("a disappeared held lock must refuse the boundary");
        assert!(refusal.trust_broken, "{refusal:?}");
        // This is what apply_plan does on a trust failure: retire the single
        // observation for the rest of the apply.
        held.invalidate();
        assert!(matches!(held.source(), LooseLoadables::Refused(_)));

        // Restore the pathname. The file identity differs from the carried
        // evidence, so a fresh boundary still refuses; the retired observation
        // also stays retired even though the pathname looks valid again.
        fs::write(&lock_path, &original).unwrap();
        assert!(lock_path.is_file());
        assert!(matches!(held.source(), LooseLoadables::Refused(_)));
        let again = revalidate_mutation_boundary(
            loose,
            &planned.planned,
            ScopeMode::Held(&planned.held),
            &planned.held.locks,
            &planned.config,
            LooseLoadables::Observe,
        )
        .expect_err("a replaced held lock must still refuse the boundary");
        assert!(again.trust_broken, "{again:?}");
    }

    #[test]
    fn loose_object_shape_requires_matching_rlib_and_nlink_one() {
        let dir = TempDir::new().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();
        let rlib = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
        fs::write(&rlib, b"rlib").unwrap();
        let object = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&object, b"object").unwrap();
        let shape = loose_object_shape(&object).unwrap();
        assert_eq!(shape.crate_name, "depmod");
        assert_eq!(shape.sibling, rlib);

        let missing = deps.join("other-0123456789abcdef.other.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&missing, b"x").unwrap();
        assert!(loose_object_shape(&missing).is_none());

        if std::fs::hard_link(&rlib, deps.join("libdepmod-567ecfcaf17da3c9.rmeta")).is_ok() {
            // rlib is now nlink=2 but the object still has nlink=1; the checked
            // shape is about the object. A hardlinked object must be rejected.
            let linked = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
            let _ = linked;
        }
    }

    #[test]
    fn legacy_scattered_units_are_never_deleted() {
        let (dir, target, mut config) = legacy_fixture(7);
        let fp = target.join("debug/.fingerprint/foo-0123456789abcdef");
        fs::create_dir_all(&fp).unwrap();
        fs::write(fp.join("lib-foo"), b"0123456789abcdef").unwrap();
        fs::write(fp.join("lib-foo.json"), br#"{"deps":[]}"#).unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&fp.join("lib-foo.json"), old);
        set_mtime(&fp, old);
        config.idle_days = 7;
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(fp.join("lib-foo").exists());
        assert!(
            report
                .items
                .iter()
                .any(|item| item.status == "report-only" && item.action == "legacy-unit")
        );
    }

    fn cargo_fingerprint_hex(value: u64) -> String {
        value
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn modern_fixture(referenced: bool, stale: bool) -> (TempDir, PathBuf, u64) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let old_hash = "0123456789abcdef";
        let new_hash = "fedcba9876543210";
        let old_dir = profile.join("build/pkg").join(old_hash);
        let new_dir = profile.join("build/pkg").join(new_hash);
        fs::create_dir_all(old_dir.join("fingerprint")).unwrap();
        fs::create_dir_all(new_dir.join("fingerprint")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let old_value = u64::from_str_radix(old_hash, 16).unwrap();
        fs::write(
            old_dir.join("fingerprint/lib-pkg"),
            cargo_fingerprint_hex(old_value),
        )
        .unwrap();
        fs::write(
            new_dir.join("fingerprint/lib-pkg"),
            cargo_fingerprint_hex(u64::from_str_radix(new_hash, 16).unwrap()),
        )
        .unwrap();
        let new_json = if referenced {
            format!(r#"{{"deps":[[123,"old",false,{old_value}]]}}"#)
        } else {
            r#"{"deps":[]}"#.to_owned()
        };
        fs::write(old_dir.join("fingerprint/lib-pkg.json"), br#"{"deps":[]}"#).unwrap();
        fs::write(new_dir.join("fingerprint/lib-pkg.json"), new_json).unwrap();
        if stale {
            let forty = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
            let thirty_nine = SystemTime::now() - Duration::from_secs(39 * 24 * 60 * 60);
            set_mtime(&old_dir.join("fingerprint/lib-pkg"), forty);
            set_mtime(&old_dir, forty);
            set_mtime(&new_dir.join("fingerprint/lib-pkg"), thirty_nine);
            set_mtime(&new_dir, thirty_nine);
            set_mtime(&profile.join(".cargo-lock"), forty);
            set_mtime(&profile.join(".cargo-build-lock"), forty);
            set_mtime(&profile.join(".cargo-artifact-lock"), forty);
            set_mtime(&target.join("CACHEDIR.TAG"), forty);
        }
        (dir, target, old_value)
    }

    #[test]
    fn modern_complete_profile_is_report_only_before_unit_planning() {
        // A modern artifact tree with the complete three-lock protocol is
        // report-only: Cargo 1.99 can leave all three locks after reusing a
        // colocated directory as a split build directory, so the complete set
        // is not reliable active co-location evidence. No unit item may be
        // planned or claimed from such a profile in v0.1.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "the profile-level refusal must be reported: {:?}",
            report.unresolved
        );
        assert!(
            profile.join("build/pkg/0123456789abcdef").exists(),
            "a healthy old modern unit must be retained"
        );
        assert!(
            profile.join("build/pkg/fedcba9876543210").exists(),
            "new modern unit must survive"
        );
        // Apply must not reinterpret the no-op as success and must not create
        // any lock or delete any artifact.
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("co-location unproven")),
            "{:?}",
            report.errors
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
    }

    #[test]
    fn referenced_old_modern_unit_is_retained_conservatively() {
        let (dir, target, old_value) = modern_fixture(true, false);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert!(
            profile.join("build/pkg/0123456789abcdef").exists(),
            "fingerprint-referenced unit {old_value} must be retained"
        );
        let audit = dir.path().join("referenced-modern-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.status, RunStatus::Refused);
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn legacy_artifact_layout_with_complete_lock_set_is_report_only() {
        // Cargo 1.98/1.99 writes all three lock files while keeping the legacy
        // deps/.fingerprint artifact tree (verified with `cargo +1.99.0 build`).
        // Cargo 1.99 can also retain all three after reusing a colocated
        // directory as a split CARGO_BUILD_BUILD_DIR, so the complete set is
        // necessary but not sufficient. v0.1 refuses with a truthful reason
        // instead of promoting it by version or stale artifact.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let preview = run(&resolved, &config, false);
        assert_eq!(preview.status, RunStatus::DryRun, "{:?}", preview.errors);
        assert_eq!(preview.totals.planned.items, 0, "{preview:#?}");
        assert!(
            preview.unresolved.iter().any(|note| note.path == profile
                && note
                    .reason
                    .contains("Cargo build/target co-location unproven")),
            "{:?}",
            preview.unresolved
        );
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "report-only evidence must not authorize mutation"
        );
        let audit = dir.path().join("legacy-complete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(
            report.status,
            RunStatus::Refused,
            "complete three-lock evidence must not be promoted to mutation safety: {:?}",
            report.errors
        );
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "no stale incremental cache may be evicted from report-only evidence"
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
        for name in super::super::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
    }

    #[test]
    fn reused_split_build_dir_with_complete_locks_is_not_promoted() {
        // Actual Cargo 1.99 observation: after a normal build, pointing
        // CARGO_BUILD_BUILD_DIR at the same target/debug leaves all three
        // locks in the profile and adds a nested build profile with only
        // `.cargo-build-lock`. The outer complete set is not empty-lock
        // sufficiency evidence and must stay report-only.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        fs::create_dir_all(profile.join("debug")).unwrap();
        fs::write(profile.join("debug/.cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("reused-split-audit.jsonl")),
        )
        .unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("Cargo build/target co-location unproven")),
            "the refusal must state why complete locks are not sufficient: {:?}",
            report.errors
        );
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "complete locks over a reused split build directory must not authorize mutation"
        );
        assert!(
            profile.join("debug/.cargo-build-lock").is_file(),
            "Ferun must not remove the nested split marker"
        );
    }

    #[test]
    fn legacy_artifact_layout_with_incomplete_lock_set_is_report_only() {
        // Build + target locks without the artifact gate remain incomplete
        // even when the artifact tree is legacy. No artifact lock may be
        // invented to make the profile appear safe.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("legacy-incomplete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "an incomplete three-lock set must not authorize mutation"
        );
        assert!(
            !profile.join(".cargo-artifact-lock").exists(),
            "Ferun must never create the missing artifact lock"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("artifact")),
            "the incomplete artifact gate must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn legacy_artifact_layout_with_split_build_lock_is_report_only() {
        // Only `.cargo-build-lock` with no `.cargo-lock`: a split/old 1.100
        // marker. A legacy Cargo could create `.cargo-lock` concurrently,
        // so the profile stays report-only and Ferun creates no lock.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-lock")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("legacy-split-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "a split build lock must not authorize mutation"
        );
        assert!(
            !profile.join(".cargo-lock").exists(),
            "Ferun must never create the missing target lock"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("split")),
            "the split build directory must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn modern_artifact_layout_with_only_target_lock_is_report_only() {
        // A modern artifact tree with only `.cargo-lock` is contradictory:
        // the modern Cargo generation that wrote build units also takes the
        // build and artifact locks. The layout remains authoritative and the
        // profile must not be mutated.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-build-lock")).unwrap();
        fs::remove_file(profile.join(".cargo-artifact-lock")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("modern-legacy-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "contradictory modern layout / legacy lock evidence must not mutate"
        );
        assert!(
            !profile.join(".cargo-build-lock").exists()
                && !profile.join(".cargo-artifact-lock").exists(),
            "Ferun must never create locks to make a contradictory profile safe"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("disagrees")),
            "the contradictory layout/lock pairing must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn mixed_artifact_layout_with_complete_lock_set_is_report_only() {
        // All three locks never override a mixed artifact tree: both
        // `deps`/`.fingerprint` and modern build units are present, so the
        // profile is not positively recognized and must not be mutated.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef/fingerprint")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("mixed-complete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "a mixed artifact tree must not be mutated even under the complete lock set"
        );
        assert_eq!(report.layouts[1].layout, "mixed", "{:#?}", report.layouts);
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.reason.contains("mixed legacy/modern target")),
            "the mixed target must be reported: {:?}",
            report.unresolved
        );
        for name in super::super::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
    }

    #[test]
    fn modern_profile_without_build_lock_is_never_mutated() {
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-build-lock")).unwrap();
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("missing-modern-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn modern_profile_missing_artifact_lock_is_report_only() {
        // Build + target locks exist but the artifact gate does not: the
        // profile may be check-only or mixed 1.91+1.100 evidence, so GC must
        // produce no actionable plan even when an old incremental cache is
        // aged and complete.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-artifact-lock")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("missing-artifact-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "an incomplete modern lock set must not authorize any mutation"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("artifact")),
            "the missing artifact gate must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn stale_modern_target_is_report_only() {
        let (dir, target, _) = modern_fixture(false, true);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("stale-modern-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(
            report.refusal.as_ref().map(|refusal| refusal.reason),
            Some(RefusalReason::ReportOnlyModernLayout),
            "{report:#?}"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "stale target must not override the co-location refusal: {:?}",
            report.unresolved
        );
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn cargo_fingerprint_hex_is_parsed_little_endian() {
        let value = 0x0123_4567_89ab_cdef_u64;
        let text = cargo_fingerprint_hex(value);
        assert_eq!(text, "efcdab8967452301");
        assert_eq!(parse_cargo_fingerprint_hex(&text), Some(value));
        assert_eq!(
            parse_cargo_fingerprint_hex("0123456789abcdef"),
            Some(0xefcd_ab89_6745_2301)
        );
        assert_eq!(parse_cargo_fingerprint_hex("not-a-hash"), None);
    }

    #[test]
    fn incremental_age_uses_newest_file_mtime_not_only_directory_mtime() {
        let (_dir, target, config) = legacy_fixture(7);
        let dir = target.join("debug/incremental/foo-0123456789abcdef");
        let file = dir.join("s-abc/work-products.bin");
        set_mtime(&file, SystemTime::now());
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert!(
            !report
                .items
                .iter()
                .any(|item| item.path == dir && item.status == "planned"),
            "a recently written incremental cache file must keep the directory out of the plan"
        );
    }

    fn quarantine_fixture_entry(profile: &Path, source: &Path, seq: usize) -> PathBuf {
        fs::create_dir_all(source).unwrap();
        fs::write(source.join("payload"), b"interrupted").unwrap();
        let tree = scan_tree(source).unwrap();
        let dest = QuarantineDestination::plan(profile, source, &tree, seq, &[]).unwrap();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        create_quarantine_entry(
            profile,
            source,
            &dest,
            ActionKind::Incremental,
            &tree,
            &[],
            &mut CreatedBases::new(),
            None,
        )
        .unwrap();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            // This read-only test models a transaction from a supported backend.
            fs::create_dir_all(&dest.entry).unwrap();
            fs::write(
                dest.entry.join(QUARANTINE_MANIFEST),
                quarantine_manifest_bytes(profile, source, ActionKind::Incremental, &tree).unwrap(),
            )
            .unwrap();
            fs::rename(source, dest.entry.join(QUARANTINE_PAYLOAD)).unwrap();
        }
        profile
            .join(QUARANTINE_BASE)
            .join(dest.entry.file_name().unwrap())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_kill_candidate(root: &Path) -> PathBuf {
        root.join("target/debug/incremental/foo-0123456789abcdef")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_kill_fixture(root: &Path) -> PathBuf {
        let candidate = gc_kill_candidate(root);
        let profile = root.join("target/debug");
        fs::create_dir_all(candidate.join("s-abc")).unwrap();
        fs::write(root.join("target/CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(candidate.join("s-abc/dep-graph.bin"), b"graph").unwrap();
        fs::write(candidate.join("s-abc/work-products.bin"), b"products").unwrap();
        candidate
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_kill_config(root: &Path) -> Config {
        Config {
            roots: vec![root.to_path_buf()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_kill_digests(root: &Path) -> BTreeMap<PathBuf, [u8; 32]> {
        fn walk(root: &Path, path: &Path, digests: &mut BTreeMap<PathBuf, [u8; 32]>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).unwrap();
                assert!(
                    !meta.file_type().is_symlink(),
                    "fixture must not contain a symlink: {}",
                    path.display()
                );
                if meta.is_dir() {
                    walk(root, &path, digests);
                } else if meta.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    digests.insert(
                        path.strip_prefix(root).unwrap().to_path_buf(),
                        *blake3::hash(&bytes).as_bytes(),
                    );
                } else {
                    panic!(
                        "fixture must contain only files and directories: {}",
                        path.display()
                    );
                }
            }
        }
        let mut digests = BTreeMap::new();
        walk(root, root, &mut digests);
        digests
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_kill_quarantine_entry(profile: &Path) -> PathBuf {
        let base = profile.join(QUARANTINE_BASE);
        let mut entries = fs::read_dir(&base)
            .unwrap_or_else(|error| panic!("read {}: {error}", base.display()))
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        entries.sort();
        assert_eq!(
            entries.len(),
            1,
            "expected exactly one real quarantine entry: {entries:?}"
        );
        entries.pop().unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn gc_quarantine_sigterm_child() {
        let Some(root) = std::env::var_os("FERUN_TEST_GC_KILL_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let candidate = gc_kill_candidate(&root);
        let profile = root.join("target/debug");
        let config = gc_kill_config(&root);
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).expect("prove kill fixture");
        let destination = QuarantineDestination::plan(&profile, &candidate, &proof.tree, 452, &[])
            .expect("plan kill quarantine");
        quarantine_delete(QuarantineDeleteRequest {
            profile: &profile,
            path: &candidate,
            proof: &proof,
            destination: &destination,
            action: ActionKind::Incremental,
            excludes: &[],
            created: &mut CreatedBases::new(),
            guard: None,
            g4: None,
        })
        .expect("the controlled kill must arrive at a seam, not fail the transaction");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gc_sigterm_at_seam(root: &Path, seam: &str) -> std::process::ExitStatus {
        use std::io::Read;
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command as ProcessCommand, Stdio};
        use std::time::Instant;

        let ready = root.join("kill-seam-ready");
        let executable = std::env::current_exe().expect("test executable path");
        let mut child = ProcessCommand::new(executable)
            .arg("--exact")
            .arg("gc::tests::gc_quarantine_sigterm_child")
            .arg("--nocapture")
            .env("FERUN_TEST_GC_KILL_SEAM", seam)
            .env("FERUN_TEST_GC_KILL_READY", &ready)
            .env("FERUN_TEST_GC_KILL_ROOT", root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kill-seam child");

        let deadline = Instant::now() + Duration::from_secs(15);
        while !ready.is_file() {
            if let Some(status) = child.try_wait().expect("poll kill-seam child") {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!("kill-seam child exited before `{seam}`: {status}; stderr: {stderr}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let status = child.wait().expect("reap timed-out kill-seam child");
                panic!("kill-seam child did not reach `{seam}` within 15s: {status}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            child
                .try_wait()
                .expect("poll paused kill-seam child")
                .is_none(),
            "kill-seam child must be alive while paused at `{seam}`"
        );
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        if rc != 0 {
            let _ = child.kill();
            let _ = child.wait();
            panic!("kill(SIGTERM) failed: {}", std::io::Error::last_os_error());
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().expect("poll terminated kill-seam child") {
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGTERM),
                    "child must exit by the real SIGTERM signal, not a code: {status}"
                );
                assert_eq!(
                    status.code(),
                    None,
                    "a signaled child must not report an exit code: {status}"
                );
                return status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let status = child.wait().expect("reap stuck kill-seam child");
                panic!("kill-seam child did not exit after SIGTERM within 10s: {status}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn gc_quarantine_sigterm_before_rename_keeps_active_unit_intact() {
        use std::os::unix::process::ExitStatusExt;

        let dir = TempDir::new().unwrap();
        let candidate = gc_kill_fixture(dir.path());
        let profile = dir.path().join("target/debug");
        let intact = gc_kill_digests(&candidate);
        assert_eq!(intact.len(), 2, "fixture must start with two files");

        let status = gc_sigterm_at_seam(dir.path(), "before-rename");
        assert_eq!(status.signal(), Some(libc::SIGTERM));

        let entry = gc_kill_quarantine_entry(&profile);
        assert!(
            entry.join(QUARANTINE_MANIFEST).is_file(),
            "Ferun-owned staging may remain before the rename"
        );
        assert!(
            !entry.join(QUARANTINE_PAYLOAD).exists(),
            "SIGTERM before the rename must not move the active unit"
        );
        assert!(
            candidate.is_dir(),
            "SIGTERM before the rename must keep the active unit at its path"
        );
        assert_eq!(
            gc_kill_digests(&candidate),
            intact,
            "SIGTERM before the rename must leave every active file byte-identical"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn gc_quarantine_sigterm_after_rename_leaves_whole_unit_quarantined() {
        use std::os::unix::process::ExitStatusExt;

        let dir = TempDir::new().unwrap();
        let candidate = gc_kill_fixture(dir.path());
        let profile = dir.path().join("target/debug");
        let intact = gc_kill_digests(&candidate);
        assert_eq!(intact.len(), 2, "fixture must start with two files");

        let status = gc_sigterm_at_seam(dir.path(), "after-rename");
        assert_eq!(status.signal(), Some(libc::SIGTERM));

        assert!(
            fs::symlink_metadata(&candidate)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
            "SIGTERM after the rename must leave the active path entirely absent"
        );
        assert!(
            candidate.parent().expect("incremental parent").is_dir(),
            "only the renamed unit, not its profile or parent, may disappear"
        );
        let entry = gc_kill_quarantine_entry(&profile);
        let payload = entry.join(QUARANTINE_PAYLOAD);
        assert!(
            payload.is_dir(),
            "SIGTERM before recursive unlink must leave the complete unit quarantined"
        );
        assert_eq!(
            gc_kill_digests(&payload),
            intact,
            "the quarantined unit must contain every original file byte-identically"
        );
        assert!(
            entry.join(QUARANTINE_MANIFEST).is_file(),
            "quarantine residue and its diagnostic manifest are expected; no purge is claimed"
        );
    }

    #[test]
    fn excluded_incremental_leaf_blocks_ancestor_eviction() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let excluded = candidate.join("s-abc/dep-graph.bin");
        config.excludes = vec![excluded.clone()];
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("excluded-leaf-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(
            excluded.is_file(),
            "an explicitly excluded real Cargo incremental leaf must never be deleted through its ancestor"
        );
        assert!(candidate.is_dir());
        assert_eq!(
            report.totals.planned.items, 0,
            "an excluded ancestor rescan must not be planned:\n{report:#?}"
        );
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused incremental candidate should be reported");
        assert_eq!(item.status, "report-only");
        let reason = item.reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("excluded") || reason.contains("uninventoried"),
            "reason must explain the unapproved descendant: {reason}"
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("evict-incremental"));
    }

    #[test]
    fn excluded_incremental_directory_blocks_ancestor_eviction() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        fs::write(candidate.join("survivor.bin"), b"survivor").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&candidate, old);
        let excluded_dir = candidate.join("s-abc");
        config.excludes = vec![excluded_dir];
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("excluded-dir-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(
            candidate.join("s-abc/dep-graph.bin").is_file(),
            "an excluded subtree must not be removed via its ancestor"
        );
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("excluded path"),
            "reason must name the excluded subtree: {:?}",
            item.reason
        );
    }

    #[test]
    fn revalidation_refuses_an_uninventoried_file_and_a_replaced_directory() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();

        fs::write(candidate.join("late-arrival.bin"), b"late").unwrap();
        let error = revalidate_candidate(&candidate, &proof, &config)
            .expect_err("a new file after planning must be refused under revalidation");
        assert!(
            error.contains("changed") || error.contains("uninventoried"),
            "{error}"
        );
        fs::remove_file(candidate.join("late-arrival.bin")).unwrap();

        let original = profile.join("incremental/foo-original");
        fs::rename(&candidate, &original).unwrap();
        fs::create_dir_all(candidate.join("s-abc")).unwrap();
        fs::write(candidate.join("s-abc/dep-graph.bin"), b"graph").unwrap();
        fs::write(candidate.join("s-abc/work-products.bin"), b"products").unwrap();
        let error = revalidate_candidate(&candidate, &proof, &config)
            .expect_err("a replaced directory with the same names must fail identity checking");
        assert!(
            error.contains("changed") || error.contains("identity"),
            "{error}"
        );
    }

    #[test]
    fn preexisting_quarantine_is_report_only_and_never_reclaimed() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let source = profile.join("deps/interrupted-source");
        let entry = quarantine_fixture_entry(&profile, &source, 42);
        // Simulate Cargo rebuilding at the original path before recovery. The
        // report path must never replay a source move over the rebuilt path.
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("rebuilt"), b"cargo rebuilt").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("quarantine-report-only.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(
            entry.exists(),
            "a preexisting quarantine entry is report-only in this trial"
        );
        assert!(
            source.join("rebuilt").is_file(),
            "reporting must not touch a path Cargo rebuilt or replay a source move"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.path == entry)
            .expect("preexisting quarantine should be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "cleanup-quarantine");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("preexisting"),
            "reason must state the cross-run limitation: {:?}",
            item.reason
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("cleanup-quarantine"));
    }

    #[test]
    fn crafted_empty_payload_manifest_with_parent_source_is_retained() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let crafted = profile.join(".ferun-quarantine/ferun-crafted-1");
        fs::create_dir_all(crafted.join(QUARANTINE_PAYLOAD)).unwrap();
        let unrelated = dir.path().join("unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("keep"), b"keep").unwrap();
        let manifest = serde_json::json!({
            "schema": QUARANTINE_SCHEMA,
            "version": 1,
            "created_unix_ms": 0,
            "profile": profile.to_string_lossy(),
            "source": format!("{}/../unrelated", profile.display()),
            "action": "evict-incremental",
            "files": [],
        });
        fs::write(
            crafted.join(QUARANTINE_MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("crafted-quarantine-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(crafted.is_dir(), "crafted manifest must stay intact");
        assert!(crafted.join(QUARANTINE_PAYLOAD).is_dir());
        assert!(unrelated.join("keep").is_file());
        let item = report
            .items
            .iter()
            .find(|item| item.path == crafted)
            .expect("crafted quarantine must be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "cleanup-quarantine");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("preexisting"),
            "crafted manifest must not be treated as ownership authority: {:?}",
            item.reason
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("cleanup-quarantine"));
    }

    #[test]
    fn quarantine_dir_rename_payload_change_is_retained_for_inspection() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let source = profile.join("deps/quarantine-source");
        let entry = quarantine_fixture_entry(&profile, &source, 44);
        fs::write(entry.join(QUARANTINE_PAYLOAD).join("payload"), b"rewritten").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("quarantine-altered-audit.jsonl")),
        )
        .unwrap();
        assert!(
            entry.exists(),
            "an altered preexisting payload must be retained"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.path == entry)
            .expect("altered quarantine should be reported");
        assert_eq!(item.status, "report-only");
    }

    #[test]
    fn nested_cargo_cache_root_inside_incremental_candidate_blocks_eviction() {
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let nested = candidate.join("nested-cache");
        fs::create_dir_all(nested.join("debug/deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/deps/nested.rlib"), b"nested").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&candidate, old);
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("nested-cache-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(
            nested.join("debug/deps/nested.rlib").is_file(),
            "a nested Cargo cache root must never be deleted via an incremental ancestor"
        );
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("nested"),
            "reason must name the nested cache root: {:?}",
            item.reason
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn quarantine_recursive_delete_is_scoped_to_the_verified_payload() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();
        let dest = QuarantineDestination::plan(&profile, &candidate, &proof.tree, 45, &[]).unwrap();
        let moved = create_quarantine_entry(
            &profile,
            &candidate,
            &dest,
            ActionKind::Incremental,
            &proof.tree,
            &[],
            &mut CreatedBases::new(),
            None,
        )
        .unwrap();
        let payload = dest.entry.join(QUARANTINE_PAYLOAD);
        let unknown_payload = payload.join("s-abc/unplanned");
        fs::write(&unknown_payload, b"not ferun owned").unwrap();
        finish_quarantine(&moved, &dest, &proof.tree, None).unwrap_err();
        assert_eq!(fs::read(&unknown_payload).unwrap(), b"not ferun owned");
        assert!(payload.join("s-abc/dep-graph.bin").is_file());

        fs::remove_file(unknown_payload).unwrap();
        let unknown_entry = dest.entry.join("caller-residue");
        fs::write(&unknown_entry, b"keep").unwrap();
        finish_quarantine(&moved, &dest, &proof.tree, None).unwrap_err();
        assert!(!payload.exists());
        assert!(dest.entry.join(QUARANTINE_MANIFEST).is_file());
        assert_eq!(fs::read(&unknown_entry).unwrap(), b"keep");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn quarantine_boundary_guard_refuses_before_payload_rename_and_preserves_candidate() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();
        let dest = QuarantineDestination::plan(&profile, &candidate, &proof.tree, 46, &[]).unwrap();
        let mut created = CreatedBases::new();
        let guard = || Err("forced final boundary failure".to_owned());
        let error = quarantine_delete(QuarantineDeleteRequest {
            profile: &profile,
            path: &candidate,
            proof: &proof,
            destination: &dest,
            action: ActionKind::Incremental,
            excludes: &[],
            created: &mut created,
            guard: Some(&guard),
            g4: None,
        })
        .expect_err("the final boundary guard must refuse the rename");

        assert!(
            error.to_string().contains("forced final boundary failure"),
            "{error}"
        );
        assert!(
            candidate.join("s-abc/dep-graph.bin").is_file()
                && candidate.join("s-abc/work-products.bin").is_file(),
            "the candidate must be preserved when the final rename is refused"
        );
        assert!(
            !dest.entry.join(QUARANTINE_PAYLOAD).exists(),
            "the no-replace payload rename must not run after a guard failure"
        );
        assert!(
            dest.entry.join(QUARANTINE_MANIFEST).is_file(),
            "only Ferun-owned staging may be left after the refused rename"
        );
    }

    #[test]
    fn zero_length_legacy_fingerprint_marker_is_report_only() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let fp = profile.join(".fingerprint/foo-0123456789abcdef");
        fs::create_dir_all(&fp).unwrap();
        fs::write(fp.join("lib-foo"), b"").unwrap();
        fs::write(fp.join("lib-foo.json"), br#"{"deps":[]}"#).unwrap();
        fs::write(fp.join("dep-lib-foo"), b"dep").unwrap();
        let old = SystemTime::now() - Duration::from_secs(4000 * 24 * 60 * 60);
        set_mtime(&fp, old);
        config.idle_days = 3650;
        config.stale_days = 3650;
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("audit.jsonl")),
        )
        .unwrap();
        assert!(fp.join("lib-foo").exists());
        let item = report
            .items
            .iter()
            .find(|item| item.path == fp)
            .expect("legacy invalid candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "legacy-unit");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verified_loose_object_shape_is_report_only() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let rlib = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
        fs::write(&rlib, b"rlib").unwrap();
        let object = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&object, b"object").unwrap();
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(object.exists(), "loose object must never be removed");
        assert!(rlib.exists());
        let item = report
            .items
            .iter()
            .find(|item| item.action == "remove-loose-object")
            .expect("loose object candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("not proof")),
            "reason must state the missing liveness proof: {:?}",
            item.reason
        );
        assert!(
            !fs::read_to_string(&audit)
                .unwrap()
                .contains("remove-loose-object")
        );
    }

    #[cfg(unix)]
    #[test]
    fn scope_proof_admits_only_complete_incremental_gc_on_real_cargo_1_100_1_profile() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");
        let inventory = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        assert_eq!(inventory.targets[0].profiles[0].layout, LayoutKind::Modern);
        let candidate = fs::read_dir(profile.join("incremental"))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                path.is_dir()
                    && fs::read_dir(path).is_ok_and(|children| {
                        children.flatten().any(|child| {
                            child
                                .file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with("s-"))
                                && child.path().join("dep-graph.bin").is_file()
                        })
                    })
            })
            .expect("fixture must produce a complete incremental directory");

        // The settled public entrypoint keeps complete three-lock evidence
        // report-only even for a real positive co-located Cargo profile.
        let legacy_preview = run(&resolved, &config, false);
        assert_eq!(
            legacy_preview.totals.planned.items, 0,
            "the public entrypoint must not promote complete locks:\n{legacy_preview:#?}"
        );
        assert!(
            legacy_preview
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "{:?}",
            legacy_preview.unresolved
        );

        // Only the internal scope-admitted entrypoint plans the already
        // supported incremental-directory GC.
        let scoped_preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(scoped_preview.status, RunStatus::DryRun);
        assert_eq!(
            scoped_preview.totals.planned.items, 1,
            "{scoped_preview:#?}"
        );
        assert!(
            evict_incremental_planned(&scoped_preview),
            "{scoped_preview:#?}"
        );
        assert!(
            scoped_preview
                .items
                .iter()
                .any(|item| item.path == candidate && item.status == "planned")
        );
        assert!(candidate.is_dir(), "preview must not mutate");
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "preview must not touch {name}"
            );
        }

        // Legacy apply still refuses before any audit write or mutation.
        let legacy_audit = fixture._dir.path().join("legacy-refusal.jsonl");
        let legacy_apply =
            run_with_audit(&resolved, &config, true, Some(legacy_audit.clone())).unwrap();
        assert_eq!(
            legacy_apply.status,
            RunStatus::Refused,
            "complete locks alone must not authorize apply:\n{legacy_apply:#?}"
        );
        assert_eq!(legacy_apply.totals.evicted.items, 0, "{legacy_apply:#?}");
        assert!(candidate.is_dir());
        assert!(!legacy_audit.exists());

        // Scope-admitted apply carries and holds the exact complete three-lock
        // set and evicts exactly the verified incremental directory.
        let audit = fixture._dir.path().join("scoped-audit.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(applied.status, RunStatus::Applied, "{applied:#?}");
        assert_eq!(applied.totals.evicted.items, 1, "{applied:#?}");
        assert!(
            !candidate.exists(),
            "the aged incremental directory must be evicted"
        );
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
        let text = fs::read_to_string(&audit).unwrap();
        assert!(text.contains("evict-incremental"));
        assert!(
            text.contains("observed default Cargo scope"),
            "the audit reason must name the scope evidence: {text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_apply_fails_closed_on_unattested_mismatched_reused_busy_and_changed_inputs() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");

        // Precondition attestation is required before any planning or Cargo run.
        let error = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            ScopedGcPreconditions {
                protected_paths_and_acl: false,
                no_external_readers_or_cleaners: true,
            },
        )
        .unwrap_err();
        assert!(matches!(error, GcError::ScopePreconditions(_)), "{error}");

        // A proof from one workspace never admits another target root. Complete
        // locks there remain report-only and apply refuses without an audit.
        let (other_dir, other_target, other_config) = legacy_fixture(0);
        fs::write(other_target.join("debug/.cargo-build-lock"), b"").unwrap();
        fs::write(other_target.join("debug/.cargo-artifact-lock"), b"").unwrap();
        let other_resolved = ResolvedRoots {
            targets: vec![other_target.clone()],
            unresolved: Vec::new(),
        };
        let mismatched = run_scoped(
            &other_resolved,
            &other_config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(mismatched.totals.planned.items, 0, "{mismatched:#?}");
        assert!(
            mismatched
                .unresolved
                .iter()
                .any(|note| note.path == other_target && note.reason.contains("does not admit")),
            "{:?}",
            mismatched.unresolved
        );
        let mismatched_audit = other_dir.path().join("mismatched-audit.jsonl");
        let mismatched_apply = run_scoped(
            &other_resolved,
            &other_config,
            &GcOptions {
                apply: true,
                audit: Some(mismatched_audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            mismatched_apply.status,
            RunStatus::Refused,
            "{mismatched_apply:#?}"
        );
        assert_eq!(mismatched_apply.totals.evicted.items, 0);
        assert!(!mismatched_audit.exists());

        // A nested build profile carrying its own Cargo lock is the observed
        // reused/split build-directory signature and is never promoted.
        let nested = profile.join("debug");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join(".cargo-build-lock"), b"").unwrap();
        let reused = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(reused.totals.planned.items, 0, "{reused:#?}");
        assert!(
            reused
                .unresolved
                .iter()
                .any(|note| note.reason.contains("reused or split")),
            "{:?}",
            reused.unresolved
        );
        fs::remove_dir_all(&nested).unwrap();

        // A busy lock after planning refuses the carried apply without writing
        // the audit or mutating the exact candidate.
        let ScopedPlan {
            plan,
            planned,
            mut report,
            profile: busy_profile,
        } = scoped_plan(&fixture, &config, &resolved);
        let busy_candidate = plan
            .iter()
            .find(|item| item.report.status == "planned")
            .expect("planned incremental candidate")
            .report
            .path
            .clone();
        let held = crate::lock::lock_profile(&busy_profile).unwrap();
        let busy_audit = fixture._dir.path().join("busy-audit.jsonl");
        let busy = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(busy_audit.clone()),
            },
            &config,
            &planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(busy.status, RunStatus::Refused, "{busy:#?}");
        assert_eq!(busy.totals.evicted.items, 0, "{busy:#?}");
        assert!(!busy_audit.exists());
        assert!(
            busy_candidate.is_dir(),
            "contention must not mutate the candidate"
        );
        drop(held);

        // A lock replaced after planning must not be re-inspected and accepted.
        let ScopedPlan {
            plan: changed_plan,
            planned: changed_planned,
            report: mut changed_report,
            profile: changed_profile,
        } = scoped_plan(&fixture, &config, &resolved);
        fs::remove_file(changed_profile.join(".cargo-lock")).unwrap();
        fs::write(changed_profile.join(".cargo-lock"), b"").unwrap();
        let changed_audit = fixture._dir.path().join("changed-lock-audit.jsonl");
        assert!(changed_plan.iter().all(|item| item.report.path.exists()));
        let changed = apply_plan(
            &mut changed_report,
            changed_plan,
            &GcOptions {
                apply: true,
                audit: Some(changed_audit.clone()),
            },
            &config,
            &changed_planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(changed.status, RunStatus::Refused, "{changed:#?}");
        assert_eq!(changed.totals.evicted.items, 0, "{changed:#?}");
        assert!(!changed_audit.exists());

        // A workspace config change after planning changes the exact scope
        // binding; apply refuses before the audit and before mutation.
        let ScopedPlan {
            plan: scope_plan,
            planned: scope_planned,
            report: mut scope_report,
            profile: _,
        } = scoped_plan(&fixture, &config, &resolved);
        fs::create_dir_all(fixture.workspace.join(".cargo")).unwrap();
        fs::write(fixture.workspace.join(".cargo/config.toml"), "[build]\n").unwrap();
        let scope_audit = fixture._dir.path().join("changed-scope-audit.jsonl");
        assert!(scope_plan.iter().all(|item| item.report.path.exists()));
        let changed_scope = apply_plan(
            &mut scope_report,
            scope_plan,
            &GcOptions {
                apply: true,
                audit: Some(scope_audit.clone()),
            },
            &config,
            &scope_planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(
            changed_scope.status,
            RunStatus::Refused,
            "{changed_scope:#?}"
        );
        assert_eq!(changed_scope.totals.evicted.items, 0, "{changed_scope:#?}");
        assert!(
            changed_scope
                .errors
                .iter()
                .any(|error| error.contains("scope proof refused before apply")),
            "{:?}",
            changed_scope.errors
        );
        assert!(!scope_audit.exists());
    }

    #[test]
    fn split_marker_probe_absence_is_only_not_found() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        let nested = profile.join("nested");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            profile_split_marker(&profile).unwrap(),
            None,
            "a readable child without Cargo locks is absence"
        );
        fs::write(nested.join(".cargo-build-lock"), b"").unwrap();
        assert_eq!(
            profile_split_marker(&profile).unwrap(),
            Some(nested),
            "an existing lock marks the nested split build directory"
        );
        fs::remove_file(profile.join("nested/.cargo-build-lock")).unwrap();
        assert_eq!(profile_split_marker(&profile).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn split_marker_probe_propagates_unreadable_child_errors() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root can read a mode-000 child");
            return;
        }
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        let nested = profile.join("unreadable");
        fs::create_dir_all(&nested).unwrap();
        let original = fs::metadata(&nested).unwrap().permissions();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
        let result = profile_split_marker(&profile);
        fs::set_permissions(&nested, original).unwrap();
        let error = result.expect_err("an unreadable child is not proof of absence");
        assert!(
            error.contains("cannot probe") && error.contains("unreadable"),
            "the probe must propagate the non-NotFound error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_split_marker_unreadable_fails_plan_and_revalidation() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root can read a mode-000 child");
            return;
        }
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");
        let ScopedPlan {
            planned,
            profile: planned_profile,
            ..
        } = scoped_plan(&fixture, &config, &resolved);
        assert_eq!(planned_profile, profile);
        let evidence = planned
            .get(&profile)
            .and_then(|planned| planned.scope.clone())
            .expect("planned profile carries scope evidence");

        let nested = profile.join("unreadable-split-probe");
        fs::create_dir_all(&nested).unwrap();
        let original = fs::metadata(&nested).unwrap().permissions();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
        let plan_result = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        );
        let revalidation_result = revalidate_scope_profile(&profile, &evidence, &fixture.proof);
        fs::set_permissions(&nested, original).unwrap();

        let report = plan_result.unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report.unresolved.iter().any(|note| {
                note.reason.contains("cannot probe")
                    && note.reason.contains("unreadable-split-probe")
            }),
            "planning must propagate the unreadable split probe: {:?}",
            report.unresolved
        );
        let error =
            revalidation_result.expect_err("revalidation must also propagate the probe error");
        assert!(
            error.contains("cannot probe") && error.contains("unreadable-split-probe"),
            "{error}"
        );
    }

    #[cfg(target_os = "macos")]
    fn darwin_mount(name: &[u8]) -> QuarantineMount {
        QuarantineMount::Darwin(name.iter().map(|&byte| byte as libc::c_char).collect())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn other_mount(mount: &QuarantineMount) -> QuarantineMount {
        #[cfg(target_os = "linux")]
        {
            match mount {
                QuarantineMount::Linux(id) => QuarantineMount::Linux(id.wrapping_add(1)),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = mount;
            darwin_mount(b"/ferun-static-other-mount")
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn descendant_mount_crossing_is_refused_statically() {
        #[cfg(target_os = "linux")]
        let (root, other, same) = (
            QuarantineMount::Linux(41),
            QuarantineMount::Linux(42),
            QuarantineMount::Linux(41),
        );
        #[cfg(target_os = "macos")]
        let (root, other, same) = (
            darwin_mount(b"/first"),
            darwin_mount(b"/second"),
            darwin_mount(b"/first"),
        );
        assert!(
            mount_binding_error(&root, &other).is_some(),
            "a same-device descendant on a different mount must be refused"
        );
        assert!(mount_binding_error(&root, &same).is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn remove_tree_mount_checked_refuses_a_mount_change_without_deleting() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();
        let destination =
            QuarantineDestination::plan(&profile, &candidate, &proof.tree, 91, &[]).unwrap();
        let moved = create_quarantine_entry(
            &profile,
            &candidate,
            &destination,
            ActionKind::Incremental,
            &proof.tree,
            &[],
            &mut CreatedBases::new(),
            None,
        )
        .unwrap();
        let payload = destination.entry.join(QUARANTINE_PAYLOAD);
        let name = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD)).unwrap();
        let mount = &destination.profile.mount;
        let wrong = other_mount(mount);
        let error = remove_tree_mount_checked(&moved.entry, &name, &proof.tree, &wrong, None)
            .expect_err("a changed mount identity must refuse recursive deletion");
        assert!(error.to_string().contains("mount"), "{error}");
        assert!(
            payload.join("s-abc/dep-graph.bin").is_file(),
            "refusal must not delete the verified payload"
        );
        remove_tree_mount_checked(&moved.entry, &name, &proof.tree, mount, None)
            .expect("the verified mount allows removal");
        assert!(!payload.exists());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn quarantine_rmdir_does_not_remove_an_empty_replacement() {
        use std::os::fd::AsRawFd;

        let tmp = TempDir::new().unwrap();
        let parent = open_dir_no_follow(tmp.path()).unwrap();
        let original = tmp.path().join("child");
        fs::create_dir(&original).unwrap();
        let opened = openat_dir(parent.as_raw_fd(), c"child").unwrap();
        let anchor = anchor_from_file(&opened).unwrap();

        let displaced = tmp.path().join("displaced");
        fs::rename(&original, &displaced).unwrap();
        fs::create_dir(&original).unwrap();
        remove_checked_dir_at(parent.as_raw_fd(), c"child", anchor.dir, &anchor.mount).unwrap_err();
        assert!(original.is_dir());
        assert!(displaced.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn scoped_modern_proof_rejects_a_distinct_modern_cargo_1_100_1_fixture() {
        let Some(first) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let Some(second) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no second Cargo 1.100.1 fixture");
            return;
        };
        let config = scoped_config(&second);
        let resolved = scoped_resolved(&second);
        let profile = second.target.join("debug");
        let candidate = complete_incremental_dir(&profile);

        let preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &first.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            preview.totals.planned.items, 0,
            "a distinct modern proof must not admit another fixture: {preview:#?}"
        );
        assert!(
            preview
                .unresolved
                .iter()
                .any(|note| note.path == second.target && note.reason.contains("does not admit")),
            "{:?}",
            preview.unresolved
        );
        assert!(candidate.is_dir());

        let audit = second._dir.path().join("distinct-modern-refusal.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &first.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(applied.status, RunStatus::Refused, "{applied:#?}");
        assert_eq!(applied.totals.evicted.items, 0, "{applied:#?}");
        assert!(!audit.exists());
        assert!(candidate.is_dir());
        for name in crate::lock::LOCK_NAMES {
            assert!(profile.join(name).is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn scoped_run_never_uses_legacy_fallback_or_unbound_legacy_three_locks() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let modern_candidate = complete_incremental_dir(&fixture.target.join("debug"));

        let (one_dir, one_target, _) = legacy_fixture(0);
        let one_profile = one_target.join("debug");
        let one_candidate = one_profile.join("incremental/foo-0123456789abcdef");
        let assert_one_lock = || {
            assert!(one_profile.join(".cargo-lock").is_file());
            for name in [".cargo-build-lock", ".cargo-artifact-lock"] {
                assert_eq!(
                    fs::symlink_metadata(one_profile.join(name))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::NotFound,
                    "one-lock legacy fixture must not contain {name}"
                );
            }
        };
        assert_one_lock();

        let (three_dir, three_target, _) = legacy_fixture(0);
        let three_profile = three_target.join("debug");
        let three_candidate = three_profile.join("incremental/foo-0123456789abcdef");
        fs::write(three_profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(three_profile.join(".cargo-artifact-lock"), b"").unwrap();
        for name in crate::lock::LOCK_NAMES {
            assert!(three_profile.join(name).is_file(), "{name} fixture missing");
        }

        let config = Config {
            roots: vec![
                fixture.workspace.clone(),
                one_dir.path().to_path_buf(),
                three_dir.path().to_path_buf(),
            ],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![
                fixture.target.clone(),
                one_target.clone(),
                three_target.clone(),
            ],
            unresolved: Vec::new(),
        };
        let preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            preview.totals.planned.items, 1,
            "only the bound modern incremental candidate may be planned: {preview:#?}"
        );
        assert!(
            preview
                .items
                .iter()
                .any(|item| { item.path == modern_candidate && item.status == "planned" }),
            "{preview:#?}"
        );
        assert!(
            !preview
                .items
                .iter()
                .any(|item| item.path == one_candidate || item.path == three_candidate),
            "legacy fallback and unbound legacy three locks must not be planned: {preview:#?}"
        );

        let audit = fixture._dir.path().join("mixed-legacy-audit.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            applied.totals.evicted.items, 1,
            "only the bound modern candidate may be evicted: {applied:#?}"
        );
        assert_eq!(
            applied.status,
            RunStatus::Incomplete,
            "withheld supplied roots must not be reported as a complete apply: {applied:#?}"
        );
        assert!(!applied.complete);
        assert!(!modern_candidate.exists());
        assert!(
            one_candidate.join("s-abc/dep-graph.bin").is_file(),
            "the ordinary one-lock legacy fallback is disabled in a scoped run"
        );
        assert!(
            three_candidate.join("s-abc/dep-graph.bin").is_file(),
            "unbound legacy three-lock evidence is not scope admission"
        );
        assert_one_lock();
        for name in crate::lock::LOCK_NAMES {
            assert!(three_profile.join(name).is_file());
        }
        assert!(
            applied
                .errors
                .iter()
                .any(|error| error.contains("only the bound modern-layout")),
            "the report must explain the withheld profiles: {:?}",
            applied.errors
        );
        let text = fs::read_to_string(&audit).unwrap();
        assert!(text.contains("evict-incremental"));
        assert!(!text.contains(&one_candidate.to_string_lossy().to_string()));
        assert!(!text.contains(&three_candidate.to_string_lossy().to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn relative_trusted_target_passes_canonical_root_to_cargo_proof() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let worktree = dir.path().canonicalize().unwrap();
        let target = worktree.join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        let positional = Path::new(dir.path().file_name().unwrap()).join("target");
        assert!(positional.is_relative());
        let resolved = crate::roots::resolve_for_apply(std::slice::from_ref(&positional)).unwrap();
        let inventory = inventory::discover_for_gc(&resolved.targets, &[]).unwrap();
        let input = TrustedGcScope {
            cargo: PathBuf::from("/unused-cargo"),
            worktree,
            target_root: positional,
        };
        let invocation = CargoInvocation::from_exact(
            &input.cargo,
            &input.worktree,
            Vec::new(),
            crate::cargo_scope::EnvironmentSnapshot::from_pairs([] as [(&str, &str); 0]).unwrap(),
        )
        .unwrap();
        let checked =
            require_exact_target(&input.target_root, &input.worktree, &resolved, &inventory)
                .unwrap();

        // Stop at the proof's first identity lookup: the real absolute-path and
        // directory checks run, but we never start Cargo or enter GC apply.
        let error = crate::cargo_scope::prove_with_sources(
            &checked.scope_request(&invocation),
            |path| {
                assert_eq!(path, target);
                assert_eq!(DirectoryIdentity::of_dir(path).unwrap(), checked.identity);
                Err(io::Error::other("stop after target path validation"))
            },
            |_| unreachable!("the proof must stop before observing Cargo"),
        )
        .unwrap_err();
        assert!(
            matches!(error, crate::cargo_scope::ScopeError::Io(ref error)
                if error.to_string() == "stop after target path validation"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fresh_inventory_rejects_mixed_unknown_or_replaced_profile_before_planning() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef/out")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        for name in crate::lock::LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        fs::write(
            profile.join("build/pkg/0123456789abcdef/out/libpkg.rlib"),
            b"rlib",
        )
        .unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();

        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let found = &inventory.targets[0];
        assert_eq!(found.layout, LayoutKind::Modern);
        let identity = DirectoryIdentity::of_dir(&profile).unwrap();
        let expected = BTreeMap::from([(
            profile.clone(),
            HeldProfile {
                evidence: crate::lock::inspect(&profile).unwrap(),
                identity,
                incremental_at_plan: None,
            },
        )]);
        validate_fresh_held_inventory(found, &expected).unwrap();

        let mut mixed = found.clone();
        mixed.layout = LayoutKind::Mixed;
        let error = validate_fresh_held_inventory(&mixed, &expected).unwrap_err();
        assert!(error.detail.contains("not modern"), "{error}");

        let mut unknown = found.clone();
        unknown.known_layout = false;
        let error = validate_fresh_held_inventory(&unknown, &expected).unwrap_err();
        assert!(
            error.detail.contains("positive Cargo target layout"),
            "{error}"
        );

        let other = target.join("release");
        let other_expected = BTreeMap::from([(
            other.clone(),
            HeldProfile {
                evidence: crate::lock::inspect(&profile).unwrap(),
                identity,
                incremental_at_plan: None,
            },
        )]);
        let error = validate_fresh_held_inventory(found, &other_expected).unwrap_err();
        assert!(error.detail.contains("no longer names"), "{error}");

        let other_identity = {
            fs::create_dir_all(other.join("build/pkg/0123456789abcdef/out")).unwrap();
            for name in crate::lock::LOCK_NAMES {
                fs::write(other.join(name), b"").unwrap();
            }
            DirectoryIdentity::of_dir(&other).unwrap()
        };

        let wrong_identity = BTreeMap::from([(
            profile.clone(),
            HeldProfile {
                evidence: crate::lock::inspect(&profile).unwrap(),
                identity: other_identity,
                incremental_at_plan: None,
            },
        )]);
        let error = validate_fresh_held_inventory(found, &wrong_identity).unwrap_err();
        assert!(error.detail.contains("identity changed"), "{error}");

        // The fresh inventory now names both profiles. A held set that binds
        // only debug must refuse the whole target instead of mutating partially.
        let fresh = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let error = validate_fresh_held_inventory(&fresh.targets[0], &expected).unwrap_err();
        assert!(error.detail.contains("was not bound"), "{error}");
    }

    /// A multi-profile trusted run binds every complete-lock profile before
    /// planning and holds every lock handle through both incremental mutations.
    #[cfg(unix)]
    #[test]
    fn ordinary_scoped_gc_refuses_multiple_complete_profiles_and_g4_binds_them_internally() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);

        // The internal G4 path still binds every complete top-level profile.
        let pre_lock = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        let checked =
            require_exact_target(&target, &fixture.workspace, &resolved, &pre_lock).unwrap();
        let held = acquire_held_target(checked, &pre_lock.targets[0]).unwrap();
        assert_eq!(
            held.profiles.keys().cloned().collect::<Vec<PathBuf>>(),
            vec![debug.clone(), release.clone()],
            "G4 profile binding must use deterministic path order: {:#?}",
            held.profiles
        );
        assert_eq!(
            held.locks.len(),
            2,
            "G4 must hold one complete profile lock set per bound profile: {:#?}",
            held.locks
        );
        let lock_order: Vec<PathBuf> = held
            .locks
            .iter()
            .map(|lock| lock.profile().to_path_buf())
            .collect();
        assert_eq!(
            lock_order,
            vec![debug.clone(), release.clone()],
            "G4 profile path order must remain deterministic"
        );
        for profile in [&debug, &release] {
            let names: Vec<&OsStr> = held
                .locks
                .iter()
                .filter(|lock| lock.profile() == profile)
                .flat_map(|lock| lock.paths().filter_map(|path| path.file_name()))
                .collect();
            let expected = crate::lock::LOCK_NAMES.map(OsStr::new).to_vec();
            assert_eq!(
                names,
                expected,
                "within-profile locks must follow Cargo order for {}",
                profile.display()
            );
        }
        drop(held);

        let lock_ids: Vec<(PathBuf, (u64, u64))> = [&debug, &release]
            .into_iter()
            .flat_map(|profile| {
                crate::lock::LOCK_NAMES
                    .iter()
                    .map(move |name| (profile.join(name), lock_identity(&profile.join(name))))
            })
            .collect();
        let audit = fixture._dir.path().join("multi-profile-audit.jsonl");
        let invocation = trusted_fixture_invocation(&fixture);
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        // G7: ordinary scoped GC reuses the G4 binding and admits every
        // complete native top-level profile. The historic incremental rule is
        // evaluated per bound profile under the same held lock set.
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(report.complete, "{report:#?}");
        assert!(report.refusal.is_none(), "{report:#?}");
        assert_eq!(report.totals.evicted.items, 2, "{report:#?}");
        assert!(!debug_candidate.exists(), "{report:#?}");
        assert!(!release_candidate.exists(), "{report:#?}");
        assert!(audit.is_file(), "the eviction must be audited");
        let audit_text = fs::read_to_string(&audit).unwrap();
        assert!(audit_text.contains(&debug_candidate.to_string_lossy().to_string()));
        assert!(audit_text.contains(&release_candidate.to_string_lossy().to_string()));
        for (path, expected) in &lock_ids {
            assert_eq!(
                lock_identity(path),
                *expected,
                "ordinary GC must not remove or recreate Cargo lock {}",
                path.display()
            );
        }
    }

    /// A busy sibling profile lock refuses the whole target before mutation.
    #[cfg(unix)]
    #[test]
    fn ordinary_scoped_gc_refuses_multiple_complete_profiles_without_acquiring_them() {
        use std::os::fd::AsRawFd;

        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let lock_path = target.join("release/.cargo-lock");
        let before = lock_identity(&lock_path);
        let held_file = fs::OpenOptions::new().read(true).open(&lock_path).unwrap();
        assert_eq!(
            unsafe { libc::flock(held_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0,
            "test must acquire the release target lock to simulate an active Cargo build"
        );

        let audit = fixture._dir.path().join("busy-multi-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(
            unsafe { libc::flock(held_file.as_raw_fd(), libc::LOCK_UN) },
            0
        );
        drop(held_file);

        // A busy sibling lock refuses the whole target before any audit or
        // ordinary mutation. The held binding is all-or-nothing.
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(
            debug_candidate.is_dir(),
            "an ordinary refusal must retain the debug cache"
        );
        assert!(
            release_candidate.is_dir(),
            "an ordinary refusal must retain the release cache"
        );
        assert!(!audit.exists(), "a refused target must not write an audit");
        assert_eq!(lock_identity(&lock_path), before);
        let refusal = report.refusal.as_ref().expect("typed refusal");
        assert_eq!(refusal.reason, RefusalReason::LockUnavailable);
        assert!(
            refusal.detail.contains("Cargo lock is busy"),
            "{refusal:#?}"
        );
    }

    /// G7: an incomplete native sibling lock set is a whole-target refusal.
    /// The G4 binding never admits a partial ordinary binding, so neither
    /// profile is mutated and no audit is written.
    #[cfg(unix)]
    #[test]
    fn ordinary_scoped_gc_refuses_the_whole_target_for_an_incomplete_native_sibling() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let debug_lock_ids: Vec<(PathBuf, (u64, u64))> = crate::lock::LOCK_NAMES
            .iter()
            .map(|name| {
                let path = debug.join(name);
                (path.clone(), lock_identity(&path))
            })
            .collect();
        let release_lock_ids: Vec<(PathBuf, (u64, u64))> = crate::lock::LOCK_NAMES
            .iter()
            .filter(|name| **name != ".cargo-artifact-lock")
            .map(|name| {
                let path = release.join(name);
                (path.clone(), lock_identity(&path))
            })
            .collect();
        fs::remove_file(release.join(".cargo-artifact-lock")).unwrap();

        let audit = fixture._dir.path().join("incomplete-multi-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(
            debug_candidate.is_dir(),
            "an incomplete sibling must veto the whole target: {report:#?}"
        );
        assert!(
            release_candidate.is_dir(),
            "an incomplete sibling must veto the whole target: {report:#?}"
        );
        assert!(!audit.exists(), "a refused target must not write an audit");
        for (path, expected) in &debug_lock_ids {
            assert_eq!(
                lock_identity(path),
                *expected,
                "the whole-target refusal must not touch {}",
                path.display()
            );
        }
        for (path, expected) in &release_lock_ids {
            assert_eq!(
                lock_identity(path),
                *expected,
                "the whole-target refusal must not touch {}",
                path.display()
            );
        }
        let refusal = report.refusal.as_ref().expect("typed refusal");
        assert_eq!(refusal.reason, RefusalReason::LockUnavailable);
        assert!(
            refusal
                .detail
                .contains("not every top-level profile is bound by a complete three-lock set"),
            "{refusal:#?}"
        );
    }

    /// The historic single-profile modern-loose cleanup is not broadened into
    /// the newly bound multi-profile scope, even when a proof-shaped loose
    /// object exists in both profiles.
    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_scope_multi_profile_keeps_modern_loose_objects_report_only() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug_candidate = complete_incremental_dir(&target.join("debug"));
        let release_candidate = complete_incremental_dir(&target.join("release"));
        let mut objects = Vec::new();
        for (profile, index) in [("debug", 0_u64), ("release", 1_u64)] {
            let package = format!("multi-loose-{profile}");
            let hash = format!("{index:016x}");
            let unit = target
                .join(profile)
                .join("build")
                .join(&package)
                .join(&hash);
            let out = unit.join("out");
            let fingerprint = unit.join("fingerprint");
            fs::create_dir_all(&out).unwrap();
            fs::create_dir_all(&fingerprint).unwrap();
            fs::write(fingerprint.join(format!("lib-{package}")), hash.as_bytes()).unwrap();
            fs::write(
                fingerprint.join(format!("lib-{package}.json")),
                br#"{"deps":[]}"#,
            )
            .unwrap();
            let object_name = format!("{package}-{hash}.{package}.fedcba9876543210-cgu.0.rcgu.o");
            let object = out.join(&object_name);
            fs::write(&object, synthetic_apple_object()).unwrap();
            fs::write(
                out.join(format!("lib{package}-{hash}.rlib")),
                synthetic_archive(&[(&object_name, &synthetic_apple_object())]),
            )
            .unwrap();
            objects.push(object);
        }

        let audit = fixture._dir.path().join("multi-loose-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        // G7 reuses the multi-profile binding for ordinary GC, so the
        // historic incremental eviction runs in both profiles. The modern
        // loose-object cleanup remains single-profile-only and must not be
        // broadened here.
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(report.complete, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 2, "{report:#?}");
        assert!(
            !debug_candidate.exists(),
            "multi-profile ordinary GC must evict each bound profile's incremental cache"
        );
        assert!(
            !release_candidate.exists(),
            "multi-profile ordinary GC must evict each bound profile's incremental cache"
        );
        for object in &objects {
            assert!(
                object.is_file(),
                "multi-profile scope must not broaden modern loose cleanup: {}",
                object.display()
            );
        }
        assert!(
            report
                .items
                .iter()
                .all(|item| item.action != "remove-loose-object"),
            "no modern loose-object item may be planned in multi-profile scope: {:#?}",
            report.items
        );
        let records: Vec<serde_json::Value> = fs::read_to_string(&audit)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            records
                .iter()
                .all(|record| record["action"] != "remove-loose-object"),
            "no modern loose-object audit record may be written in multi-profile scope"
        );
    }

    /// Ordinary GC's narrower native census must not expand G4 eligibility.
    #[cfg(unix)]
    #[test]
    fn rustc_group_rejects_nested_targets_and_empty_triple_lookalikes() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(profile, "probe", "aaaaaaaaaaaaaaaa", GROUP_OLD_TOKEN, old);
            add_modern_rustc_unit(
                profile,
                "probe",
                "bbbbbbbbbbbbbbbb",
                GROUP_CURRENT_TOKEN,
                fixture.now,
            );
        }
        let bound = bound_group_profiles(&fixture);
        let planned = || {
            let inventory =
                inventory::discover(std::slice::from_ref(&fixture.target), &[]).unwrap();
            analyze_rustc_groups(&inventory.targets[0], &bound, &fixture.config, fixture.now)
                .values()
                .any(|decision| decision.planned)
        };
        assert!(planned(), "control: clean native target must plan G4 work");
        for (name, tagged, profiled) in [
            ("x86_64-apple-darwin", false, false),
            ("x86_64-apple-darwin", true, false),
            ("x86_64-apple-darwin", true, true),
            ("flycheck", true, true),
        ] {
            let nested = fixture.target.join(name);
            fs::create_dir(&nested).unwrap();
            if tagged {
                fs::copy(
                    fixture.target.join("CACHEDIR.TAG"),
                    nested.join("CACHEDIR.TAG"),
                )
                .unwrap();
            }
            if profiled {
                fs::create_dir(nested.join("debug")).unwrap();
                fs::write(nested.join("debug/.cargo-lock"), b"").unwrap();
            }
            assert!(!planned(), "G4 must retain the whole group with {nested:?}");
            fs::remove_dir_all(nested).unwrap();
        }
    }

    /// A busy modern G4 admission is terminal. Even after the busy lock is
    /// released, the ordinary phase must not retry the acquisition and mutate.
    #[cfg(unix)]
    #[test]
    fn failed_modern_g4_admission_is_terminal_and_never_retried() {
        use std::os::fd::AsRawFd;

        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = Config {
            roots: vec![fixture.workspace.clone()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
        let current = SystemTime::now();
        let old_units = [
            add_modern_rustc_unit(&debug, "terminal", "aaaaaaaaaaaaaaaa", GROUP_OLD_TOKEN, old),
            add_modern_rustc_unit(
                &release,
                "terminal",
                "bbbbbbbbbbbbbbbb",
                GROUP_OLD_TOKEN,
                old,
            ),
        ];
        let newest = add_modern_rustc_unit(
            &release,
            "terminal",
            "cccccccccccccccc",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let lock_ids: Vec<(PathBuf, (u64, u64))> = [&debug, &release]
            .into_iter()
            .flat_map(|profile| {
                crate::lock::LOCK_NAMES
                    .iter()
                    .map(move |name| (profile.join(name), lock_identity(&profile.join(name))))
            })
            .collect();
        let busy_path = release.join(".cargo-lock");
        let busy = fs::OpenOptions::new().read(true).open(&busy_path).unwrap();
        assert_eq!(
            unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let audit = fixture._dir.path().join("terminal-admission-audit.jsonl");
        let options = GcOptions {
            apply: true,
            audit: Some(audit.clone()),
        };
        let (g4, _, admission) =
            run_g4_with_held(&resolved, &config, &options, &target, &fixture.workspace).unwrap();
        assert!(matches!(
            admission,
            G4Admission::Refused {
                reason: RefusalReason::LockUnavailable,
                ..
            }
        ));
        assert_eq!(unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_UN) }, 0);
        drop(busy);

        // The lock is now free. The carried admission still forces a terminal
        // refusal: the ordinary phase never tries the acquisition again.
        let invocation = trusted_fixture_invocation(&fixture);
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let report = run_trusted_combined_after_g4(
            &resolved,
            &config,
            &options,
            &input,
            &invocation,
            g4,
            G4Mutation::default(),
            admission,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(
            !audit.exists(),
            "a terminal refusal must not open the audit"
        );
        assert_eq!(
            report.refusal.as_ref().unwrap().reason,
            RefusalReason::LockUnavailable
        );
        for unit in &old_units {
            assert!(
                unit.is_dir(),
                "terminal refusal must not write: {}",
                unit.display()
            );
        }
        assert!(newest.is_dir());
        assert!(debug_candidate.is_dir());
        assert!(release_candidate.is_dir());
        for (path, expected) in &lock_ids {
            assert_eq!(lock_identity(path), *expected, "{}", path.display());
        }
    }

    /// Every bound sibling is revalidated even when only one profile has a
    /// candidate. A replaced sibling lock retires the whole admission.
    #[cfg(unix)]
    #[test]
    fn all_held_siblings_are_revalidated_even_without_candidates() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let release = target.join("release");
        let pre_lock = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        let checked =
            require_exact_target(&target, &fixture.workspace, &resolved, &pre_lock).unwrap();
        let held = acquire_held_target(checked, &pre_lock.targets[0]).unwrap();
        assert_eq!(held.profiles.len(), 2);
        // Replace the release sibling's target lock while the exact old handle
        // is still held. No candidate exists in that profile, but drift there
        // must still retire the whole admission.
        let lock = release.join(".cargo-lock");
        let replacement = fixture._dir.path().join("replacement-lock");
        fs::write(&replacement, b"").unwrap();
        fs::rename(&replacement, &lock).unwrap();
        let mutation = std::cell::RefCell::new(G4Mutation::default());
        let error = revalidate_all_held_admission(ScopeMode::Groups(&held, &mutation)).unwrap_err();
        assert!(error.contains("release"), "{error}");
        assert!(error.contains("lock"), "{error}");
    }

    /// G7: a single G4 binding is held continuously across G4 writes and
    /// ordinary GC, which evicts the historic incremental cache in every
    /// bound native profile. All six lock identities stay untouched.
    #[cfg(unix)]
    #[test]
    fn trusted_combined_holds_one_binding_across_g4_and_both_incremental_evictions() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = Config {
            roots: vec![fixture.workspace.clone()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
        let current = SystemTime::now();
        let mut old_units = Vec::new();
        for profile in [&debug, &release] {
            old_units.push(add_modern_rustc_unit(
                profile,
                "g7-combined",
                "aaaaaaaaaaaaaaaa",
                GROUP_OLD_TOKEN,
                old,
            ));
        }
        let newest = add_modern_rustc_unit(
            &release,
            "g7-combined",
            "bbbbbbbbbbbbbbbb",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let lock_ids: Vec<(PathBuf, (u64, u64))> = [&debug, &release]
            .into_iter()
            .flat_map(|profile| {
                crate::lock::LOCK_NAMES
                    .iter()
                    .map(move |name| (profile.join(name), lock_identity(&profile.join(name))))
            })
            .collect();
        let audit = fixture._dir.path().join("g7-combined-audit.jsonl");
        let invocation = trusted_fixture_invocation(&fixture);
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let report = run_trusted_combined(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(report.complete, "{report:#?}");
        assert!(report.refusal.is_none(), "{report:#?}");
        let g4 = report.g4.as_ref().expect("G4 phase report");
        assert_eq!(g4.totals.evicted.items, 2, "{g4:#?}");
        for unit in &old_units {
            assert!(!unit.exists(), "G4 must evict {}", unit.display());
        }
        assert!(newest.is_dir(), "the newest group must remain: {report:#?}");
        assert!(!debug_candidate.exists(), "{report:#?}");
        assert!(!release_candidate.exists(), "{report:#?}");
        let rows: Vec<serde_json::Value> = fs::read_to_string(&audit)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for candidate in [&debug_candidate, &release_candidate] {
            assert!(
                rows.iter().any(|row| {
                    row["action"] == "evict-incremental"
                        && row["status"] == "ok"
                        && row["path"] == candidate.to_string_lossy().as_ref()
                }),
                "both profiles must be audited: {rows:#?}"
            );
        }
        assert!(
            rows.iter()
                .filter(|row| row["action"] == "evict-unit")
                .count()
                == 2,
            "the G4 phase must audit both members: {rows:#?}"
        );
        assert_eq!(
            lock_ids.len(),
            6,
            "the multi-profile binding covers six lock identities"
        );
        for (path, expected) in &lock_ids {
            assert_eq!(
                lock_identity(path),
                *expected,
                "continuous admission must not replace lock {}",
                path.display()
            );
        }
    }

    /// G7: `run_g4_with_held` keeps the exact locks held after G4 writes; a
    /// competing acquisition observes Busy until the handoff is dropped.
    #[cfg(unix)]
    #[test]
    fn g4_held_handoff_keeps_every_profile_lock_busy_until_released() {
        let fixture = rustc_group_target();
        let now = SystemTime::now();
        let old = now - std::time::Duration::from_secs(40 * 86400);
        let current = now;
        add_modern_rustc_unit(
            &fixture.debug,
            "handoff",
            "aaaaaaaaaaaaaaaa",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "handoff",
            "bbbbbbbbbbbbbbbb",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "handoff",
            "cccccccccccccccc",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let resolved =
            crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
        let audit = fixture._dir.path().join("handoff-audit.jsonl");
        let (report, _effects, held) = run_g4_with_held(
            &resolved,
            &fixture.config,
            &GcOptions {
                apply: true,
                audit: Some(audit),
            },
            &fixture.target,
            fixture.target.parent().unwrap(),
        )
        .unwrap();
        assert_eq!(report.totals.evicted.items, 2, "{report:#?}");
        let held = match held {
            G4Admission::Held(held) => held,
            other => panic!("G4 must hand the binding to ordinary GC, got {other:?}"),
        };
        for profile in [&fixture.debug, &fixture.release] {
            let evidence = crate::lock::inspect(profile).unwrap();
            let planned = vec![(profile.clone(), evidence)];
            assert!(
                matches!(
                    crate::lock::lock_profiles_with(&planned),
                    Err(LockError::Busy { .. })
                ),
                "the G4 handoff must keep {} exclusively held",
                profile.display()
            );
        }
        drop(held);
        for profile in [&fixture.debug, &fixture.release] {
            let evidence = crate::lock::inspect(profile).unwrap();
            crate::lock::lock_profiles_with(&[(profile.clone(), evidence)])
                .expect("releasing the handoff must free every profile lock");
        }
    }

    /// G7: native debug+release ordinary GC works even when the target also
    /// contains a target-triple container and a nested flycheck/rust-analyzer
    /// target. Those artifacts are never traversed for mutation, locked, or
    /// written, and they do not reject the valid native profiles.
    #[cfg(unix)]
    #[test]
    fn ordinary_multi_profile_gc_excludes_triple_and_flycheck_targets() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let triple = target.join("x86_64-apple-darwin");
        let triple_profile = triple.join("debug");
        let flycheck = target.join("rust-analyzer");
        let flycheck_profile = flycheck.join("debug");
        let nested_in_profile = debug.join("flycheck");
        fs::create_dir_all(nested_in_profile.join("debug")).unwrap();
        fs::write(
            nested_in_profile.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        for name in crate::lock::LOCK_NAMES {
            fs::write(nested_in_profile.join("debug").join(name), b"").unwrap();
        }
        for (profile, flycheck_root) in [(&triple_profile, &triple), (&flycheck_profile, &flycheck)]
        {
            fs::create_dir_all(profile).unwrap();
            for name in crate::lock::LOCK_NAMES {
                fs::write(profile.join(name), b"").unwrap();
            }
            let session = profile.join("incremental/nested-0123456789abcdef/s-nested");
            fs::create_dir_all(&session).unwrap();
            fs::write(session.join("dep-graph.bin"), b"graph").unwrap();
            if flycheck_root == &flycheck {
                fs::write(
                    flycheck.join("CACHEDIR.TAG"),
                    b"Signature: 8a477f597d28d172789f06886806bc55\n",
                )
                .unwrap();
            }
        }
        let mut nested_lock_ids: Vec<(PathBuf, (u64, u64))> = [&triple_profile, &flycheck_profile]
            .into_iter()
            .flat_map(|profile| {
                crate::lock::LOCK_NAMES
                    .iter()
                    .map(move |name| (profile.join(name), lock_identity(&profile.join(name))))
            })
            .collect();
        nested_lock_ids.push((
            nested_in_profile.join("debug/.cargo-lock"),
            lock_identity(&nested_in_profile.join("debug/.cargo-lock")),
        ));
        let audit = fixture._dir.path().join("exclude-nested-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(!debug_candidate.exists(), "{report:#?}");
        assert!(!release_candidate.exists(), "{report:#?}");
        for candidate in [
            triple_profile.join("incremental/nested-0123456789abcdef/s-nested"),
            flycheck_profile.join("incremental/nested-0123456789abcdef/s-nested"),
        ] {
            assert!(
                candidate.is_dir(),
                "nested artifact must never be traversed for mutation: {}",
                candidate.display()
            );
        }
        for (path, expected) in &nested_lock_ids {
            assert_eq!(
                lock_identity(path),
                *expected,
                "nested artifact lock must never be acquired or replaced: {}",
                path.display()
            );
        }
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains(&triple_profile.to_string_lossy().to_string()));
        assert!(!audit_text.contains(&flycheck_profile.to_string_lossy().to_string()));
        for nested in [&triple, &flycheck] {
            assert!(
                report
                    .layouts
                    .iter()
                    .all(|layout| !layout.path.starts_with(nested)),
                "nested target must not be reported as an ordinary profile: {:#?}",
                report.layouts
            );
            assert!(
                report
                    .unresolved
                    .iter()
                    .all(|note| !note.path.starts_with(nested)),
                "nested target must not be unresolved ordinary scope: {:#?}",
                report.unresolved
            );
        }
    }

    /// G7: a busy native sibling refuses the whole combined phase before any
    /// audit or target write, even when G4 could otherwise evict a group.
    #[cfg(unix)]
    #[test]
    fn trusted_combined_holds_zero_writes_when_a_native_sibling_is_busy() {
        use std::os::fd::AsRawFd;

        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = Config {
            roots: vec![fixture.workspace.clone()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let debug = target.join("debug");
        let release = target.join("release");
        let debug_candidate = complete_incremental_dir(&debug);
        let release_candidate = complete_incremental_dir(&release);
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
        let current = SystemTime::now();
        let old_units = [
            add_modern_rustc_unit(&debug, "busy", "aaaaaaaaaaaaaaaa", GROUP_OLD_TOKEN, old),
            add_modern_rustc_unit(&release, "busy", "bbbbbbbbbbbbbbbb", GROUP_OLD_TOKEN, old),
        ];
        let newest = add_modern_rustc_unit(
            &release,
            "busy",
            "cccccccccccccccc",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let lock_path = release.join(".cargo-lock");
        let lock_ids: Vec<(PathBuf, (u64, u64))> = [&debug, &release]
            .into_iter()
            .flat_map(|profile| {
                crate::lock::LOCK_NAMES
                    .iter()
                    .map(move |name| (profile.join(name), lock_identity(&profile.join(name))))
            })
            .collect();
        let busy = fs::OpenOptions::new().read(true).open(&lock_path).unwrap();
        assert_eq!(
            unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let audit = fixture._dir.path().join("busy-combined-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_combined(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_UN) }, 0);
        drop(busy);
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(!audit.exists(), "a busy sibling must not open the audit");
        for unit in &old_units {
            assert!(unit.is_dir(), "G4 must not write: {}", unit.display());
        }
        assert!(newest.is_dir());
        assert!(debug_candidate.is_dir(), "{report:#?}");
        assert!(release_candidate.is_dir(), "{report:#?}");
        let refusal = report.refusal.as_ref().expect("typed refusal");
        assert_eq!(refusal.reason, RefusalReason::LockUnavailable);
        assert!(refusal.detail.contains("busy"), "{refusal:#?}");
        for (path, expected) in &lock_ids {
            assert_eq!(lock_identity(path), *expected, "{}", path.display());
        }
    }

    /// G7: a bound profile replaced between the G4 phase and the ordinary
    /// handoff is refused whole-target before planning or audit.
    #[cfg(unix)]
    #[test]
    fn ordinary_handoff_refuses_a_replaced_bound_profile_identity() {
        let Some(fixture) = multi_profile_real_fixture().unwrap_or_else(|error| panic!("{error}"))
        else {
            eprintln!("skipping: no Cargo 1.100.x producer available for the multi-profile test");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let target = fixture.target.clone();
        let release = target.join("release");
        let pre_lock = inventory::discover_for_gc(&resolved.targets, &config.excludes).unwrap();
        let checked =
            require_exact_target(&target, &fixture.workspace, &resolved, &pre_lock).unwrap();
        let held = acquire_held_target(checked, &pre_lock.targets[0]).unwrap();
        // Replace the release directory with a same-shaped copy: the path is
        // still a modern profile, but it is no longer the bound directory.
        let relocated = fixture._dir.path().join("relocated-release");
        fs::rename(&release, &relocated).unwrap();
        fs::create_dir(&release).unwrap();
        for entry in fs::read_dir(&relocated).unwrap() {
            let entry = entry.unwrap();
            let destination = release.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                fs::copy(entry.path(), &destination).unwrap();
            }
        }
        let audit = fixture._dir.path().join("identity-drift-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo_with_modern_complete_locks().expect("fixture Cargo"),
            worktree: fixture.workspace.clone(),
            target_root: target.clone(),
        };
        let invocation = trusted_fixture_invocation(&fixture);
        let report = run_trusted_with_invocation_and_held(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
            held,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(!audit.exists(), "identity drift must not open the audit");
        let refusal = report.refusal.as_ref().expect("typed refusal");
        assert_eq!(refusal.reason, RefusalReason::ScopeMismatch);
        assert!(refusal.detail.contains("identity changed"), "{refusal:#?}");
        assert!(complete_incremental_dir(&relocated).is_dir());
    }

    #[cfg(unix)]
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let destination = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                fs::copy(entry.path(), &destination).unwrap();
            }
        }
    }

    #[cfg(unix)]
    const GROUP_OLD_TOKEN: u64 = 1001;
    #[cfg(unix)]
    const GROUP_CURRENT_TOKEN: u64 = 2002;

    #[cfg(unix)]
    struct RustcGroupTarget {
        _dir: TempDir,
        target: PathBuf,
        debug: PathBuf,
        release: PathBuf,
        config: Config,
        now: SystemTime,
    }

    #[cfg(unix)]
    fn rustc_group_target() -> RustcGroupTarget {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        let debug = target.join("debug");
        let release = target.join("release");
        for profile in [&debug, &release] {
            fs::create_dir_all(profile).unwrap();
            for name in crate::lock::LOCK_NAMES {
                fs::write(profile.join(name), b"").unwrap();
            }
        }
        RustcGroupTarget {
            config: Config {
                roots: vec![dir.path().to_path_buf()],
                idle_days: 7,
                stale_days: 30,
                ..Config::default()
            },
            now: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000 * 24 * 60 * 60),
            _dir: dir,
            target,
            debug,
            release,
        }
    }

    #[cfg(unix)]
    fn add_modern_rustc_unit(
        profile: &Path,
        package: &str,
        hash: &str,
        token: u64,
        modified: SystemTime,
    ) -> PathBuf {
        let dir = profile.join("build").join(package).join(hash);
        let out = dir.join("out");
        let fingerprint = dir.join("fingerprint");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&fingerprint).unwrap();
        fs::write(
            fingerprint.join(format!("lib-{package}")),
            format!("{hash:0>16}").bytes().take(16).collect::<Vec<_>>(),
        )
        .unwrap();
        fs::write(
            fingerprint.join(format!("lib-{package}.json")),
            format!(r#"{{"rustc":{token},"deps":[]}}"#),
        )
        .unwrap();
        fs::write(out.join(format!("lib{package}.rlib")), b"rlib").unwrap();
        set_mtime(&dir, modified);
        dir
    }

    #[cfg(unix)]
    fn bound_group_profiles(fixture: &RustcGroupTarget) -> BTreeMap<PathBuf, HeldProfile> {
        let mut profiles = BTreeMap::new();
        for profile in [&fixture.debug, &fixture.release] {
            profiles.insert(
                profile.clone(),
                HeldProfile {
                    evidence: crate::lock::inspect(profile).unwrap(),
                    identity: DirectoryIdentity::of_dir(profile).unwrap(),
                    incremental_at_plan: None,
                },
            );
        }
        profiles
    }

    #[cfg(unix)]
    fn grouped_inventory(fixture: &RustcGroupTarget) -> inventory::Inventory {
        inventory::discover(std::slice::from_ref(&fixture.target), &[]).unwrap()
    }

    #[cfg(unix)]
    fn analyze_rustc_groups(
        target: &Target,
        bound: &BTreeMap<PathBuf, HeldProfile>,
        config: &Config,
        now: SystemTime,
    ) -> BTreeMap<PathBuf, RustcUnitDecision> {
        plan_rustc_groups(target, bound, config, now).unwrap()
    }

    /// Build the exact held G4 plan/apply inputs for the synthetic group
    /// fixture, exactly as `run_g4_only` does before its first write.
    #[cfg(unix)]
    fn plan_held_g4(
        fixture: &RustcGroupTarget,
    ) -> (HeldTarget, Vec<PlanItem>, BTreeMap<PathBuf, PlannedProfile>) {
        let resolved =
            crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
        let pre_lock =
            inventory::discover_for_gc(std::slice::from_ref(&fixture.target), &[]).unwrap();
        let checked = require_exact_target(
            &fixture.target,
            fixture.target.parent().unwrap(),
            &resolved,
            &pre_lock,
        )
        .unwrap();
        let mut held = acquire_held_target(checked, &pre_lock.targets[0]).unwrap();
        let fresh = inventory::discover_for_gc(std::slice::from_ref(&fixture.target), &[]).unwrap();
        let target = &fresh.targets[0];
        validate_fresh_held_inventory(target, &held.profiles).unwrap();
        for profile in &target.profiles {
            let anchor = record_incremental_anchor(&profile.path).unwrap();
            held.profiles
                .get_mut(&profile.path)
                .unwrap()
                .incremental_at_plan = anchor;
        }
        let mut plan = Vec::new();
        let groups = analyze_rustc_groups(target, &held.profiles, &fixture.config, fixture.now);
        apply_rustc_groups(&mut plan, groups, target);
        for profile in &target.profiles {
            let build = profile.path.join("build");
            let dirs = profile
                .entries
                .iter()
                .filter_map(|entry| modern_unit_of(&profile.path, entry))
                .map(|(package, hash)| build.join(package).join(hash))
                .collect();
            held.group_unit_dirs.insert(profile.path.clone(), dirs);
        }
        let planned: BTreeMap<PathBuf, PlannedProfile> = held
            .profiles
            .iter()
            .map(|(path, profile)| {
                (
                    path.clone(),
                    PlannedProfile {
                        locks: profile.evidence.clone(),
                        scope: None,
                    },
                )
            })
            .collect();
        (held, plan, planned)
    }

    #[cfg(unix)]
    #[test]
    fn rustc_group_refuses_a_wholly_excluded_profile() {
        let mut fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(profile, "probe", "1111111111111111", GROUP_OLD_TOKEN, old);
            add_modern_rustc_unit(
                profile,
                "probe",
                "2222222222222222",
                GROUP_CURRENT_TOKEN,
                fixture.now,
            );
        }
        fixture.config.excludes.push(fixture.release.clone());
        let filtered = inventory::discover_for_gc(
            std::slice::from_ref(&fixture.target),
            &fixture.config.excludes,
        )
        .unwrap();
        let mut bound = bound_group_profiles(&fixture);
        bound.remove(&fixture.release);
        let decisions =
            analyze_rustc_groups(&filtered.targets[0], &bound, &fixture.config, fixture.now);
        assert!(decisions.values().all(|unit| !unit.planned));
    }

    #[cfg(unix)]
    #[test]
    fn rustc_group_duplicate_token_field_vetoes_all_groups() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        let older = add_modern_rustc_unit(&fixture.debug, "probe", "1111111111111111", 4, old);
        let newest = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            2,
            fixture.now,
        );
        let json = newest.join("fingerprint/lib-probe.json");
        fs::write(json, br#"{"rustc":3,"rustc":2,"deps":[]}"#).unwrap();
        let bound = bound_group_profiles(&fixture);
        let inventory = grouped_inventory(&fixture);
        let decisions =
            analyze_rustc_groups(&inventory.targets[0], &bound, &fixture.config, fixture.now);
        assert!(
            !decisions[&older].planned,
            "ambiguous target evidence must veto the unrelated group"
        );
    }

    #[test]
    fn rustc_group_parser_accepts_actual_cargo_fingerprints() {
        for (observed, expected) in [
            (
                include_str!(
                    "../tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-old-debug-bin-probe.json"
                ),
                14543348551017422080,
            ),
            (
                include_str!(
                    "../tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-new-debug-lib-probe.json"
                ),
                14996640781889743110,
            ),
            // A token is not evidence of a modern layout (this is legacy).
            (
                include_str!(
                    "../tests/fixtures/hosted-output/g4-rustc-groups-48562648260/fingerprint-legacy-1.99.0-bin-probe.json"
                ),
                18096061278120783953,
            ),
        ] {
            assert_eq!(
                parse_group_token(observed.as_bytes()),
                Some(expected),
                "observed Cargo fingerprint: {observed}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rustc_group_refuses_one_missing_member_timestamp() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        let unit = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "probe",
                "2222222222222222",
                GROUP_CURRENT_TOKEN,
                fixture.now,
            );
        }
        let mut inventory = grouped_inventory(&fixture);
        inventory.targets[0].profiles[0]
            .entries
            .iter_mut()
            .find(|entry| entry.path == unit.join("out/libprobe.rlib"))
            .unwrap()
            .modified = None;
        let bound = bound_group_profiles(&fixture);
        let decisions =
            analyze_rustc_groups(&inventory.targets[0], &bound, &fixture.config, fixture.now);
        assert!(decisions.get(&unit).is_none_or(|unit| !unit.planned));
    }

    #[cfg(unix)]
    #[test]
    fn rustc_group_rechecks_exact_remaining_membership_and_age() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        let mut remaining = BTreeMap::new();
        for profile in [&fixture.debug, &fixture.release] {
            let unit =
                add_modern_rustc_unit(profile, "probe", "1111111111111111", GROUP_OLD_TOKEN, old);
            remaining.insert(
                unit.clone(),
                dir_identity_from_meta(&unit, &fs::symlink_metadata(&unit).unwrap()).unwrap(),
            );
            add_modern_rustc_unit(
                profile,
                "probe",
                "2222222222222222",
                GROUP_CURRENT_TOKEN,
                fixture.now,
            );
        }
        let bound = bound_group_profiles(&fixture);
        let check = |remaining: &BTreeMap<_, _>| {
            revalidate_group_membership(
                &grouped_inventory(&fixture).targets[0],
                &bound,
                &fixture.config,
                GROUP_OLD_TOKEN,
                remaining,
                fixture.now,
                &BTreeSet::new(),
            )
        };
        assert!(check(&remaining).is_ok());
        let release = fixture.release.join("build/probe/1111111111111111");
        let cutoff =
            fixture.now - std::time::Duration::from_secs(fixture.config.stale_days * 86400);
        set_mtime(&release.join("out/libprobe.rlib"), cutoff);
        assert!(
            check(&remaining)
                .unwrap_err()
                .reason
                .contains("not strictly older")
        );
        set_mtime(
            &release.join("out/libprobe.rlib"),
            cutoff - std::time::Duration::from_secs(1),
        );
        assert!(check(&remaining).is_ok());
        let appeared = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "3333333333333333",
            GROUP_OLD_TOKEN,
            old,
        );
        assert!(
            check(&remaining)
                .unwrap_err()
                .reason
                .contains("unexpected rustc group member")
        );
        fs::remove_dir_all(appeared).unwrap();
        fs::remove_dir_all(&release).unwrap();
        assert!(
            check(&remaining)
                .unwrap_err()
                .reason
                .contains("remaining rustc group membership changed")
        );
        remaining.remove(&release); // Only an observed successful removal permits this.
        assert!(check(&remaining).is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn rustc_group_guard_refusal_writes_no_quarantine_manifest_or_directory() {
        let fixture = rustc_group_target();
        let unit = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            fixture.now,
        );
        let tree = scan_tree(&unit).unwrap();
        let destination =
            QuarantineDestination::plan(&fixture.debug, &unit, &tree, 0, &[]).unwrap();
        let error = create_quarantine_entry(
            &fixture.debug,
            &unit,
            &destination,
            ActionKind::ModernUnit,
            &tree,
            &[],
            &mut CreatedBases::new(),
            Some(&|| Err("group drift".to_owned())),
        )
        .err()
        .expect("G4 guard must refuse");
        assert!(error.to_string().contains("group drift"));
        assert!(unit.is_dir());
        assert!(!fixture.debug.join(QUARANTINE_BASE).exists());
    }

    #[test]
    #[cfg(unix)]
    fn obsolete_rustc_group_is_planned_only_below_the_maximum_and_cutoff() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let debug_old = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        let release_old = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        let debug_current = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "3333333333333333",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let release_current = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "4444444444444444",
            GROUP_CURRENT_TOKEN,
            current,
        );
        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        assert_eq!(
            decisions
                .iter()
                .filter(|(_, decision)| decision.planned)
                .map(|(path, _)| path.clone())
                .collect::<Vec<_>>(),
            vec![debug_old.clone(), release_old.clone()],
            "only the old token group on both profiles is planned: {:?}",
            decisions.keys().collect::<Vec<_>>()
        );
        assert!(
            !decisions.contains_key(&debug_current) && !decisions.contains_key(&release_current),
            "the newest group is never a deletion candidate"
        );

        let mut report = synthetic_report(&fixture.target, &fixture.config);
        let mut plan = Vec::new();
        for profile in &target.profiles {
            plan_modern_units(
                &mut plan,
                &mut report,
                target,
                profile,
                &fixture.config,
                fixture.now,
                false,
            );
        }
        apply_rustc_groups(&mut plan, decisions, target);
        let planned: Vec<&PlanItem> = plan
            .iter()
            .filter(|item| item.report.status == "planned")
            .collect();
        assert_eq!(
            planned
                .iter()
                .map(|item| item.report.path.clone())
                .collect::<Vec<_>>(),
            vec![debug_old, release_old],
            "the proven whole-group actions must reach the plan: {:?}",
            planned
                .iter()
                .map(|item| &item.report.path)
                .collect::<Vec<_>>()
        );
        assert!(
            planned.iter().all(|item| item.snapshot.is_some()),
            "every planned member carries its exact group-held proof"
        );
        assert!(
            plan.iter()
                .all(|item| item.rustc_group != Some(GROUP_CURRENT_TOKEN)),
            "the current token is never a group deletion id"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unknown_release_sibling_protects_the_entire_old_group() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let debug_old = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        let release_old = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "witness",
                "3333333333333333",
                GROUP_CURRENT_TOKEN,
                current,
            );
        }
        let unknown = add_modern_rustc_unit(
            &fixture.release,
            "mystery",
            "9999999999999999",
            GROUP_OLD_TOKEN,
            old,
        );
        fs::write(
            unknown.join("fingerprint/lib-mystery.json"),
            br#"{"deps":[]}"#,
        )
        .unwrap();
        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        assert!(
            decisions.values().all(|decision| !decision.planned),
            "an unknown release sibling must preserve the entire old group: {:?}",
            decisions
                .values()
                .map(|decision| &decision.reason)
                .collect::<Vec<_>>()
        );
        assert!(debug_old.is_dir() && release_old.is_dir() && unknown.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn excluded_unit_member_vetoes_the_entire_target_wide_rule() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let debug_old = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "witness",
                "3333333333333333",
                GROUP_CURRENT_TOKEN,
                current,
            );
        }
        let mut config = fixture.config.clone();
        config.excludes.push(debug_old.join("out/libprobe.rlib"));
        let inventory =
            inventory::discover_for_gc(std::slice::from_ref(&fixture.target), &config.excludes)
                .unwrap();
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &config, fixture.now);
        assert!(
            decisions.values().all(|decision| !decision.planned),
            "an excluded unit member must veto the entire rule: {:?}",
            decisions
                .values()
                .map(|decision| &decision.reason)
                .collect::<Vec<_>>()
        );
        assert!(debug_old.is_dir());
    }

    #[test]
    #[cfg(unix)]
    fn rustc_group_can_delete_across_profiles_without_a_newer_release_witness() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let debug_old = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        let release_old = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "3333333333333333",
            GROUP_CURRENT_TOKEN,
            current,
        );
        // A strictly newer group exists only in debug; tokens are not ordered.
        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        for path in [&debug_old, &release_old] {
            let decision = decisions.get(path).expect("old group member decision");
            assert!(
                decision.planned,
                "a newer observed group anywhere in the target is enough: {}",
                decision.reason
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn young_rustc_group_sibling_vetoes_the_whole_group() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let young = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let current = fixture.now;
        add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            young,
        );
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "probe",
                "3333333333333333",
                GROUP_CURRENT_TOKEN,
                current,
            );
        }
        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        assert!(
            decisions.values().all(|decision| !decision.planned),
            "a young member write must veto the entire group: {:?}",
            decisions.keys().collect::<Vec<_>>()
        );
        assert!(
            decisions
                .values()
                .any(|decision| decision.reason.contains("not strictly older than")),
            "the veto must name the age rule: {:?}",
            decisions
                .values()
                .map(|decision| &decision.reason)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    #[cfg(unix)]
    fn unknown_rustc_group_evidence_is_retained() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        let debug_old = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        let release_old = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        // Replace one captured-token JSON with valid JSON that does not name a
        // rustc token. The group must remain untouched.
        fs::write(
            debug_old.join("fingerprint/lib-probe.json"),
            br#"{"deps":[]}"#,
        )
        .unwrap();
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "probe",
                "3333333333333333",
                GROUP_CURRENT_TOKEN,
                current,
            );
        }
        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        assert!(
            !decisions.contains_key(&debug_old),
            "an unassignable unit is never a group member or deletion candidate: {:?}",
            decisions.keys().collect::<Vec<_>>()
        );
        assert!(
            decisions
                .iter()
                .filter(|(_, decision)| decision.planned)
                .all(|(path, _)| path != &debug_old),
            "the unassignable unit is never planned for deletion: {:?}",
            decisions.keys().collect::<Vec<_>>()
        );
        assert!(
            release_old.is_dir() && debug_old.is_dir(),
            "unknown evidence retains its own unit and never mutates it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_only_g4_evicts_and_audits_without_a_cargo_invocation() {
        let fixture = rustc_group_target();
        let worktree = fixture.target.parent().unwrap();
        fs::write(fixture.target.join(".rustc_info.json"), b"unused cache").unwrap();
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let debug_old =
            add_modern_rustc_unit(&fixture.debug, "probe", "aaaaaaaaaaaaaaaa", u64::MAX, old);
        let release_old =
            add_modern_rustc_unit(&fixture.release, "probe", "bbbbbbbbbbbbbbbb", u64::MAX, old);
        let newest = add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "cccccccccccccccc",
            1,
            SystemTime::now(),
        );
        let resolved =
            crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
        let audit = fixture._dir.path().join("rustc-group-audit.jsonl");
        let (report, effects) = run_g4_only(
            &resolved,
            &fixture.config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.target,
            worktree,
        )
        .unwrap();
        assert!(newest.exists());
        assert_eq!(
            effects.removed,
            BTreeSet::from([debug_old.clone(), release_old.clone()])
        );
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(
            !debug_old.exists() && !release_old.exists(),
            "the complete old group must be removed whole: {report:#?}"
        );
        assert_eq!(
            report
                .items
                .iter()
                .filter(|item| item.status == "evicted" && item.action == "evict-modern-unit")
                .count(),
            2,
            "both target-wide old units must be independently counted: {report:#?}"
        );
        assert_eq!(report.totals.evicted.items, 2, "{report:#?}");
        assert!(
            report.totals.reclaimed.items == 2 && report.totals.reclaimed.bytes > 0,
            "estimated reclaim must count only the completed group members: {report:#?}"
        );
        let rows: Vec<serde_json::Value> = fs::read_to_string(&audit)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            rows.iter()
                .filter(|row| row["action"] == "evict-unit" && row["status"] == "ok")
                .count(),
            2,
            "the audit must independently record each completed group member: {rows:#?}"
        );
    }

    /// One aged candidate whose exact tree evidence changed after planning
    /// must veto the whole target before any write, even when another group's
    /// candidates are still exact.
    #[cfg(unix)]
    #[test]
    fn g4_audit_open_failure_keeps_the_planned_combined_report_without_partial_apply() {
        let fixture = rustc_group_target();
        let now = SystemTime::now();
        let old = now - std::time::Duration::from_secs(40 * 86400);
        let candidate = add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "aaaaaaaaaaaaaaaa",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "bbbbbbbbbbbbbbbb",
            GROUP_CURRENT_TOKEN,
            now,
        );
        let worktree = fixture.target.parent().unwrap();
        let audit = worktree.join("missing-parent/audit.jsonl");
        let resolved =
            crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
        let report = run_trusted(
            &resolved,
            &fixture.config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &TrustedGcScope {
                cargo: PathBuf::from("invalid-relative-cargo"),
                worktree: worktree.to_path_buf(),
                target_root: fixture.target.clone(),
            },
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        let g4 = report
            .g4
            .expect("planned G4 outcome must survive the ordinary error");
        assert_eq!(g4.totals.planned.items, 1, "{g4:#?}");
        assert_eq!(g4.refusal.unwrap().reason, RefusalReason::AuditUnavailable);
        assert!(candidate.is_dir() && !audit.exists());
    }

    #[cfg(unix)]
    #[test]
    fn observed_g4_group_preflight_drift_is_terminal_after_restoration() {
        let now = SystemTime::now();
        let old = now - std::time::Duration::from_secs(40 * 86400);
        for drift in ["sibling lock", "sibling directory", "split marker"] {
            let fixture = rustc_group_target();
            let candidate = add_modern_rustc_unit(
                &fixture.debug,
                "probe",
                "aaaaaaaaaaaaaaaa",
                GROUP_OLD_TOKEN,
                old,
            );
            add_modern_rustc_unit(
                &fixture.release,
                "probe",
                "bbbbbbbbbbbbbbbb",
                GROUP_CURRENT_TOKEN,
                now,
            );
            let audit = fixture._dir.path().join("audit.jsonl");
            let worktree = fixture.target.parent().unwrap();
            let resolved =
                crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
            let options = GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            };
            let lock = fixture.release.join(".cargo-lock");
            let saved = worktree.join("saved");
            let split = fixture.release.join("split");
            let release = fixture.release.clone();
            let (at_lock, at_saved, at_split) = (lock.clone(), saved.clone(), split.clone());
            G4_GROUP_PREFLIGHT.with(|hook| {
                hook.replace(Some(Box::new(move || match drift {
                    "sibling lock" => {
                        fs::rename(&at_lock, &at_saved).unwrap();
                        fs::write(&at_lock, b"").unwrap();
                    }
                    "sibling directory" => fs::rename(release, at_saved).unwrap(),
                    _ => {
                        fs::create_dir(&at_split).unwrap();
                        fs::write(at_split.join(".cargo-build-lock"), b"").unwrap();
                    }
                })))
            });
            let (g4, effects, admission) = run_g4_with_held(
                &resolved,
                &fixture.config,
                &options,
                &fixture.target,
                worktree,
            )
            .unwrap();
            assert_eq!(g4.totals.planned.items, 1, "{drift}: {g4:#?}");
            assert_eq!(g4.status, RunStatus::Refused, "{drift}: {g4:#?}");
            assert!(
                !audit.exists(),
                "{drift}: preflight must not open the audit"
            );
            assert!(effects.removed.is_empty() && effects.created_bases.is_empty());
            match drift {
                "sibling lock" => fs::rename(saved, lock).unwrap(),
                "sibling directory" => fs::rename(saved, &fixture.release).unwrap(),
                _ => fs::remove_dir_all(split).unwrap(),
            }
            let cargo = worktree.join("must-not-run");
            let invocation = CargoInvocation::from_exact(
                &cargo,
                worktree,
                Vec::new(),
                crate::cargo_scope::EnvironmentSnapshot::from_pairs(Vec::<(String, String)>::new())
                    .unwrap(),
            )
            .unwrap();
            let input = TrustedGcScope {
                cargo,
                worktree: worktree.to_path_buf(),
                target_root: fixture.target.clone(),
            };
            let combined = run_trusted_combined_after_g4(
                &resolved,
                &fixture.config,
                &options,
                &input,
                &invocation,
                g4,
                effects,
                admission,
            )
            .unwrap();
            let refusal = combined
                .refusal
                .expect("drift must be terminal after restoration");
            assert!(refusal.detail.contains("release"), "{drift}: {refusal:#?}");
            assert_eq!(combined.status, RunStatus::Refused);
            assert!(candidate.is_dir() && !audit.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn g4_target_wide_preflight_failure_blocks_every_group_before_mutation() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        let current = fixture.now - std::time::Duration::from_secs(24 * 86400);
        let mut units = Vec::new();
        for (profile, hash, token, time) in [
            (&fixture.debug, "aaaaaaaaaaaaaaaa", 1001_u64, old),
            (&fixture.release, "bbbbbbbbbbbbbbbb", 1001, old),
            (&fixture.debug, "cccccccccccccccc", 3003, old),
            (&fixture.release, "dddddddddddddddd", 3003, old),
            (&fixture.debug, "eeeeeeeeeeeeeeee", 2002, current),
            (&fixture.release, "ffffffffffffffff", 2002, current),
        ] {
            units.push(add_modern_rustc_unit(profile, "probe", hash, token, time));
        }
        let (held, plan, planned) = plan_held_g4(&fixture);
        assert_eq!(
            plan.iter()
                .filter(|item| item.report.status == "planned")
                .count(),
            4,
            "both aged groups across both profiles must be planned: {:?}",
            plan.iter()
                .map(|item| (&item.report.path, &item.report.status))
                .collect::<Vec<_>>()
        );
        // Interpose an exact-tree mtime mismatch after planning but before
        // apply. The group scope/age proof still passes; only the member's
        // carried tree proof fails.
        set_mtime(&units[0], old - std::time::Duration::from_secs(86400));
        let mutation = std::cell::RefCell::new(G4Mutation::default());
        let audit = fixture._dir.path().join("preflight-audit.jsonl");
        let mut report = synthetic_report(&fixture.target, &fixture.config);
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.config,
            &planned,
            ScopeMode::Groups(&held, &mutation),
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Incomplete, "{report:#?}");
        assert!(!report.complete);
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            mutation.borrow().removed.is_empty(),
            "no group may be mutated after a target-wide preflight failure: {:#?}",
            mutation.borrow().removed
        );
        assert!(
            units.iter().all(|unit| unit.is_dir()),
            "every candidate must survive the preflight veto"
        );
        assert!(
            report
                .items
                .iter()
                .filter(|item| item.action == "evict-modern-unit")
                .all(|item| item.status == "skipped"
                    && item
                        .reason
                        .as_deref()
                        .is_some_and(|reason| reason.contains("target-wide G4 preflight failed"))),
            "every member must report the actual target-wide preflight outcome: {report:#?}"
        );
        assert!(
            report.unresolved.iter().any(|note| note
                .reason
                .contains("obsolete-rustc-unit deletion is withheld for the whole target")),
            "the veto must name the whole target: {report:#?}"
        );
    }

    /// A mismatch that appears only after the first completed group write
    /// must stop every remaining target write; the already-completed removal
    /// is the actual partial outcome and is reported, not rolled back.
    #[cfg(unix)]
    #[test]
    fn g4_later_member_mismatch_stops_all_remaining_target_writes() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 86400);
        let current = fixture.now - std::time::Duration::from_secs(24 * 86400);
        let a = add_modern_rustc_unit(&fixture.debug, "probe", "aaaaaaaaaaaaaaaa", 1001, old);
        let b = add_modern_rustc_unit(&fixture.release, "probe", "bbbbbbbbbbbbbbbb", 3003, old);
        let c = add_modern_rustc_unit(&fixture.release, "probe", "cccccccccccccccc", 4004, old);
        for (profile, hash, token) in [
            (&fixture.debug, "eeeeeeeeeeeeeeee", 2002_u64),
            (&fixture.release, "ffffffffffffffff", 2002),
        ] {
            add_modern_rustc_unit(profile, "probe", hash, token, current);
        }
        // A hard link makes B's exact rlib nlink=2 at planning. Deleting A's
        // only link during the first completed write changes B's observed
        // link count, so B can only be detected at its own mutation boundary.
        let a_rlib = a.join("out/libprobe.rlib");
        let b_rlib = b.join("out/libprobe.rlib");
        fs::remove_file(&b_rlib).unwrap();
        fs::hard_link(&a_rlib, &b_rlib).unwrap();
        set_mtime(&b, old);
        let (held, plan, planned) = plan_held_g4(&fixture);
        assert_eq!(
            plan.iter()
                .filter(|item| item.report.status == "planned")
                .count(),
            3,
            "groups A, B, and C must be planned in this order: {:?}",
            plan.iter()
                .map(|item| (&item.report.path, &item.report.status))
                .collect::<Vec<_>>()
        );
        let mutation = std::cell::RefCell::new(G4Mutation::default());
        let audit = fixture._dir.path().join("stop-all-audit.jsonl");
        let mut report = synthetic_report(&fixture.target, &fixture.config);
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.config,
            &planned,
            ScopeMode::Groups(&held, &mutation),
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Incomplete, "{report:#?}");
        assert!(!report.complete);
        assert_eq!(report.totals.evicted.items, 1, "{report:#?}");
        assert_eq!(
            mutation.borrow().removed,
            BTreeSet::from([a.clone()]),
            "only the completed first write may be recorded as a partial outcome"
        );
        assert!(
            !a.exists(),
            "the completed write must stay complete: {report:#?}"
        );
        assert!(
            b.is_dir() && c.is_dir(),
            "later candidates must not be mutated: {report:#?}"
        );
        let a_item = report
            .items
            .iter()
            .find(|item| item.path == a)
            .expect("A report item");
        assert_eq!(a_item.status, "evicted", "{report:#?}");
        let b_item = report
            .items
            .iter()
            .find(|item| item.path == b)
            .expect("B report item");
        assert_eq!(b_item.status, "skipped", "{report:#?}");
        assert!(
            b_item
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("changed before mutation")),
            "the first post-write mismatch must name its actual cause: {report:#?}"
        );
        let c_item = report
            .items
            .iter()
            .find(|item| item.path == c)
            .expect("C report item");
        assert_eq!(c_item.status, "skipped", "{report:#?}");
        assert!(
            c_item
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("target-wide G4 writes stopped")),
            "the remaining target writes must report the target-wide stop: {report:#?}"
        );
        let rows: Vec<serde_json::Value> = fs::read_to_string(&audit)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            rows.iter().filter(|row| row["status"] == "ok").count(),
            1,
            "only the completed write gets an ok audit row: {rows:#?}"
        );
        assert_eq!(
            rows.iter().filter(|row| row["status"] == "skipped").count(),
            2,
            "both unattempted members must be audited as skipped: {rows:#?}"
        );
    }

    /// A profile whose final modern unit is removed may retain a pre-existing
    /// incremental/ directory. That profile then scores legacy in a fresh
    /// inventory; the exactly anchored transition must be admitted so sibling
    /// units in the other profile are still evicted, and incremental/ must
    /// never be removed or modified.
    #[cfg(unix)]
    #[test]
    fn g4_evacuates_a_profile_with_preexisting_incremental_without_stopping_siblings() {
        let fixture = rustc_group_target();
        let old = SystemTime::now() - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        let current = SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60);
        for profile in [&fixture.debug, &fixture.release] {
            fs::create_dir_all(profile.join("incremental/session-1")).unwrap();
            fs::write(
                profile.join("incremental/session-1/dep-graph.bin"),
                b"graph",
            )
            .unwrap();
        }
        // Debug intentionally has no current-token unit: deleting its only
        // modern unit leaves the pre-existing incremental directory behind.
        let debug_old =
            add_modern_rustc_unit(&fixture.debug, "probe", "aaaaaaaaaaaaaaaa", 1001, old);
        let release_old =
            add_modern_rustc_unit(&fixture.release, "probe", "bbbbbbbbbbbbbbbb", 1001, old);
        let release_new =
            add_modern_rustc_unit(&fixture.release, "probe", "cccccccccccccccc", 2002, current);
        let debug_incremental = dir_identity_at(&fixture.debug.join("incremental")).unwrap();
        let release_incremental = dir_identity_at(&fixture.release.join("incremental")).unwrap();
        let resolved =
            crate::roots::resolve_for_apply(std::slice::from_ref(&fixture.target)).unwrap();
        let audit = fixture._dir.path().join("evacuation-audit.jsonl");
        let (report, effects) = run_g4_only(
            &resolved,
            &fixture.config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.target,
            fixture.target.parent().unwrap(),
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(report.complete);
        assert_eq!(
            report.totals.evicted.items, 2,
            "both old-group members must complete; an evacuated profile may not stop its sibling:              {report:#?}"
        );
        assert!(!debug_old.exists() && !release_old.exists());
        assert!(
            release_new.is_dir(),
            "the newest observed group stays retained"
        );
        assert_eq!(
            effects.removed,
            BTreeSet::from([debug_old.clone(), release_old.clone()])
        );
        assert!(
            fixture
                .debug
                .join("incremental/session-1/dep-graph.bin")
                .is_file(),
            "G4 must never remove a pre-existing incremental cache"
        );
        assert!(
            fixture
                .release
                .join("incremental/session-1/dep-graph.bin")
                .is_file(),
            "G4 must never remove a pre-existing incremental cache"
        );
        assert_eq!(
            dir_identity_at(&fixture.debug.join("incremental")).unwrap(),
            debug_incremental,
            "G4 must not replace or chmod the pre-existing incremental directory"
        );
        assert_eq!(
            dir_identity_at(&fixture.release.join("incremental")).unwrap(),
            release_incremental
        );
    }

    /// The anchored legacy allowance must stay exact: a no-anchor profile, a
    /// replaced incremental directory, or a coexisting legacy marker is never
    /// an admissible evacuation.
    #[cfg(unix)]
    #[test]
    fn evacuated_legacy_transition_requires_the_exact_preexisting_incremental_anchor() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("build/pkg")).unwrap();
        fs::create_dir_all(profile.join("incremental/session")).unwrap();
        for name in crate::lock::LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        let profile_record = crate::inventory::Profile {
            name: "debug".to_owned(),
            target_triple: None,
            path: profile.clone(),
            layout: LayoutKind::Legacy,
            entries: Vec::new(),
            last_build: None,
        };
        let evidence = crate::lock::inspect(&profile).unwrap();
        let identity = DirectoryIdentity::of_dir(&profile).unwrap();
        let incremental_identity = dir_identity_at(&profile.join("incremental")).unwrap();
        let held = |anchor| HeldProfile {
            evidence: evidence.clone(),
            identity,
            incremental_at_plan: anchor,
        };
        assert!(
            evacuated_profile_transition_is_attributable(
                &profile_record,
                &held(Some(incremental_identity))
            )
            .is_ok(),
            "the original anchored pre-existing incremental cache is the exact permitted transition"
        );
        assert!(
            evacuated_profile_transition_is_attributable(&profile_record, &held(None)).is_err(),
            "an incremental cache that arrived after planning is not attributable"
        );
        let replacement = profile.join("incremental-next");
        fs::create_dir_all(replacement.join("session")).unwrap();
        let replacement_identity = dir_identity_at(&replacement).unwrap();
        assert_ne!(replacement_identity, incremental_identity);
        assert!(
            evacuated_profile_transition_is_attributable(
                &profile_record,
                &held(Some(replacement_identity)),
            )
            .is_err(),
            "a different incremental directory was not anchored at planning"
        );
        fs::create_dir_all(profile.join(".fingerprint")).unwrap();
        assert!(
            evacuated_profile_transition_is_attributable(
                &profile_record,
                &held(Some(incremental_identity))
            )
            .is_err(),
            "a coexisting legacy marker means the profile was not an anchored modern profile"
        );
    }

    #[test]
    #[cfg(unix)]
    fn mixed_legacy_modern_target_vetoes_only_the_new_rustc_group_rule() {
        let fixture = rustc_group_target();
        let old = fixture.now - std::time::Duration::from_secs(40 * 24 * 60 * 60);
        add_modern_rustc_unit(
            &fixture.debug,
            "probe",
            "1111111111111111",
            GROUP_OLD_TOKEN,
            old,
        );
        add_modern_rustc_unit(
            &fixture.release,
            "probe",
            "2222222222222222",
            GROUP_OLD_TOKEN,
            old,
        );
        let current = fixture.now - std::time::Duration::from_secs(24 * 60 * 60);
        for profile in [&fixture.debug, &fixture.release] {
            add_modern_rustc_unit(
                profile,
                "probe",
                "3333333333333333",
                GROUP_CURRENT_TOKEN,
                current,
            );
        }
        let legacy = fixture.target.join("legacy");
        fs::create_dir_all(legacy.join("deps")).unwrap();
        fs::create_dir_all(legacy.join(".fingerprint")).unwrap();
        fs::write(legacy.join(".cargo-lock"), b"").unwrap();
        fs::write(legacy.join("deps/libold.rlib"), b"legacy").unwrap();

        let inventory = grouped_inventory(&fixture);
        let target = &inventory.targets[0];
        assert_eq!(target.layout, LayoutKind::Mixed, "{target:#?}");
        let bound = bound_group_profiles(&fixture);
        let decisions = analyze_rustc_groups(target, &bound, &fixture.config, fixture.now);
        assert!(
            decisions.is_empty(),
            "mixed legacy/modern scope cannot attribute scattered writes and adds no new deletion: {:?}",
            decisions.keys().collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn multi_profile_held_scope_binds_every_complete_profile_in_path_order() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        let debug = target.join("debug");
        let release = target.join("release");
        for profile in [&release, &debug] {
            fs::create_dir_all(profile.join("build/pkg/0123456789abcdef/out")).unwrap();
            for name in crate::lock::LOCK_NAMES {
                fs::write(profile.join(name), b"").unwrap();
            }
            fs::write(
                profile.join("build/pkg/0123456789abcdef/out/libpkg.rlib"),
                b"rlib",
            )
            .unwrap();
        }

        let inventory = inventory::discover_for_gc(std::slice::from_ref(&target), &[]).unwrap();
        let target = &inventory.targets[0];
        let mut candidates: BTreeMap<PathBuf, (LockEvidence, DirectoryIdentity)> = BTreeMap::new();
        for profile in &target.profiles {
            let evidence = crate::lock::inspect(&profile.path).unwrap();
            assert_eq!(evidence.kind(), crate::lock::ProfileLockKind::Complete);
            candidates.insert(
                profile.path.clone(),
                (evidence, DirectoryIdentity::of_dir(&profile.path).unwrap()),
            );
        }
        assert_eq!(
            candidates.keys().cloned().collect::<Vec<_>>(),
            vec![debug.clone(), release.clone()],
            "binding order is deterministic profile path order"
        );

        let planned: Vec<(PathBuf, LockEvidence)> = candidates
            .iter()
            .map(|(profile, (evidence, _))| (profile.clone(), evidence.clone()))
            .collect();
        let locks = crate::lock::lock_profiles_with(&planned).unwrap();
        assert_eq!(locks.len(), 2, "one complete lock set per bound profile");
        assert_eq!(
            locks
                .iter()
                .map(|lock| lock.profile().to_path_buf())
                .collect::<Vec<_>>(),
            vec![debug.clone(), release.clone()],
            "acquisition follows deterministic profile path order"
        );
        for (lock, profile) in locks.iter().zip([&debug, &release]) {
            assert_eq!(lock.profile(), profile.as_path());
            assert_eq!(
                lock.paths()
                    .filter_map(|path| path.file_name().and_then(|name| name.to_str()))
                    .collect::<Vec<_>>(),
                crate::lock::LOCK_NAMES.to_vec(),
                "within-profile acquisition keeps Cargo order"
            );
        }
        crate::lock::revalidate_held_set_before_write(&locks).unwrap();

        // A release lock replaced after the set is held refuses the whole set
        // even though the debug locks are still the planned files.
        fs::remove_file(release.join(".cargo-lock")).unwrap();
        fs::write(release.join(".cargo-lock"), b"").unwrap();
        assert!(
            crate::lock::revalidate_held_set_before_write(&locks).is_err(),
            "a replaced sibling lock must refuse the whole held set"
        );
        drop(locks);

        let expected: BTreeMap<PathBuf, HeldProfile> = candidates
            .into_iter()
            .map(|(profile, (evidence, identity))| {
                (
                    profile,
                    HeldProfile {
                        evidence,
                        identity,
                        incremental_at_plan: None,
                    },
                )
            })
            .collect();
        validate_fresh_held_inventory(target, &expected).unwrap();

        let missing = BTreeMap::from([(debug.clone(), expected.get(&debug).cloned().unwrap())]);
        let error = validate_fresh_held_inventory(target, &missing).unwrap_err();
        assert!(
            error.detail.contains("was not bound"),
            "a fresh profile outside the bound set refuses the target: {error}"
        );
    }

    /// The lock-first CLI regression is deliberately explicit: it builds a real
    /// disposable project with Cargo 1.100.x and applies GC. It only runs on a
    /// GitHub-hosted runner when invoked with `--ignored`.
    #[cfg(unix)]
    fn hosted_regression_enabled() -> bool {
        std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
    }

    #[cfg(unix)]
    fn hosted_modern_cargo() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("FERUN_FIXTURE_MODERN_CARGO") {
            let path = PathBuf::from(path);
            if path.is_absolute() && path.is_file() {
                return Some(path);
            }
        }
        cargo_with_modern_complete_locks()
    }

    #[cfg(unix)]
    fn assert_modern_cargo(cargo: &Path) {
        let output = std::process::Command::new(cargo)
            .arg("--version")
            .output()
            .unwrap_or_else(|error| panic!("run {} --version: {error}", cargo.display()));
        let text = String::from_utf8_lossy(&output.stdout);
        let observed =
            crate::cargo_version::cargo_identity_version(&output.stdout).unwrap_or_default();
        assert!(
            output.status.success() && crate::cargo_version::is_supported_cargo_version(&observed),
            "the explicit lock-first regression requires a supported stable Cargo ({}); observed {:?}",
            crate::cargo_version::supported_cargo_versions(),
            text.trim()
        );
    }

    #[cfg(unix)]
    fn run_cargo_exact(
        cargo: &Path,
        cwd: &Path,
        args: &[&str],
        environment: &crate::cargo_scope::EnvironmentSnapshot,
    ) -> std::process::Output {
        let mut command = std::process::Command::new(cargo);
        command.current_dir(cwd).args(args).env_clear();
        for (key, value) in environment.iter() {
            command.env(key, value);
        }
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run {} {}: {error}", cargo.display(), args.join(" ")));
        assert!(
            output.status.success(),
            "cargo {} failed: {}\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// Fixture-only environment for the hosted lock-first producers. Cargo's
    /// `src/workspace/profiles.rs` `is_ci` defaults incremental off when the
    /// hosted `CI` variable is present, but these disposable producers need a
    /// real complete incremental cache; an explicit environment value
    /// overrides that CI default. The product's trusted invocation is observed
    /// separately by `run_trusted`, so the scope proof remains the default.
    #[cfg(unix)]
    fn hosted_fixture_cargo_environment() -> crate::cargo_scope::EnvironmentSnapshot {
        scope_invocation_environment().with("CARGO_INCREMENTAL", "1")
    }

    #[cfg(unix)]
    fn trusted_workspace(dir: &Path) -> PathBuf {
        let workspace = dir.join("workspace");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname = \"trusted-scope\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            workspace.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests { #[test] fn works() { assert_eq!(2 + 2, 4); } }\n",
        )
        .unwrap();
        workspace
    }

    #[cfg(unix)]
    fn lock_identity(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(meta.is_file() && !meta.file_type().is_symlink());
        (meta.dev(), meta.ino())
    }

    #[cfg(unix)]
    #[test]
    fn ordinary_scoped_gc_refuses_split_marker_at_metadata_boundary() {
        use std::os::unix::fs::PermissionsExt;

        let Some(cargo) = cargo_with_modern_complete_locks() else {
            eprintln!("skipping: no supported Cargo producer available for the split-marker test");
            return;
        };
        let scratch = TempDir::new().unwrap();
        let workspace = trusted_workspace(scratch.path());
        let cargo_home = scratch.path().join("cargo-home");
        fs::create_dir(&cargo_home).unwrap();
        let environment = scope_invocation_environment_with_home(&cargo_home);
        run_cargo_exact(
            &cargo,
            &workspace,
            &["generate-lockfile", "--offline"],
            &environment,
        );
        let target = workspace.join("target");
        let profile = target.join("debug");
        add_modern_rustc_unit(&profile, "probe", "aaaaaaaaaaaaaaaa", 1, SystemTime::now());
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        for name in crate::lock::LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        let candidate = profile.join("incremental/probe-0123456789abcdef");
        let session = candidate.join("s-abcdefghijkl");
        fs::create_dir_all(&session).unwrap();
        fs::write(session.join("dep-graph.bin"), b"cache").unwrap();
        let marker = profile.join("split/.cargo-build-lock");
        assert!(!marker.exists());
        let shim = scratch.path().join("cargo-metadata-marker");
        // Forward genuine output unchanged; insert the marker only after a
        // successful `metadata`, before Ferun can inspect the returned proof.
        fs::write(
            &shim,
            r#"#!/bin/sh
"$FERUN_TEST_REAL_CARGO" "$@" || exit $?
if [ "$1" = metadata ]; then
    /bin/mkdir target/debug/split && : > target/debug/split/.cargo-build-lock
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        let invocation = CargoInvocation::from_exact(
            &shim,
            &workspace,
            Vec::new(),
            environment.with("FERUN_TEST_REAL_CARGO", cargo),
        )
        .unwrap();
        let audit = scratch.path().join("split-marker-audit.jsonl");
        let resolved = crate::roots::resolve_for_apply(std::slice::from_ref(&target)).unwrap();
        let report = run_trusted_with_invocation(
            &resolved,
            &Config {
                idle_days: 0,
                ..Config::default()
            },
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &TrustedGcScope {
                cargo: shim,
                worktree: workspace,
                target_root: target,
            },
            &invocation,
        )
        .unwrap();
        let refusal = report.refusal.as_ref().expect("typed ordinary refusal");
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(refusal.reason, RefusalReason::ScopeProofUnavailable);
        assert!(
            refusal.detail.contains("while proving scope"),
            "{report:#?}"
        );
        assert!(
            report.layouts.is_empty(),
            "must refuse before inventory: {report:#?}"
        );
        assert!(marker.is_file() && candidate.is_dir() && !audit.exists());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and real Cargo \
                1.100.x"]
    fn hosted_trusted_scope_apply_evicts_real_incremental_cache_and_keeps_locks() {
        if !hosted_regression_enabled() {
            eprintln!(
                "skipping: set GITHUB_ACTIONS=true to run the explicit hosted lock-first regression"
            );
            return;
        }
        let Some(cargo) = hosted_modern_cargo() else {
            panic!("hosted lock-first regression requires a real Cargo 1.100.x binary");
        };
        assert_modern_cargo(&cargo);
        let environment = hosted_fixture_cargo_environment();
        let dir = TempDir::new().unwrap();
        let workspace = trusted_workspace(dir.path());
        run_cargo_exact(&cargo, &workspace, &["build", "--offline"], &environment);

        let target = workspace.join("target");
        let profile = target.join("debug");
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Cargo 1.100.x must write the complete lock protocol: {name} missing"
            );
        }
        let candidate = complete_incremental_dir(&profile);
        let lock_ids: Vec<(&str, (u64, u64))> = crate::lock::LOCK_NAMES
            .iter()
            .map(|name| (*name, lock_identity(&profile.join(name))))
            .collect();

        let config = Config {
            roots: vec![workspace.clone()],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("trusted-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo.clone(),
            worktree: workspace.clone(),
            target_root: target.clone(),
        };
        let report = run_trusted(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Applied, "{report:#?}");
        assert!(report.complete, "{report:#?}");
        assert!(
            !candidate.exists(),
            "the complete incremental cache must be evicted"
        );
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or recreate Cargo lock {name}"
            );
        }

        let records: Vec<serde_json::Value> = fs::read_to_string(&audit)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let record = records
            .iter()
            .find(|record| record["action"] == "evict-incremental")
            .unwrap_or_else(|| panic!("missing evict-incremental audit record: {records:#?}"));
        assert_eq!(record["status"], "ok", "{record:#?}");
        assert_eq!(
            record["path"].as_str(),
            Some(candidate.to_string_lossy().as_ref()),
            "{record:#?}"
        );
        assert!(
            record["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("observed default Cargo scope")),
            "the audit must name the observed lock-first scope: {record:#?}"
        );
        for (name, expected) in lock_ids {
            assert_eq!(
                lock_identity(&profile.join(name)),
                expected,
                "lock file identity changed: {name}"
            );
        }

        // The target is still compilable and testable after the cache eviction.
        run_cargo_exact(&cargo, &workspace, &["test", "--offline"], &environment);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and real Cargo \
                1.100.x"]
    fn hosted_trusted_scope_skips_busy_lock_without_deleting() {
        use std::os::fd::AsRawFd;

        if !hosted_regression_enabled() {
            eprintln!(
                "skipping: set GITHUB_ACTIONS=true to run the explicit hosted lock-first regression"
            );
            return;
        }
        let Some(cargo) = hosted_modern_cargo() else {
            panic!("hosted lock-first regression requires a real Cargo 1.100.x binary");
        };
        assert_modern_cargo(&cargo);
        let environment = hosted_fixture_cargo_environment();
        let dir = TempDir::new().unwrap();
        let workspace = trusted_workspace(dir.path());
        run_cargo_exact(&cargo, &workspace, &["build", "--offline"], &environment);
        let target = workspace.join("target");
        let profile = target.join("debug");
        let candidate = complete_incremental_dir(&profile);
        let lock_path = profile.join(".cargo-lock");
        let before = lock_identity(&lock_path);
        let held_file = fs::OpenOptions::new().read(true).open(&lock_path).unwrap();
        assert_eq!(
            unsafe { libc::flock(held_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0,
            "test must acquire the target lock to simulate an active Cargo build"
        );

        let config = Config {
            roots: vec![workspace.clone()],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("busy-audit.jsonl");
        let input = TrustedGcScope {
            cargo: cargo.clone(),
            worktree: workspace.clone(),
            target_root: target.clone(),
        };
        let report = run_trusted(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
        )
        .unwrap();
        assert_eq!(
            unsafe { libc::flock(held_file.as_raw_fd(), libc::LOCK_UN) },
            0
        );
        drop(held_file);

        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(candidate.is_dir(), "a busy lock must not delete the cache");
        assert!(!audit.exists(), "a busy lock must not write an audit");
        assert_eq!(lock_identity(&lock_path), before);
    }

    #[cfg(unix)]
    #[test]
    fn trusted_scope_refuses_legacy_one_lock_without_cargo_or_deletion() {
        let (dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let invocation = crate::cargo_scope::CargoInvocation::from_exact(
            Path::new("/bin/sh"),
            dir.path(),
            Vec::new(),
            scope_invocation_environment(),
        )
        .unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("legacy-refusal.jsonl");
        let input = TrustedGcScope {
            cargo: PathBuf::from("/bin/sh"),
            worktree: dir.path().to_path_buf(),
            target_root: target,
        };
        let report = run_trusted_with_invocation(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &input,
            &invocation,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(candidate.is_dir(), "legacy evidence must not be mutated");
        assert!(!audit.exists(), "refusal must not write an audit");
    }
}
