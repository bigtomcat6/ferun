//! Pure, deterministic GC policy planning across projects.
//!
//! This module is a bounded, standalone policy engine. It performs no I/O,
//! reads no clock, and never removes anything. A future GC planner gathers and
//! verifies the facts below, then asks this module which candidates may be
//! planned, in which order, and with which structured reason.
//!
//! The approved order is:
//!
//! 1. Per project: complete incremental caches, proven superseded units, and
//!    verified worktree cache contents that have reached their configured
//!    idle floors (defaults 1 day, 1 day, and 7 days).
//! 2. Per project: a retained-bytes ceiling of twice the exact maximum
//!    successful build observed in the caller's one-day window.
//! 3. Globally: one aggregate configurable cap across every project, applied
//!    only after the age and project passes. The globally oldest remaining
//!    safe whole units are taken until the aggregate fits.
//! 4. Globally: below the configured physical-free percentage, the oldest
//!    remaining safe units are taken until the measured free-space shortfall
//!    is covered.
//!
//! Selection is deterministic. Age floors are whole days from configuration,
//! but budget and pressure order by exact idle seconds (oldest first), with
//! exact project id and candidate id breaking ties. Every pass keeps the
//! proof, containment, and verified-physical-byte guards; no pass partially
//! selects a whole unit, so the last whole unit may overshoot the measured
//! target.
//!
//! Safety invariants:
//!
//! * Only verified physical bytes are charged against ceilings and reported as
//!   reclaim. Logical bytes are reported separately and never presented as
//!   free space. Physical bytes are owned by exactly one project and are
//!   subtracted once from the aggregate.
//! * Missing build history is never guessed: no per-project `2x` ceiling is
//!   applied, and the plan reports that history is missing. A missing project
//!   total is never treated as zero: the aggregate cap becomes unknown rather
//!   than silently satisfied.
//! * Disk pressure and the aggregate cap may take units below normal idle
//!   floors, but never relax a readiness guard, proof flag, containment rule,
//!   or byte-accounting rule.
//! * A container is selectable only when every contained candidate is known,
//!   structurally valid, proven removable, and not retained. One blocked
//!   descendant blocks the whole container; a protected child is never hidden
//!   as merely covered. Worktree cache contents additionally require trusted
//!   last-use evidence and their full configured floor, even under budget or
//!   pressure.
//! * All counters are saturating, all percentage math widens to `u128`, and
//!   containment walks are bounded by the number of candidates.
//!
//! # Attestation contract
//!
//! This module trusts the caller's proof flags and never infers them. The
//! future GC planner must set a flag only after positively verifying the
//! condition in its documentation. A missing flag is a refusal, never an
//! optimistic default.

use std::collections::{BTreeMap, BTreeSet};

/// Seconds in one whole policy day.
pub const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// Default idle age for a complete incremental cache.
pub const DEFAULT_INCREMENTAL_IDLE_DAYS: u64 = 1;
/// Default idle age for a unit superseded by a newer retained build.
pub const DEFAULT_SUPERSEDED_IDLE_DAYS: u64 = 1;
/// Default recently-unused age for verified worktree cache contents.
pub const DEFAULT_WORKTREE_CACHE_IDLE_DAYS: u64 = 7;
/// Default physical-free percentage below which pressure pacing applies.
pub const DEFAULT_PRESSURE_FREE_PERCENT: u8 = 5;

/// Caller-assigned exact project identity.
///
/// This planner never derives a project from a path or a display name. The
/// caller must use one value consistently for one measured project and a
/// distinct value for every other project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectId(
    /// Stable caller-assigned value.
    pub u64,
);

/// Stable candidate identifier within one project.
///
/// Candidate ids may repeat across projects because every operation is keyed
/// by the exact project id and then the candidate id. Within one project a
/// repeated id is ambiguous and is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidateId(
    /// Stable caller-assigned value.
    pub u64,
);

/// How the idle interval was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeBasis {
    /// A trusted last-use record written only by real use of the candidate
    /// (for example a build journal or last-use marker).
    TrustedLastUse,
    /// An estimate from output, directory, or file modification time. This is
    /// never proof of non-use; worktree cache contents refuse it entirely.
    OutputWriteAgeEstimate,
}

/// Exact idle-age evidence for one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeEvidence {
    /// Exact seconds since the last known use. Budget and pressure ordering
    /// uses this value, so 1 hour and 23 hours do not collapse to one day.
    pub idle_seconds: u64,
    /// How the interval was established.
    pub basis: AgeBasis,
}

impl AgeEvidence {
    /// Whole days as exact seconds, saturating.
    #[must_use]
    pub fn days(days: u64, basis: AgeBasis) -> Self {
        Self {
            idle_seconds: days.saturating_mul(SECONDS_PER_DAY),
            basis,
        }
    }

    /// Exact seconds.
    #[must_use]
    pub fn seconds(idle_seconds: u64, basis: AgeBasis) -> Self {
        Self {
            idle_seconds,
            basis,
        }
    }

    /// Whether this evidence reaches a whole-day floor.
    #[must_use]
    pub fn meets_days(self, days: u64) -> bool {
        self.idle_seconds >= days.saturating_mul(SECONDS_PER_DAY)
    }

    /// Whole idle days implied by the exact interval.
    #[must_use]
    pub fn idle_days(self) -> u64 {
        self.idle_seconds / SECONDS_PER_DAY
    }
}

/// Positive proof required before a superseded unit may be planned.
///
/// Every field must be `true`. The caller verifies the build graph; this
/// planner stores no package names and performs no normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupersededProof {
    /// A strictly newer, retained, successful build unit exists.
    pub strictly_newer_retained_successful: bool,
    /// That newer unit has the same Cargo package, target, profile, and
    /// platform.
    pub same_package_target_profile_platform: bool,
    /// No retained fingerprint edge, path alias, hard link, or other retaining
    /// reference points at this unit.
    pub no_retaining_edges_or_aliases: bool,
}

/// Proof required before worktree cache contents may be planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorktreeCacheProof {
    /// The bytes are verified cache contents, not workspace sources, Git
    /// metadata, or arbitrary files that happen to live under a worktree
    /// checkout.
    pub verified_cache_contents: bool,
    /// The candidate excludes the workspace root, the worktree/Git control
    /// file, and every lock inode at or above the cache content.
    pub excludes_workspace_and_lock_roots: bool,
}

/// What a candidate represents and which proof it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// A Cargo incremental cache directory.
    Incremental {
        /// The caller verified the directory is a complete, non-mixed cache
        /// tree.
        complete: bool,
    },
    /// A build unit with a newer retained successful build.
    Superseded(SupersededProof),
    /// Verified cache contents inside a Git worktree checkout. These must
    /// carry trusted last-use evidence; write-age estimates never qualify.
    WorktreeCacheContents(WorktreeCacheProof),
    /// A whole worktree target. Never planned here because whole-target
    /// removal is externally gated; the reason reports that gate explicitly.
    WorktreeWholeTarget,
}

/// One hypothetical candidate supplied to the planner.
///
/// All facts are already verified by the caller. `verified_physical_bytes`
/// must be exclusively owned by this candidate and included in exactly one
/// project's `current_project_bytes`; a container includes every contained
/// candidate's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Stable candidate identifier within this candidate's project.
    pub id: CandidateId,
    /// Kind and proof for this candidate.
    pub slot: Slot,
    /// Logical or apparent bytes. Reported, never used as physical reclaim.
    pub logical_bytes: u64,
    /// Bytes verified to become physically free if this whole unit is removed.
    pub verified_physical_bytes: u64,
    /// If set, this candidate is contained in an atomic whole unit in the same
    /// project and must not be selected on its own.
    pub contained_in: Option<CandidateId>,
    /// Trusted or estimated idle age, or `None` when history is missing.
    pub age: Option<AgeEvidence>,
    /// A trusted observer found a retaining edge, alias, hard link, lock, or
    /// other protection for this candidate. Any protected descendant blocks
    /// its whole container.
    pub retained: bool,
    /// `false` when the caller could not enumerate every member contained by
    /// this candidate. Unknown membership makes the candidate and any
    /// container above it unselectable.
    pub contained_members_known: bool,
}

/// A physical-space sample for the file system holding the planned projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalSpace {
    /// Available bytes at sampling time.
    pub free_bytes: u64,
    /// Total bytes of the file system. A zero total is treated as unknown.
    pub total_bytes: u64,
}

/// Planning configuration. Zero is a valid value for every threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Idle days before a complete incremental cache is age-eligible.
    pub incremental_idle_days: u64,
    /// Idle days before a fully proven superseded unit is age-eligible.
    pub superseded_idle_days: u64,
    /// Idle days before verified worktree cache contents are eligible.
    pub worktree_cache_idle_days: u64,
    /// Physical-free percentage below which pressure pacing applies.
    ///
    /// `0` disables the pressure signal.
    pub pressure_free_percent: u8,
    /// The single aggregate retained-bytes cap across every project.
    ///
    /// `None` disables the aggregate pass. This cap is deliberately separate
    /// from each project's automatic `2x` one-day maximum. When any project
    /// total is unknown the aggregate is unknown, not zero.
    pub aggregate_budget_bytes: Option<u64>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            incremental_idle_days: DEFAULT_INCREMENTAL_IDLE_DAYS,
            superseded_idle_days: DEFAULT_SUPERSEDED_IDLE_DAYS,
            worktree_cache_idle_days: DEFAULT_WORKTREE_CACHE_IDLE_DAYS,
            pressure_free_percent: DEFAULT_PRESSURE_FREE_PERCENT,
            aggregate_budget_bytes: None,
        }
    }
}

/// Pure input for one exact project.
#[derive(Debug, Clone, Copy)]
pub struct ProjectInput<'a> {
    /// Candidates in any order. An id supplied more than once is refused.
    pub candidates: &'a [Candidate],
    /// Successful build bytes observed in the caller's exact one-day window,
    /// in any order. Every entry is scanned for the maximum; there is no
    /// observation-count cap that could drop an earlier maximum.
    pub one_day_successful_build_bytes: &'a [u64],
    /// Measured project bytes, or `None` when the total is unknown. A missing
    /// total never enters the aggregate as zero.
    pub current_project_bytes: Option<u64>,
}

/// All pure inputs consumed by [`plan`].
#[derive(Debug, Clone, Copy)]
pub struct PlanInput<'a> {
    /// Exact project identities and their measured inputs. The map enforces
    /// one entry per exact identity.
    pub projects: &'a BTreeMap<ProjectId, ProjectInput<'a>>,
    /// Physical free/total sample shared by the planned projects, or `None`
    /// when it could not be measured.
    pub space: Option<PhysicalSpace>,
}

/// A project's automatic retained-bytes ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    /// Twice the exact maximum one-day successful build.
    Known {
        /// Exact maximum across every supplied one-day observation.
        observed_max_bytes: u64,
        /// `observed_max_bytes × 2`, saturating.
        ceiling_bytes: u64,
    },
    /// No successful build history; no automatic ceiling is guessed.
    MissingHistory,
}

impl Budget {
    /// The usable per-project ceiling, if one is known.
    #[must_use]
    pub fn effective_bytes(self) -> Option<u64> {
        match self {
            Self::Known { ceiling_bytes, .. } => Some(ceiling_bytes),
            Self::MissingHistory => None,
        }
    }
}

/// The one aggregate cap across all projects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateBudget {
    /// No aggregate cap was configured; the aggregate pass did not run.
    Disabled,
    /// All project totals were measured and the global pass had a cap.
    Known {
        /// Configured aggregate retained-bytes cap.
        cap_bytes: u64,
        /// Measured sum of project totals after the age and project passes.
        before_bytes: u64,
        /// Measured sum after the global aggregate/pressure pass.
        after_bytes: u64,
        /// `before_bytes` above the cap before the global pass.
        excess_bytes: u64,
        /// `after_bytes` above the cap after the plan.
        unmet_bytes: u64,
    },
    /// A cap was configured, but at least one project total was unknown.
    ///
    /// The planner does not sum the known projects and pretend that is the
    /// whole aggregate. No aggregate-cap target is applied.
    UnknownProjectTotals {
        /// Configured aggregate retained-bytes cap.
        cap_bytes: u64,
        /// Exact project identities whose totals were unknown.
        missing_project_ids: Vec<ProjectId>,
    },
}

/// Result of the physical-free percentage check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pressure {
    /// No usable physical-space sample. Pressure behavior is not applied and
    /// no free-space claim is made.
    Unknown,
    /// At or above the configured percentage, or pressure is disabled.
    Normal {
        /// Measured free percentage, floored to a whole percent.
        free_percent: u8,
    },
    /// Strictly below the configured percentage.
    Under {
        /// Measured free percentage, floored to a whole percent.
        free_percent: u8,
        /// Bytes that the configured percentage would reserve.
        reserved_free_bytes: u64,
        /// Reserved bytes still missing at the sample, before planning.
        shortfall_bytes: u64,
        /// Part of `shortfall_bytes` still missing after this plan.
        unmet_shortfall_bytes: u64,
    },
}

/// Why a candidate was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionReason {
    /// Complete incremental cache that met the applied age pacing.
    IncrementalIdle,
    /// Superseded unit with every required proof flag.
    SupersededUnit,
    /// Verified worktree cache contents with trusted last-use evidence.
    WorktreeCacheContents,
}

/// Which policy phase authorized a selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionCause {
    /// The project's configured age floor was reached.
    AgePacing,
    /// The project's automatic `2x` one-day ceiling required the unit.
    ProjectBudget,
    /// The single aggregate cap across all projects required the unit.
    AggregateBudget,
    /// The measured global physical-free shortfall required the unit.
    PressureShortfall,
}

/// A selected whole unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedCandidate {
    /// Exact project identity.
    pub project: ProjectId,
    /// Stable candidate id within that project.
    pub id: CandidateId,
    /// Kind and proof that made selection possible.
    pub slot: Slot,
    /// Exact age evidence used at selection time.
    pub age: AgeEvidence,
    /// Idle floor in force for the age-paced pass. This is the configured
    /// floor when the unit was age-expired, and `0` when a measured project or
    /// global target selected a younger unit.
    pub required_idle_days: u64,
    /// Logical bytes of this unit, reported only.
    pub logical_bytes: u64,
    /// Verified physical bytes charged against the target and reported as
    /// reclaim.
    pub verified_physical_bytes: u64,
    /// Policy branch that selected this unit.
    pub reason: SelectionReason,
    /// Which phase justified the selection.
    pub cause: SelectionCause,
}

/// Why a candidate was not selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// An id was supplied more than once in one project. Every occurrence is
    /// refused, so the id is never both selected and skipped.
    DuplicateCandidateId,
    /// `contained_in` names a candidate not present in this project.
    UnknownContainer(CandidateId),
    /// The containment chain is cyclic, so no whole unit can be identified.
    CyclicContainment,
    /// A trusted retaining edge, alias, hard link, lock, or other protection
    /// applies to this candidate.
    Retained,
    /// The candidate is a container whose members were not fully enumerated.
    ContainerMembershipUnknown,
    /// A contained descendant is retained, gated, malformed, unknown, or
    /// otherwise unselectable. The payload is the blocking descendant.
    ContainerHasBlockedDescendant(CandidateId),
    /// The candidate is contained in an atomic whole unit that was not
    /// selected. The payload is the top-most container.
    PartOfWholeUnitNotSelected(CandidateId),
    /// The containing whole unit was selected, so this candidate is already
    /// covered and must not be counted or planned separately.
    CoveredByWholeUnit(CandidateId),
    /// The incremental cache was not attested complete.
    IncrementalIncomplete,
    /// At least one superseded-unit proof flag was false.
    SupersededProofIncomplete,
    /// Worktree cache contents were not attested verified and exclusive of
    /// workspace or lock roots.
    WorktreeCacheUnverified,
    /// Worktree cache contents lacked trusted last-use evidence. Write-age
    /// estimates and missing history never qualify.
    WorktreeAgeNotTrusted,
    /// Whole-target worktree removal is externally gated and never planned by
    /// this module.
    WorktreeWholeTargetExternallyGated,
    /// Neither trusted last-use history nor an output/write-age estimate was
    /// supplied.
    MissingAgeEvidence,
    /// There are no verified physical bytes to free. Logical bytes are not a
    /// substitute.
    NoVerifiedPhysicalBytes,
    /// The exact idle seconds did not reach the configured whole-day floor,
    /// and no measured target justified taking it earlier.
    NotIdleEnough {
        /// Threshold in whole days.
        required_days: u64,
        /// Exact supplied idle seconds.
        actual_seconds: u64,
    },
    /// The project's automatic ceiling was already covered by older whole
    /// units.
    ProjectBudgetSatisfied,
    /// The single aggregate cap was already covered by older whole units.
    AggregateBudgetSatisfied,
    /// The measured physical-free shortfall was already covered.
    PressureSatisfied,
}

/// One skipped candidate with its structured reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedCandidate {
    /// Exact project identity.
    pub project: ProjectId,
    /// Stable candidate id within that project.
    pub id: CandidateId,
    /// Original age evidence, when supplied.
    pub age: Option<AgeEvidence>,
    /// Why no plan includes this candidate.
    pub reason: SkipReason,
}

/// Per-project summary after all passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectSummary {
    /// Exact project identity.
    pub id: ProjectId,
    /// Automatic `2x` one-day ceiling, separate from the aggregate cap.
    pub budget: Budget,
    /// Measured project bytes, or `None` when unknown.
    pub current_project_bytes: Option<u64>,
    /// Measured project bytes minus this project's verified physical reclaim.
    /// `None` when the original total was unknown.
    pub remaining_project_bytes: Option<u64>,
    /// Project-pass target at its start.
    pub project_target_bytes: u64,
    /// Whole units selected in this project across all passes.
    pub selected_count: u64,
    /// Logical bytes of those units, reported only.
    pub selected_logical_bytes: u64,
    /// Verified physical bytes of those units.
    pub verified_physical_reclaim_bytes: u64,
}

/// Bounded global plan counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanTotals {
    /// Number of whole units selected across all projects and passes.
    pub selected_count: u64,
    /// Number of safe whole roots available to any selection pass.
    pub eligible_count: u64,
    /// Sum of logical bytes of selected units. Reported only.
    pub selected_logical_bytes: u64,
    /// Sum of verified physical bytes of selected units. This is the only
    /// reclaim claim and is credited once to the aggregate.
    pub verified_physical_reclaim_bytes: u64,
}

/// The complete pure plan. Nothing in this value authorizes a filesystem
/// operation; it only describes candidates and reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Per-project summaries sorted by exact project id.
    pub projects: Vec<ProjectSummary>,
    /// The single aggregate cap outcome.
    pub aggregate: AggregateBudget,
    /// Physical-pressure assessment.
    pub pressure: Pressure,
    /// Initial target of the global aggregate/pressure pass.
    pub global_target_bytes: u64,
    /// Selected whole units across all projects, oldest exact last-use first.
    pub selected: Vec<PlannedCandidate>,
    /// Every non-selected candidate id, once, sorted by project and id; no id
    /// appears in both `selected` and `skipped` for one project.
    pub skipped: Vec<SkippedCandidate>,
    /// Bounded global counters.
    pub totals: PlanTotals,
}

/// Plan candidates under the approved ordered policy.
///
/// The function is pure and deterministic: the same `config` and `input`
/// produce the same `Plan`. It never touches the filesystem.
#[must_use]
pub fn plan(config: &PolicyConfig, input: PlanInput<'_>) -> Plan {
    let pressure_assessment = assess_pressure(input.space, config.pressure_free_percent);

    let mut states: BTreeMap<ProjectId, PreparedProject<'_>> = BTreeMap::new();
    for (&project_id, &project_input) in input.projects {
        states.insert(
            project_id,
            prepare_project(project_id, project_input, config),
        );
    }

    let mut selected: Vec<PlannedCandidate> = Vec::new();

    // Pass 1: per-project age floors. A unit at or above its configured floor
    // is planned regardless of any ceiling.
    for state in states.values_mut() {
        for index in 0..state.prepared.len() {
            let prepared = state.prepared[index];
            if !prepared.age_ok {
                continue;
            }
            push_selection(
                &mut selected,
                state,
                &prepared,
                prepared.floor_days,
                SelectionCause::AgePacing,
            );
        }
    }

    // Pass 2: each project's own `2x` one-day maximum ceiling. Separate from
    // the one aggregate cap below.
    for state in states.values_mut() {
        let Some(current) = state.current_project_bytes else {
            state.project_target_bytes = 0;
            continue;
        };
        let Some(ceiling) = state.budget.effective_bytes() else {
            state.project_target_bytes = 0;
            continue;
        };
        let mut remaining_target = current
            .saturating_sub(state.selected_physical_bytes)
            .saturating_sub(ceiling);
        state.project_target_bytes = remaining_target;
        if remaining_target == 0 {
            continue;
        }
        for index in 0..state.prepared.len() {
            if remaining_target == 0 {
                break;
            }
            let prepared = state.prepared[index];
            if state.selected_ids.contains(&prepared.candidate.id) {
                continue;
            }
            let bytes = push_selection(
                &mut selected,
                state,
                &prepared,
                0,
                SelectionCause::ProjectBudget,
            );
            remaining_target = remaining_target.saturating_sub(bytes);
        }
    }

    // Exact aggregate state after age + project passes. A missing total keeps
    // the aggregate unknown; known projects are never summed as if complete.
    let aggregate_before = sum_project_remaining(&states);
    let missing_project_ids: Vec<ProjectId> = states
        .values()
        .filter(|state| state.current_project_bytes.is_none())
        .map(|state| state.id)
        .collect();
    let aggregate_cap = config.aggregate_budget_bytes;

    let aggregate_excess = match (aggregate_cap, aggregate_before) {
        (Some(cap), Some(before)) => before.saturating_sub(cap),
        _ => 0,
    };
    let total_selected_physical = total_selected_physical(&states);
    let pressure_remaining = match pressure_assessment {
        PressureAssessment::Under {
            shortfall_bytes, ..
        } => shortfall_bytes.saturating_sub(total_selected_physical),
        PressureAssessment::Unknown | PressureAssessment::Normal { .. } => 0,
    };
    let global_target_bytes = aggregate_excess.max(pressure_remaining);
    let initial_global_cause = if global_target_bytes == 0 {
        None
    } else if aggregate_excess >= pressure_remaining && aggregate_excess > 0 {
        Some(SelectionCause::AggregateBudget)
    } else {
        Some(SelectionCause::PressureShortfall)
    };

    // Global order: exact idle seconds first, then exact project identity,
    // then candidate id. This applies only after age and project passes.
    let mut global_order: Vec<(u64, ProjectId, CandidateId)> = states
        .values()
        .flat_map(|state| {
            state
                .prepared
                .iter()
                .map(|prepared| (prepared.age.idle_seconds, state.id, prepared.candidate.id))
        })
        .collect();
    global_order.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });

    let mut aggregate_after = aggregate_before;
    let mut pressure_after = pressure_remaining;
    let mut remaining_global_target = global_target_bytes;
    let mut last_global_cause = initial_global_cause;
    if remaining_global_target > 0 {
        for (_, project_id, candidate_id) in global_order {
            if remaining_global_target == 0 {
                break;
            }
            let Some(state) = states.get_mut(&project_id) else {
                continue;
            };
            if state.selected_ids.contains(&candidate_id) {
                continue;
            }
            let Some(&index) = state.prepared_by_id.get(&candidate_id) else {
                continue;
            };
            let prepared = state.prepared[index];
            let bytes = prepared.candidate.verified_physical_bytes;
            let aggregate_excess_now = match (aggregate_cap, aggregate_after) {
                (Some(cap), Some(after)) => after.saturating_sub(cap),
                _ => 0,
            };
            let cause = if aggregate_excess_now >= pressure_after && aggregate_excess_now > 0 {
                SelectionCause::AggregateBudget
            } else {
                SelectionCause::PressureShortfall
            };
            last_global_cause = Some(cause);
            push_selection(&mut selected, state, &prepared, 0, cause);
            if let Some(after) = aggregate_after {
                aggregate_after = Some(after.saturating_sub(bytes));
            }
            pressure_after = pressure_after.saturating_sub(bytes);
            let aggregate_excess_now = match (aggregate_cap, aggregate_after) {
                (Some(cap), Some(after)) => after.saturating_sub(cap),
                _ => 0,
            };
            remaining_global_target = aggregate_excess_now.max(pressure_after);
        }
    }

    let final_aggregate_excess = match (aggregate_cap, aggregate_after) {
        (Some(cap), Some(after)) => after.saturating_sub(cap),
        _ => 0,
    };
    let final_global_target = final_aggregate_excess.max(pressure_after);
    let final_global_cause = if final_global_target == 0 {
        None
    } else if final_aggregate_excess >= pressure_after && final_aggregate_excess > 0 {
        Some(SelectionCause::AggregateBudget)
    } else {
        Some(SelectionCause::PressureShortfall)
    };

    // Final reasons for safe units that no pass needed. Containment reasons are
    // upgraded to coverage only when the top-most container was actually
    // selected; protected children keep their own refusal.
    for state in states.values_mut() {
        for index in 0..state.prepared.len() {
            let prepared = state.prepared[index];
            if state.selected_ids.contains(&prepared.candidate.id) {
                continue;
            }
            let reason = if final_global_target > 0 {
                match final_global_cause {
                    Some(SelectionCause::AggregateBudget) => SkipReason::AggregateBudgetSatisfied,
                    Some(SelectionCause::PressureShortfall) => SkipReason::PressureSatisfied,
                    _ => SkipReason::NotIdleEnough {
                        required_days: prepared.floor_days,
                        actual_seconds: prepared.age.idle_seconds,
                    },
                }
            } else if global_target_bytes > 0 {
                match last_global_cause {
                    Some(SelectionCause::AggregateBudget) => SkipReason::AggregateBudgetSatisfied,
                    Some(SelectionCause::PressureShortfall) => SkipReason::PressureSatisfied,
                    _ => SkipReason::NotIdleEnough {
                        required_days: prepared.floor_days,
                        actual_seconds: prepared.age.idle_seconds,
                    },
                }
            } else if state.project_target_bytes > 0 {
                SkipReason::ProjectBudgetSatisfied
            } else {
                SkipReason::NotIdleEnough {
                    required_days: prepared.floor_days,
                    actual_seconds: prepared.age.idle_seconds,
                }
            };
            state.skipped.push(SkippedCandidate {
                project: state.id,
                id: prepared.candidate.id,
                age: Some(prepared.age),
                reason,
            });
        }
        for skipped in &mut state.skipped {
            if let SkipReason::PartOfWholeUnitNotSelected(unit) = skipped.reason
                && state.selected_ids.contains(&unit)
            {
                skipped.reason = SkipReason::CoveredByWholeUnit(unit);
            }
        }
        state.skipped.sort_by_key(|candidate| candidate.id);
    }

    selected.sort_by(|left, right| {
        right
            .age
            .idle_seconds
            .cmp(&left.age.idle_seconds)
            .then_with(|| left.project.cmp(&right.project))
            .then_with(|| left.id.cmp(&right.id))
    });

    let mut skipped: Vec<SkippedCandidate> = Vec::new();
    for state in states.values() {
        skipped.extend(state.skipped.iter().copied());
    }
    skipped.sort_by_key(|candidate| (candidate.project, candidate.id));

    let mut selected_logical_bytes = 0_u64;
    let mut verified_physical_reclaim_bytes = 0_u64;
    for candidate in &selected {
        selected_logical_bytes = selected_logical_bytes.saturating_add(candidate.logical_bytes);
        verified_physical_reclaim_bytes =
            verified_physical_reclaim_bytes.saturating_add(candidate.verified_physical_bytes);
    }

    let pressure = match pressure_assessment {
        PressureAssessment::Unknown => Pressure::Unknown,
        PressureAssessment::Normal { free_percent } => Pressure::Normal { free_percent },
        PressureAssessment::Under {
            free_percent,
            reserved_free_bytes,
            shortfall_bytes,
        } => Pressure::Under {
            free_percent,
            reserved_free_bytes,
            shortfall_bytes,
            unmet_shortfall_bytes: shortfall_bytes.saturating_sub(verified_physical_reclaim_bytes),
        },
    };

    let aggregate = match aggregate_cap {
        None => AggregateBudget::Disabled,
        Some(cap_bytes) => match (aggregate_before, aggregate_after) {
            (Some(before_bytes), Some(after_bytes)) => AggregateBudget::Known {
                cap_bytes,
                before_bytes,
                after_bytes,
                excess_bytes: before_bytes.saturating_sub(cap_bytes),
                unmet_bytes: after_bytes.saturating_sub(cap_bytes),
            },
            _ => AggregateBudget::UnknownProjectTotals {
                cap_bytes,
                missing_project_ids,
            },
        },
    };

    let projects = states
        .values()
        .map(|state| ProjectSummary {
            id: state.id,
            budget: state.budget,
            current_project_bytes: state.current_project_bytes,
            remaining_project_bytes: state
                .current_project_bytes
                .map(|current| current.saturating_sub(state.selected_physical_bytes)),
            project_target_bytes: state.project_target_bytes,
            selected_count: u64::try_from(state.selected_ids.len()).unwrap_or(u64::MAX),
            selected_logical_bytes: state.selected_logical_bytes,
            verified_physical_reclaim_bytes: state.selected_physical_bytes,
        })
        .collect();

    let eligible_count: u64 = states
        .values()
        .map(|state| u64::try_from(state.prepared.len()).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add);

    Plan {
        projects,
        aggregate,
        pressure,
        global_target_bytes,
        selected,
        skipped,
        totals: PlanTotals {
            selected_count: u64::try_from(
                states
                    .values()
                    .map(|state| state.selected_ids.len())
                    .sum::<usize>(),
            )
            .unwrap_or(u64::MAX),
            eligible_count,
            selected_logical_bytes,
            verified_physical_reclaim_bytes,
        },
    }
}

/// A structurally valid root candidate that passed every non-age guard.
#[derive(Debug, Clone, Copy)]
struct Prepared<'a> {
    candidate: &'a Candidate,
    age: AgeEvidence,
    floor_days: u64,
    age_ok: bool,
    reason: SelectionReason,
}

struct PreparedProject<'a> {
    id: ProjectId,
    budget: Budget,
    current_project_bytes: Option<u64>,
    prepared: Vec<Prepared<'a>>,
    prepared_by_id: BTreeMap<CandidateId, usize>,
    skipped: Vec<SkippedCandidate>,
    selected_ids: BTreeSet<CandidateId>,
    selected_physical_bytes: u64,
    selected_logical_bytes: u64,
    project_target_bytes: u64,
}

fn prepare_project<'a>(
    id: ProjectId,
    input: ProjectInput<'a>,
    config: &PolicyConfig,
) -> PreparedProject<'a> {
    let mut counts: BTreeMap<CandidateId, usize> = BTreeMap::new();
    for candidate in input.candidates {
        let count = counts.entry(candidate.id).or_insert(0);
        *count = count.saturating_add(1);
    }
    let duplicate_ids: BTreeSet<CandidateId> = counts
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(id, _)| *id)
        .collect();

    let mut skipped = Vec::new();
    let mut unique = Vec::new();
    let mut reported_duplicates = BTreeSet::new();
    for candidate in input.candidates {
        if duplicate_ids.contains(&candidate.id) {
            if reported_duplicates.insert(candidate.id) {
                skipped.push(SkippedCandidate {
                    project: id,
                    id: candidate.id,
                    age: candidate.age,
                    reason: SkipReason::DuplicateCandidateId,
                });
            }
        } else {
            unique.push(candidate);
        }
    }

    let by_id: BTreeMap<CandidateId, &Candidate> = unique
        .iter()
        .map(|candidate| (candidate.id, *candidate))
        .collect();
    let parents: BTreeMap<CandidateId, CandidateId> = unique
        .iter()
        .filter_map(|candidate| candidate.contained_in.map(|parent| (candidate.id, parent)))
        .collect();
    let mut children: BTreeMap<CandidateId, Vec<CandidateId>> = BTreeMap::new();
    for candidate in input.candidates {
        if let Some(parent) = candidate.contained_in {
            children.entry(parent).or_default().push(candidate.id);
        }
    }

    let mut prepared = Vec::new();
    for candidate in unique {
        match root_ancestor(candidate.id, &by_id, &parents) {
            Err(ContainmentError::Unknown(parent)) => skipped.push(SkippedCandidate {
                project: id,
                id: candidate.id,
                age: candidate.age,
                reason: SkipReason::UnknownContainer(parent),
            }),
            Err(ContainmentError::Cycle) => skipped.push(SkippedCandidate {
                project: id,
                id: candidate.id,
                age: candidate.age,
                reason: SkipReason::CyclicContainment,
            }),
            Ok(root) => {
                // Report the candidate's own refusal before containment, so a
                // protected or malformed child is never hidden as "part of".
                if let Some(reason) = candidate_block_reason(candidate, config) {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: candidate.age,
                        reason,
                    });
                    continue;
                }
                if let Some(unit) = root {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: candidate.age,
                        reason: SkipReason::PartOfWholeUnitNotSelected(unit),
                    });
                    continue;
                }
                // A root is selectable only when every deep descendant is
                // known, valid, proven removable, and not retained.
                if let Some(blocker) = first_blocked_descendant(
                    candidate.id,
                    &by_id,
                    &children,
                    &duplicate_ids,
                    &parents,
                    config,
                ) {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: candidate.age,
                        reason: SkipReason::ContainerHasBlockedDescendant(blocker),
                    });
                    continue;
                }
                let Some(age) = candidate.age else {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: None,
                        reason: SkipReason::MissingAgeEvidence,
                    });
                    continue;
                };
                if candidate.verified_physical_bytes == 0 {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: Some(age),
                        reason: SkipReason::NoVerifiedPhysicalBytes,
                    });
                    continue;
                }
                let Some(floor_days) = configured_idle_days(config, candidate.slot) else {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: Some(age),
                        reason: SkipReason::WorktreeWholeTargetExternallyGated,
                    });
                    continue;
                };
                let Some(reason) = selection_reason(candidate.slot) else {
                    skipped.push(SkippedCandidate {
                        project: id,
                        id: candidate.id,
                        age: Some(age),
                        reason: SkipReason::WorktreeWholeTargetExternallyGated,
                    });
                    continue;
                };
                prepared.push(Prepared {
                    candidate,
                    age,
                    floor_days,
                    age_ok: age.meets_days(floor_days),
                    reason,
                });
            }
        }
    }

    prepared.sort_by(|left, right| {
        right
            .age
            .idle_seconds
            .cmp(&left.age.idle_seconds)
            .then_with(|| left.candidate.id.cmp(&right.candidate.id))
    });
    let prepared_by_id = prepared
        .iter()
        .enumerate()
        .map(|(index, prepared)| (prepared.candidate.id, index))
        .collect();

    PreparedProject {
        id,
        budget: derive_budget(input.one_day_successful_build_bytes),
        current_project_bytes: input.current_project_bytes,
        prepared,
        prepared_by_id,
        skipped,
        selected_ids: BTreeSet::new(),
        selected_physical_bytes: 0,
        selected_logical_bytes: 0,
        project_target_bytes: 0,
    }
}

fn push_selection(
    selected: &mut Vec<PlannedCandidate>,
    state: &mut PreparedProject<'_>,
    prepared: &Prepared<'_>,
    required_idle_days: u64,
    cause: SelectionCause,
) -> u64 {
    state.selected_ids.insert(prepared.candidate.id);
    state.selected_physical_bytes = state
        .selected_physical_bytes
        .saturating_add(prepared.candidate.verified_physical_bytes);
    state.selected_logical_bytes = state
        .selected_logical_bytes
        .saturating_add(prepared.candidate.logical_bytes);
    selected.push(PlannedCandidate {
        project: state.id,
        id: prepared.candidate.id,
        slot: prepared.candidate.slot,
        age: prepared.age,
        required_idle_days,
        logical_bytes: prepared.candidate.logical_bytes,
        verified_physical_bytes: prepared.candidate.verified_physical_bytes,
        reason: prepared.reason,
        cause,
    });
    prepared.candidate.verified_physical_bytes
}

fn total_selected_physical(states: &BTreeMap<ProjectId, PreparedProject<'_>>) -> u64 {
    states
        .values()
        .map(|state| state.selected_physical_bytes)
        .fold(0, u64::saturating_add)
}

fn sum_project_remaining(states: &BTreeMap<ProjectId, PreparedProject<'_>>) -> Option<u64> {
    let mut total = 0_u64;
    for state in states.values() {
        let current = state.current_project_bytes?;
        total = total.saturating_add(current.saturating_sub(state.selected_physical_bytes));
    }
    Some(total)
}

/// First blocking descendant, including deep descendants. Bounded by the
/// project's candidate count.
fn first_blocked_descendant(
    root: CandidateId,
    by_id: &BTreeMap<CandidateId, &Candidate>,
    children: &BTreeMap<CandidateId, Vec<CandidateId>>,
    duplicate_ids: &BTreeSet<CandidateId>,
    parents: &BTreeMap<CandidateId, CandidateId>,
    config: &PolicyConfig,
) -> Option<CandidateId> {
    let mut stack = children.get(&root).cloned().unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut first_blocked = None;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if duplicate_ids.contains(&id) {
            first_blocked = Some(previous_min(first_blocked, id));
            continue;
        }
        let Some(candidate) = by_id.get(&id).copied() else {
            first_blocked = Some(previous_min(first_blocked, id));
            continue;
        };
        if root_ancestor(id, by_id, parents).is_err()
            || candidate_block_reason(candidate, config).is_some()
            || candidate.age.is_none()
        {
            first_blocked = Some(previous_min(first_blocked, id));
            continue;
        }
        if let Some(grandchildren) = children.get(&id) {
            stack.extend(grandchildren.iter().copied());
        }
    }
    first_blocked
}

fn previous_min(current: Option<CandidateId>, candidate: CandidateId) -> CandidateId {
    current.map_or(candidate, |value| value.min(candidate))
}

/// Hard refusal for a candidate itself or a contained descendant. Missing
/// age for non-worktree candidates is checked separately by callers.
fn candidate_block_reason(candidate: &Candidate, config: &PolicyConfig) -> Option<SkipReason> {
    if candidate.retained {
        return Some(SkipReason::Retained);
    }
    if !candidate.contained_members_known {
        return Some(SkipReason::ContainerMembershipUnknown);
    }
    if let Some(reason) = readiness_refusal(candidate.slot) {
        return Some(reason);
    }
    if matches!(candidate.slot, Slot::WorktreeCacheContents(_)) {
        let Some(age) = candidate.age else {
            return Some(SkipReason::WorktreeAgeNotTrusted);
        };
        if age.basis != AgeBasis::TrustedLastUse {
            return Some(SkipReason::WorktreeAgeNotTrusted);
        }
        // Worktree cache proof includes the full recent-unused floor. No
        // budget or pressure target may override it.
        if !age.meets_days(config.worktree_cache_idle_days) {
            return Some(SkipReason::NotIdleEnough {
                required_days: config.worktree_cache_idle_days,
                actual_seconds: age.idle_seconds,
            });
        }
    }
    None
}

fn readiness_refusal(slot: Slot) -> Option<SkipReason> {
    match slot {
        Slot::Incremental { complete: false } => Some(SkipReason::IncrementalIncomplete),
        Slot::Incremental { complete: true } => None,
        Slot::Superseded(proof)
            if !(proof.strictly_newer_retained_successful
                && proof.same_package_target_profile_platform
                && proof.no_retaining_edges_or_aliases) =>
        {
            Some(SkipReason::SupersededProofIncomplete)
        }
        Slot::Superseded(_) => None,
        Slot::WorktreeCacheContents(proof)
            if !(proof.verified_cache_contents && proof.excludes_workspace_and_lock_roots) =>
        {
            Some(SkipReason::WorktreeCacheUnverified)
        }
        Slot::WorktreeCacheContents(_) => None,
        Slot::WorktreeWholeTarget => Some(SkipReason::WorktreeWholeTargetExternallyGated),
    }
}

fn configured_idle_days(config: &PolicyConfig, slot: Slot) -> Option<u64> {
    match slot {
        Slot::Incremental { .. } => Some(config.incremental_idle_days),
        Slot::Superseded(_) => Some(config.superseded_idle_days),
        Slot::WorktreeCacheContents(_) => Some(config.worktree_cache_idle_days),
        Slot::WorktreeWholeTarget => None,
    }
}

fn selection_reason(slot: Slot) -> Option<SelectionReason> {
    match slot {
        Slot::Incremental { .. } => Some(SelectionReason::IncrementalIdle),
        Slot::Superseded(_) => Some(SelectionReason::SupersededUnit),
        Slot::WorktreeCacheContents(_) => Some(SelectionReason::WorktreeCacheContents),
        Slot::WorktreeWholeTarget => None,
    }
}

fn derive_budget(observations: &[u64]) -> Budget {
    match observations.iter().copied().max() {
        Some(observed_max_bytes) => Budget::Known {
            observed_max_bytes,
            ceiling_bytes: observed_max_bytes.saturating_mul(2),
        },
        None => Budget::MissingHistory,
    }
}

enum ContainmentError {
    Unknown(CandidateId),
    Cycle,
}

/// Return the top-most container, refusing unknown ids and cycles. A `None`
/// root means the candidate is not contained.
fn root_ancestor(
    id: CandidateId,
    by_id: &BTreeMap<CandidateId, &Candidate>,
    parents: &BTreeMap<CandidateId, CandidateId>,
) -> Result<Option<CandidateId>, ContainmentError> {
    let mut seen = BTreeSet::new();
    seen.insert(id);
    let mut current = id;
    let mut root = None;
    while let Some(parent) = parents.get(&current).copied() {
        if !seen.insert(parent) {
            return Err(ContainmentError::Cycle);
        }
        if !by_id.contains_key(&parent) {
            return Err(ContainmentError::Unknown(parent));
        }
        root = Some(parent);
        current = parent;
        if seen.len() > by_id.len() {
            return Err(ContainmentError::Cycle);
        }
    }
    Ok(root)
}

enum PressureAssessment {
    Unknown,
    Normal {
        free_percent: u8,
    },
    Under {
        free_percent: u8,
        reserved_free_bytes: u64,
        shortfall_bytes: u64,
    },
}

fn assess_pressure(space: Option<PhysicalSpace>, threshold_percent: u8) -> PressureAssessment {
    let Some(space) = space else {
        return PressureAssessment::Unknown;
    };
    if space.total_bytes == 0 {
        return PressureAssessment::Unknown;
    }
    let free_bytes = space.free_bytes.min(space.total_bytes);
    let free_percent = percentage(free_bytes, space.total_bytes);
    let reserved_free_bytes = percentage_bytes(space.total_bytes, threshold_percent);
    let shortfall_bytes = reserved_free_bytes.saturating_sub(free_bytes);
    if threshold_percent > 0 && free_percent < threshold_percent {
        PressureAssessment::Under {
            free_percent,
            reserved_free_bytes,
            shortfall_bytes,
        }
    } else {
        PressureAssessment::Normal { free_percent }
    }
}

/// Whole free percentage, clamped to `0..=100`. The caller must pass a non-zero
/// total.
fn percentage(part: u64, total: u64) -> u8 {
    let percent = (u128::from(part) * 100) / u128::from(total);
    u8::try_from(percent.min(100)).unwrap_or(100)
}

/// `total × percent / 100`, clamped to `total`, without overflowing `u64`.
fn percentage_bytes(total: u64, percent: u8) -> u64 {
    let bytes = (u128::from(total) * u128::from(percent)) / 100;
    let bytes = bytes.min(u128::from(total));
    u64::try_from(bytes).unwrap_or(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn age_days(days: u64) -> Option<AgeEvidence> {
        Some(AgeEvidence::days(days, AgeBasis::TrustedLastUse))
    }

    fn age_seconds(seconds: u64) -> Option<AgeEvidence> {
        Some(AgeEvidence::seconds(seconds, AgeBasis::TrustedLastUse))
    }

    fn candidate(id: u64, slot: Slot, age: Option<AgeEvidence>, bytes: u64) -> Candidate {
        Candidate {
            id: CandidateId(id),
            slot,
            logical_bytes: bytes,
            verified_physical_bytes: bytes,
            contained_in: None,
            age,
            retained: false,
            contained_members_known: true,
        }
    }

    fn incremental(id: u64, days: u64, bytes: u64) -> Candidate {
        candidate(
            id,
            Slot::Incremental { complete: true },
            age_days(days),
            bytes,
        )
    }

    fn incremental_seconds(id: u64, seconds: u64, bytes: u64) -> Candidate {
        candidate(
            id,
            Slot::Incremental { complete: true },
            age_seconds(seconds),
            bytes,
        )
    }

    fn incremental_estimate(id: u64, days: u64, bytes: u64) -> Candidate {
        Candidate {
            age: Some(AgeEvidence::days(days, AgeBasis::OutputWriteAgeEstimate)),
            ..incremental(id, days, bytes)
        }
    }

    fn superseded(id: u64, days: u64, bytes: u64, proof: SupersededProof) -> Candidate {
        candidate(id, Slot::Superseded(proof), age_days(days), bytes)
    }

    fn worktree_contents(id: u64, days: u64, bytes: u64, proof: WorktreeCacheProof) -> Candidate {
        candidate(
            id,
            Slot::WorktreeCacheContents(proof),
            age_days(days),
            bytes,
        )
    }

    fn worktree_estimate(id: u64, days: u64, bytes: u64) -> Candidate {
        Candidate {
            age: Some(AgeEvidence::days(days, AgeBasis::OutputWriteAgeEstimate)),
            ..worktree_contents(id, days, bytes, full_worktree_proof())
        }
    }

    fn child(mut candidate: Candidate, parent: u64) -> Candidate {
        candidate.contained_in = Some(CandidateId(parent));
        candidate
    }

    fn full_superseded_proof() -> SupersededProof {
        SupersededProof {
            strictly_newer_retained_successful: true,
            same_package_target_profile_platform: true,
            no_retaining_edges_or_aliases: true,
        }
    }

    fn full_worktree_proof() -> WorktreeCacheProof {
        WorktreeCacheProof {
            verified_cache_contents: true,
            excludes_workspace_and_lock_roots: true,
        }
    }

    fn plan_one(
        config: &PolicyConfig,
        candidates: &[Candidate],
        history: &[u64],
        current: Option<u64>,
        space: Option<PhysicalSpace>,
    ) -> Plan {
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates,
                one_day_successful_build_bytes: history,
                current_project_bytes: current,
            },
        );
        plan(
            config,
            PlanInput {
                projects: &projects,
                space,
            },
        )
    }

    fn selected_keys(plan: &Plan) -> Vec<(u64, u64)> {
        plan.selected
            .iter()
            .map(|candidate| (candidate.project.0, candidate.id.0))
            .collect()
    }

    fn skipped_reason(plan: &Plan, project: u64, id: u64) -> SkipReason {
        plan.skipped
            .iter()
            .find(|candidate| {
                candidate.project == ProjectId(project) && candidate.id == CandidateId(id)
            })
            .unwrap_or_else(|| panic!("project {project} candidate {id} missing from skipped list"))
            .reason
    }

    fn project_summary(plan: &Plan, project: u64) -> ProjectSummary {
        *plan
            .projects
            .iter()
            .find(|summary| summary.id == ProjectId(project))
            .unwrap_or_else(|| panic!("project {project} missing"))
    }

    fn age_cause() -> SelectionCause {
        SelectionCause::AgePacing
    }

    fn pressure_cause() -> SelectionCause {
        SelectionCause::PressureShortfall
    }

    fn normal_space() -> Option<PhysicalSpace> {
        Some(PhysicalSpace {
            free_bytes: 500,
            total_bytes: 1_000,
        })
    }

    #[test]
    fn defaults_match_the_approved_policy() {
        let config = PolicyConfig::default();
        assert_eq!(DEFAULT_INCREMENTAL_IDLE_DAYS, 1);
        assert_eq!(DEFAULT_SUPERSEDED_IDLE_DAYS, 1);
        assert_eq!(DEFAULT_WORKTREE_CACHE_IDLE_DAYS, 7);
        assert_eq!(DEFAULT_PRESSURE_FREE_PERCENT, 5);
        assert_eq!(config.incremental_idle_days, 1);
        assert_eq!(config.superseded_idle_days, 1);
        assert_eq!(config.worktree_cache_idle_days, 7);
        assert_eq!(config.pressure_free_percent, 5);
        assert_eq!(config.aggregate_budget_bytes, None);
    }

    #[test]
    fn incremental_requires_one_exact_day() {
        let config = PolicyConfig::default();
        let candidates = vec![
            incremental_seconds(1, 23 * 60 * 60, 10),
            incremental_seconds(2, 24 * 60 * 60, 20),
            Candidate {
                slot: Slot::Incremental { complete: false },
                ..incremental(3, 30, 30)
            },
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert_eq!(selected_keys(&plan), vec![(1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::NotIdleEnough {
                required_days: 1,
                actual_seconds: 23 * 60 * 60,
            }
        );
        assert_eq!(
            skipped_reason(&plan, 1, 3),
            SkipReason::IncrementalIncomplete
        );
    }

    #[test]
    fn zero_idle_thresholds_are_honored() {
        let config = PolicyConfig {
            incremental_idle_days: 0,
            superseded_idle_days: 0,
            worktree_cache_idle_days: 0,
            pressure_free_percent: 0,
            aggregate_budget_bytes: None,
        };
        let candidates = vec![
            incremental(1, 0, 10),
            superseded(2, 0, 20, full_superseded_proof()),
            worktree_contents(3, 0, 30, full_worktree_proof()),
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(500), normal_space());
        assert_eq!(selected_keys(&plan), vec![(1, 1), (1, 2), (1, 3)]);
        assert_eq!(plan.pressure, Pressure::Normal { free_percent: 50 });
        assert_eq!(
            project_summary(&plan, 1).verified_physical_reclaim_bytes,
            60
        );
    }

    #[test]
    fn superseded_requires_every_proof_flag() {
        let config = PolicyConfig::default();
        let candidates = vec![
            superseded(1, 2, 10, full_superseded_proof()),
            superseded(
                2,
                30,
                20,
                SupersededProof {
                    strictly_newer_retained_successful: false,
                    ..full_superseded_proof()
                },
            ),
            superseded(
                3,
                30,
                30,
                SupersededProof {
                    same_package_target_profile_platform: false,
                    ..full_superseded_proof()
                },
            ),
            superseded(
                4,
                30,
                40,
                SupersededProof {
                    no_retaining_edges_or_aliases: false,
                    ..full_superseded_proof()
                },
            ),
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
        for id in 2..=4 {
            assert_eq!(
                skipped_reason(&plan, 1, id),
                SkipReason::SupersededProofIncomplete
            );
        }
    }

    #[test]
    fn worktree_cache_contents_require_seven_days_and_both_proof_flags() {
        let config = PolicyConfig::default();
        let candidates = vec![
            worktree_contents(1, 6, 10, full_worktree_proof()),
            worktree_contents(2, 7, 20, full_worktree_proof()),
            worktree_contents(
                3,
                30,
                30,
                WorktreeCacheProof {
                    verified_cache_contents: false,
                    ..full_worktree_proof()
                },
            ),
            worktree_contents(
                4,
                30,
                40,
                WorktreeCacheProof {
                    verified_cache_contents: true,
                    excludes_workspace_and_lock_roots: false,
                },
            ),
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert_eq!(selected_keys(&plan), vec![(1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::NotIdleEnough {
                required_days: 7,
                actual_seconds: 6 * SECONDS_PER_DAY,
            }
        );
        assert_eq!(
            skipped_reason(&plan, 1, 3),
            SkipReason::WorktreeCacheUnverified
        );
        assert_eq!(
            skipped_reason(&plan, 1, 4),
            SkipReason::WorktreeCacheUnverified
        );
    }

    #[test]
    fn whole_worktree_targets_are_always_externally_gated() {
        let config = PolicyConfig::default();
        let candidates = vec![candidate(
            1,
            Slot::WorktreeWholeTarget,
            age_days(3_650),
            1_000,
        )];
        let plan = plan_one(&config, &candidates, &[100], Some(2_000), normal_space());
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::WorktreeWholeTargetExternallyGated
        );
    }

    #[test]
    fn one_day_max_scans_all_observations_without_a_count_cap() {
        // The maximum is the first (oldest) observation. A newest-64-only
        // scan would wrongly settle on 1 byte.
        let mut history = vec![1_000_u64];
        history.extend(std::iter::repeat_n(1_u64, 99));
        let candidates = vec![incremental(1, 30, 10)];
        let plan = plan_one(
            &PolicyConfig::default(),
            &candidates,
            &history,
            Some(400),
            None,
        );
        assert_eq!(
            project_summary(&plan, 1).budget,
            Budget::Known {
                observed_max_bytes: 1_000,
                ceiling_bytes: 2_000,
            }
        );
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
    }

    #[test]
    fn per_project_two_x_is_separate_from_the_aggregate_cap() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(100),
            ..PolicyConfig::default()
        };
        let candidates = vec![incremental(1, 0, 80)];
        let plan = plan_one(&config, &candidates, &[100], Some(300), normal_space());
        // The project's own ceiling is 2 x 100 = 200, not the 100 aggregate cap.
        assert_eq!(
            project_summary(&plan, 1).budget,
            Budget::Known {
                observed_max_bytes: 100,
                ceiling_bytes: 200,
            }
        );
        assert_eq!(project_summary(&plan, 1).project_target_bytes, 100);
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
    }

    #[test]
    fn aggregate_cap_is_one_global_ceiling_across_two_fitting_projects() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(100),
            ..PolicyConfig::default()
        };
        let a_candidates = vec![incremental(10, 0, 80)];
        let b_candidates = vec![incremental(20, 0, 80)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(80),
            },
        );
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(80),
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: normal_space(),
            },
        );
        // Each project fits its own 200-byte ceiling, but 80 + 80 exceeds the
        // single 100-byte aggregate cap; one whole 80-byte unit must go.
        assert_eq!(
            project_summary(&plan, 1).budget.effective_bytes(),
            Some(200)
        );
        assert_eq!(
            project_summary(&plan, 2).budget.effective_bytes(),
            Some(200)
        );
        assert_eq!(
            plan.aggregate,
            AggregateBudget::Known {
                cap_bytes: 100,
                before_bytes: 160,
                after_bytes: 80,
                excess_bytes: 60,
                unmet_bytes: 0,
            }
        );
        assert_eq!(selected_keys(&plan), vec![(1, 10)]);
        assert_eq!(
            skipped_reason(&plan, 2, 20),
            SkipReason::AggregateBudgetSatisfied
        );
    }

    #[test]
    fn aggregate_cap_is_independent_of_missing_one_day_history() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(100),
            ..PolicyConfig::default()
        };
        let a_candidates = vec![incremental_seconds(10, 2 * 60 * 60, 80)];
        let b_candidates = vec![incremental_seconds(20, 60 * 60, 80)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[],
                current_project_bytes: Some(80),
            },
        );
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[],
                current_project_bytes: Some(80),
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: normal_space(),
            },
        );
        // No project can size its `2x` ceiling, yet the one aggregate cap still
        // applies to the measured 160 bytes; the globally oldest unit goes.
        assert_eq!(project_summary(&plan, 1).budget, Budget::MissingHistory);
        assert_eq!(project_summary(&plan, 2).budget, Budget::MissingHistory);
        assert_eq!(
            plan.aggregate,
            AggregateBudget::Known {
                cap_bytes: 100,
                before_bytes: 160,
                after_bytes: 80,
                excess_bytes: 60,
                unmet_bytes: 0,
            }
        );
        assert_eq!(selected_keys(&plan), vec![(1, 10)]);
    }

    #[test]
    fn aggregate_does_not_assume_a_missing_project_total() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(100),
            ..PolicyConfig::default()
        };
        let a_candidates = vec![incremental(10, 0, 80)];
        let b_candidates = vec![incremental(20, 0, 80)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(80),
            },
        );
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: None,
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: normal_space(),
            },
        );
        assert_eq!(
            plan.aggregate,
            AggregateBudget::UnknownProjectTotals {
                cap_bytes: 100,
                missing_project_ids: vec![ProjectId(2)],
            }
        );
        assert!(plan.selected.is_empty());
        assert_eq!(project_summary(&plan, 2).remaining_project_bytes, None);
    }

    #[test]
    fn aggregate_credits_a_group_physical_byte_once() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(100),
            ..PolicyConfig::default()
        };
        let parent = incremental(1, 0, 100);
        let child = child(incremental(2, 30, 40), 1);
        let a_candidates = vec![parent, child];
        let b_candidates = vec![incremental(10, 0, 100)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(100),
            },
        );
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(100),
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: normal_space(),
            },
        );
        // The container's 100 bytes include the child's 40 and are credited
        // once. The global oldest unit (project 1, id 1) is selected.
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
        assert_eq!(plan.totals.verified_physical_reclaim_bytes, 100);
        assert_eq!(
            match plan.aggregate {
                AggregateBudget::Known { after_bytes, .. } => Some(after_bytes),
                _ => None,
            },
            Some(100)
        );
        assert_eq!(
            skipped_reason(&plan, 1, 2),
            SkipReason::CoveredByWholeUnit(CandidateId(1))
        );
    }

    #[test]
    fn missing_history_disables_the_project_ceiling_but_not_age_cleanup() {
        let config = PolicyConfig::default();
        let candidates = vec![incremental(1, 30, 10), incremental(2, 0, 20)];
        let plan = plan_one(&config, &candidates, &[], Some(1_000), normal_space());
        assert_eq!(project_summary(&plan, 1).budget, Budget::MissingHistory);
        assert_eq!(project_summary(&plan, 1).project_target_bytes, 0);
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
        assert_eq!(
            skipped_reason(&plan, 1, 2),
            SkipReason::NotIdleEnough {
                required_days: 1,
                actual_seconds: 0,
            }
        );
    }

    #[test]
    fn project_budget_uses_finer_last_use_than_whole_days() {
        let config = PolicyConfig::default();
        let candidates = vec![
            incremental_seconds(1, 60 * 60, 10),
            incremental_seconds(2, 23 * 60 * 60, 10),
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(210), normal_space());
        assert_eq!(project_summary(&plan, 1).project_target_bytes, 10);
        assert_eq!(selected_keys(&plan), vec![(1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::ProjectBudgetSatisfied
        );
    }

    #[test]
    fn exact_last_use_ties_order_by_exact_project_then_candidate() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(10),
            ..PolicyConfig::default()
        };
        let a_candidates = vec![incremental_seconds(9, 5 * 60 * 60, 10)];
        let b_candidates = vec![incremental_seconds(8, 5 * 60 * 60, 10)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(10),
            },
        );
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(10),
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: normal_space(),
            },
        );
        assert_eq!(selected_keys(&plan), vec![(1, 9)]);
    }

    #[test]
    fn budget_takes_whole_units_in_age_order_with_overshoot() {
        let config = PolicyConfig::default();
        let candidates = vec![
            incremental(1, 30, 80),
            incremental(2, 0, 70),
            incremental(3, 0, 20),
        ];
        let plan = plan_one(&config, &candidates, &[50], Some(200), normal_space());
        // Age pass takes id 1 (80). Project ceiling is 100, so after the age
        // pass the project is 200 - 80 = 120 bytes, an excess of 20. The
        // project pass takes the oldest remaining whole unit id 2 (70),
        // covering the excess without splitting.
        assert_eq!(project_summary(&plan, 1).project_target_bytes, 20);
        assert_eq!(selected_keys(&plan), vec![(1, 1), (1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 3),
            SkipReason::ProjectBudgetSatisfied
        );
        assert_eq!(project_summary(&plan, 1).remaining_project_bytes, Some(50));
    }

    #[test]
    fn logical_bytes_are_never_claimed_as_physical_frees() {
        let config = PolicyConfig::default();
        let candidates = vec![
            Candidate {
                logical_bytes: 10_000_000,
                verified_physical_bytes: 0,
                ..incremental(1, 90, 0)
            },
            incremental(2, 2, 25),
        ];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert_eq!(selected_keys(&plan), vec![(1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::NoVerifiedPhysicalBytes
        );
        assert_eq!(plan.totals.selected_logical_bytes, 25);
        assert_eq!(plan.totals.verified_physical_reclaim_bytes, 25);
    }

    #[test]
    fn pressure_starts_strictly_below_five_percent_and_can_be_disabled() {
        let config = PolicyConfig::default();
        let at_boundary = assess_pressure(
            Some(PhysicalSpace {
                free_bytes: 50,
                total_bytes: 1_000,
            }),
            config.pressure_free_percent,
        );
        assert!(matches!(
            at_boundary,
            PressureAssessment::Normal { free_percent: 5 }
        ));
        let below = assess_pressure(
            Some(PhysicalSpace {
                free_bytes: 49,
                total_bytes: 1_000,
            }),
            config.pressure_free_percent,
        );
        match below {
            PressureAssessment::Under {
                free_percent,
                reserved_free_bytes,
                shortfall_bytes,
            } => {
                assert_eq!(free_percent, 4);
                assert_eq!(reserved_free_bytes, 50);
                assert_eq!(shortfall_bytes, 1);
            }
            _ => panic!("expected pressure"),
        }

        let disabled = PolicyConfig {
            pressure_free_percent: 0,
            ..PolicyConfig::default()
        };
        assert!(matches!(
            assess_pressure(
                Some(PhysicalSpace {
                    free_bytes: 0,
                    total_bytes: 1_000,
                }),
                disabled.pressure_free_percent,
            ),
            PressureAssessment::Normal { free_percent: 0 }
        ));
    }

    #[test]
    fn unknown_or_zero_space_disables_pressure() {
        let config = PolicyConfig::default();
        let candidates = vec![incremental(1, 1, 10)];
        let no_sample = plan_one(&config, &candidates, &[100], Some(200), None);
        assert_eq!(no_sample.pressure, Pressure::Unknown);
        let zero_total = plan_one(
            &config,
            &candidates,
            &[100],
            Some(200),
            Some(PhysicalSpace {
                free_bytes: 0,
                total_bytes: 0,
            }),
        );
        assert_eq!(zero_total.pressure, Pressure::Unknown);
    }

    #[test]
    fn pressure_target_is_global_and_credits_physical_bytes_once() {
        let config = PolicyConfig::default();
        let a_candidates = vec![incremental_seconds(1, 2 * 60 * 60, 30)];
        let b_candidates = vec![incremental_seconds(2, 60 * 60, 20)];
        let mut projects = BTreeMap::new();
        projects.insert(
            ProjectId(1),
            ProjectInput {
                candidates: &a_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(200),
            },
        );
        projects.insert(
            ProjectId(2),
            ProjectInput {
                candidates: &b_candidates,
                one_day_successful_build_bytes: &[100],
                current_project_bytes: Some(200),
            },
        );
        let plan = plan(
            &config,
            PlanInput {
                projects: &projects,
                space: Some(PhysicalSpace {
                    free_bytes: 10,
                    total_bytes: 1_000,
                }),
            },
        );
        // 5% reserve is 50, shortfall 40. There is no project excess, so the
        // global pressure pass takes the oldest remaining unit (project 1,
        // 30 bytes) and then the next (project 2, 20 bytes) to cover 40.
        assert_eq!(plan.global_target_bytes, 40);
        assert_eq!(selected_keys(&plan), vec![(1, 1), (2, 2)]);
        assert_eq!(plan.selected[0].cause, pressure_cause());
        match plan.pressure {
            Pressure::Under {
                shortfall_bytes,
                unmet_shortfall_bytes,
                ..
            } => {
                assert_eq!(shortfall_bytes, 40);
                assert_eq!(unmet_shortfall_bytes, 0);
            }
            _ => panic!("expected pressure"),
        }
        assert_eq!(plan.totals.verified_physical_reclaim_bytes, 50);
    }

    #[test]
    fn pressure_reaches_below_floors_but_keeps_proof_guards() {
        let config = PolicyConfig::default();
        let candidates = vec![
            incremental_estimate(1, 0, 10),
            incremental(2, 0, 20),
            superseded(
                3,
                30,
                30,
                SupersededProof {
                    no_retaining_edges_or_aliases: false,
                    ..full_superseded_proof()
                },
            ),
            Candidate {
                slot: Slot::Incremental { complete: false },
                ..incremental(4, 30, 100)
            },
            worktree_estimate(5, 100, 100),
            candidate(6, Slot::WorktreeWholeTarget, age_days(30), 100),
        ];
        let plan = plan_one(
            &config,
            &candidates,
            &[100],
            Some(200),
            Some(PhysicalSpace {
                free_bytes: 10,
                total_bytes: 1_000,
            }),
        );
        assert_eq!(plan.global_target_bytes, 40);
        assert_eq!(selected_keys(&plan), vec![(1, 1), (1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 3),
            SkipReason::SupersededProofIncomplete
        );
        assert_eq!(
            skipped_reason(&plan, 1, 4),
            SkipReason::IncrementalIncomplete
        );
        assert_eq!(
            skipped_reason(&plan, 1, 5),
            SkipReason::WorktreeAgeNotTrusted
        );
        assert_eq!(
            skipped_reason(&plan, 1, 6),
            SkipReason::WorktreeWholeTargetExternallyGated
        );
    }

    #[test]
    fn worktree_cache_requires_trusted_last_use_even_under_pressure() {
        let config = PolicyConfig::default();
        let candidates = vec![
            worktree_estimate(1, 100, 100),
            worktree_contents(2, 7, 100, full_worktree_proof()),
        ];
        let plan = plan_one(
            &config,
            &candidates,
            &[100],
            Some(500),
            Some(PhysicalSpace {
                free_bytes: 0,
                total_bytes: 1_000,
            }),
        );
        assert_eq!(selected_keys(&plan), vec![(1, 2)]);
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::WorktreeAgeNotTrusted
        );
        // The trusted 7-day unit is planned by age pacing, not by pressure.
        assert_eq!(plan.selected[0].cause, age_cause());
    }

    #[test]
    fn worktree_cache_trusted_but_too_young_cannot_be_overridden() {
        let config = PolicyConfig::default();
        let candidates = vec![worktree_contents(1, 2, 100, full_worktree_proof())];
        let plan = plan_one(
            &config,
            &candidates,
            &[100],
            Some(500),
            Some(PhysicalSpace {
                free_bytes: 0,
                total_bytes: 1_000,
            }),
        );
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::NotIdleEnough {
                required_days: 7,
                actual_seconds: 2 * SECONDS_PER_DAY,
            }
        );
    }

    #[test]
    fn contained_candidate_is_not_selected_or_counted_separately() {
        let config = PolicyConfig::default();
        let parent = incremental(1, 30, 100);
        let child = child(incremental(2, 40, 90), 1);
        let candidates = vec![parent, child];
        let plan = plan_one(&config, &candidates, &[50], Some(200), None);
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
        assert_eq!(
            skipped_reason(&plan, 1, 2),
            SkipReason::CoveredByWholeUnit(CandidateId(1))
        );
        assert_eq!(plan.totals.verified_physical_reclaim_bytes, 100);
    }

    #[test]
    fn retained_deep_descendant_blocks_container_and_is_not_hidden() {
        let config = PolicyConfig::default();
        let parent = incremental(1, 30, 100);
        let middle = child(incremental(2, 30, 80), 1);
        let protected = Candidate {
            retained: true,
            ..child(incremental(3, 30, 40), 2)
        };
        let candidates = vec![parent, middle, protected];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::ContainerHasBlockedDescendant(CandidateId(3))
        );
        assert_eq!(skipped_reason(&plan, 1, 3), SkipReason::Retained);
        // The protected child is never reported as covered by a container.
        assert!(!matches!(
            skipped_reason(&plan, 1, 3),
            SkipReason::CoveredByWholeUnit(_)
        ));
    }

    #[test]
    fn malformed_gated_or_unknown_members_block_the_container() {
        let config = PolicyConfig::default();
        let parent = incremental(1, 30, 100);
        let malformed = child(
            Candidate {
                slot: Slot::Incremental { complete: false },
                ..incremental(2, 30, 10)
            },
            1,
        );
        let candidates = vec![parent, malformed];
        let plan = plan_one(&config, &candidates, &[100], Some(200), normal_space());
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::ContainerHasBlockedDescendant(CandidateId(2))
        );
        assert_eq!(
            skipped_reason(&plan, 1, 2),
            SkipReason::IncrementalIncomplete
        );

        let unknown_parent = Candidate {
            contained_members_known: false,
            ..incremental(3, 30, 100)
        };
        let plan = plan_one(
            &config,
            &[unknown_parent],
            &[100],
            Some(200),
            normal_space(),
        );
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 3),
            SkipReason::ContainerMembershipUnknown
        );

        let gated_parent = incremental(4, 30, 100);
        let gated_child = child(
            candidate(5, Slot::WorktreeWholeTarget, age_days(30), 100),
            4,
        );
        let plan = plan_one(
            &config,
            &[gated_parent, gated_child],
            &[100],
            Some(200),
            normal_space(),
        );
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 4),
            SkipReason::ContainerHasBlockedDescendant(CandidateId(5))
        );
        assert_eq!(
            skipped_reason(&plan, 1, 5),
            SkipReason::WorktreeWholeTargetExternallyGated
        );

        let ambiguous_parent = incremental(6, 30, 100);
        let ambiguous_child = child(
            Candidate {
                contained_members_known: false,
                ..incremental(7, 30, 10)
            },
            6,
        );
        let plan = plan_one(
            &config,
            &[ambiguous_parent, ambiguous_child],
            &[100],
            Some(200),
            normal_space(),
        );
        assert!(plan.selected.is_empty());
        assert_eq!(
            skipped_reason(&plan, 1, 6),
            SkipReason::ContainerHasBlockedDescendant(CandidateId(7))
        );
        assert_eq!(
            skipped_reason(&plan, 1, 7),
            SkipReason::ContainerMembershipUnknown
        );
    }

    #[test]
    fn duplicate_ids_are_refused_once_and_never_selected() {
        let config = PolicyConfig::default();
        let candidates = vec![incremental(1, 2, 10), incremental(1, 90, 99)];
        let plan = plan_one(&config, &candidates, &[100], Some(240), normal_space());
        assert!(plan.selected.is_empty());
        assert_eq!(
            plan.skipped
                .iter()
                .filter(|candidate| candidate.id == CandidateId(1))
                .count(),
            1
        );
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::DuplicateCandidateId
        );
    }

    #[test]
    fn unknown_containers_and_cycles_are_refused() {
        let config = PolicyConfig::default();
        let unknown = Candidate {
            contained_in: Some(CandidateId(99)),
            ..incremental(1, 30, 10)
        };
        let plan = plan_one(&config, &[unknown], &[100], Some(200), normal_space());
        assert_eq!(
            skipped_reason(&plan, 1, 1),
            SkipReason::UnknownContainer(CandidateId(99))
        );

        let a = Candidate {
            contained_in: Some(CandidateId(3)),
            ..incremental(2, 30, 20)
        };
        let b = Candidate {
            contained_in: Some(CandidateId(2)),
            ..incremental(3, 30, 30)
        };
        let plan = plan_one(&config, &[a, b], &[100], Some(500), normal_space());
        assert!(plan.selected.is_empty());
        assert_eq!(skipped_reason(&plan, 1, 2), SkipReason::CyclicContainment);
        assert_eq!(skipped_reason(&plan, 1, 3), SkipReason::CyclicContainment);
    }

    #[test]
    fn missing_age_and_zero_physical_bytes_are_refused() {
        let config = PolicyConfig::default();
        let missing_age = Candidate {
            age: None,
            ..incremental(1, 30, 10)
        };
        let zero_physical = Candidate {
            logical_bytes: 10_000,
            verified_physical_bytes: 0,
            ..incremental(2, 30, 0)
        };
        let plan = plan_one(
            &config,
            &[missing_age, zero_physical],
            &[100],
            Some(200),
            normal_space(),
        );
        assert!(plan.selected.is_empty());
        assert_eq!(skipped_reason(&plan, 1, 1), SkipReason::MissingAgeEvidence);
        assert_eq!(
            skipped_reason(&plan, 1, 2),
            SkipReason::NoVerifiedPhysicalBytes
        );
    }

    #[test]
    fn extreme_values_saturate_without_overflow() {
        let config = PolicyConfig {
            aggregate_budget_bytes: Some(0),
            ..PolicyConfig::default()
        };
        let candidates = vec![incremental(1, u64::MAX, u64::MAX)];
        let plan = plan_one(&config, &candidates, &[u64::MAX], Some(u64::MAX), None);
        assert_eq!(
            project_summary(&plan, 1).budget,
            Budget::Known {
                observed_max_bytes: u64::MAX,
                ceiling_bytes: u64::MAX,
            }
        );
        assert_eq!(selected_keys(&plan), vec![(1, 1)]);
        assert_eq!(plan.totals.selected_logical_bytes, u64::MAX);
        assert_eq!(plan.totals.verified_physical_reclaim_bytes, u64::MAX);
        assert_eq!(project_summary(&plan, 1).remaining_project_bytes, Some(0));
        assert_eq!(
            plan.aggregate,
            AggregateBudget::Known {
                cap_bytes: 0,
                before_bytes: 0,
                after_bytes: 0,
                excess_bytes: 0,
                unmet_bytes: 0,
            }
        );
    }

    #[test]
    fn pressure_reserve_math_and_percentages_are_overflow_safe() {
        let assessment = assess_pressure(
            Some(PhysicalSpace {
                free_bytes: 0,
                total_bytes: u64::MAX,
            }),
            5,
        );
        match assessment {
            PressureAssessment::Under {
                free_percent,
                reserved_free_bytes,
                shortfall_bytes,
            } => {
                assert_eq!(free_percent, 0);
                assert_eq!(shortfall_bytes, reserved_free_bytes);
                assert!(reserved_free_bytes <= u64::MAX / 20 + 2);
            }
            _ => panic!("expected pressure"),
        }
        assert!(matches!(
            assess_pressure(
                Some(PhysicalSpace {
                    free_bytes: u64::MAX,
                    total_bytes: 1_000,
                }),
                5,
            ),
            PressureAssessment::Normal { free_percent: 100 }
        ));
    }

    #[test]
    fn plans_are_deterministic_and_ids_are_disjoint() {
        let config = PolicyConfig::default();
        let candidates = vec![
            incremental(1, 30, 10),
            incremental(2, 0, 20),
            incremental(3, 30, 30),
        ];
        let first = plan_one(&config, &candidates, &[100], Some(100), normal_space());
        let second = plan_one(&config, &candidates, &[100], Some(100), normal_space());
        assert_eq!(first, second);
        for selected in &first.selected {
            assert!(first.skipped.iter().all(|skipped| {
                skipped.project != selected.project || skipped.id != selected.id
            }));
        }
    }
}
