//! Read-only authoritative whole-unit evidence seam.
//!
//! This module is deliberately pure: it performs no I/O, starts no process, and
//! never deletes, quarantines, or mutates anything. A future GC planner gathers
//! filesystem facts and caller-trusted Cargo observations, then asks this module
//! whether a set of paths is an authoritative whole unit.
//!
//! The evidence model is conservative:
//!
//! * A modern `build/<package>/<hash>/` directory is only "internal unit
//!   containment". It is never a deletion licence by itself.
//! * Every path outside that directory that is claimed as an uplifted output,
//!   hardlink, or consumer must carry an exact native file identity. An
//!   unverified alias fails the whole candidate closed.
//! * Legacy Cargo used different path/name functions for `.fingerprint`,
//!   `build`, and `deps`; suffix matching is never accepted. An exact successful
//!   artifact/fingerprint mapping observed under a caller-verified locked profile
//!   is required, otherwise the correspondence is diagnostic only.
//! * A unit is never split. Either the whole observed group is authoritative, or
//!   no actionable membership is returned.
//! * Retained aliases and consumers sharing an inode with the candidate are
//!   protected and reported, not silently swept into a deletion group.
//!
//! # Supported Cargo layouts
//!
//! The legacy shape was executed and observed locally with Cargo 1.91.1,
//! 1.94.0, and 1.99.0: `.fingerprint/<name>-<hash>`, `deps/`, and `build/`.
//! 1.91.1 and 1.94.0 wrote only `.cargo-lock`; 1.99.0 wrote the complete
//! three-lock protocol while keeping the legacy tree. The modern shape was
//! executed and observed locally with Cargo 1.100.1:
//! `build/<package>/<16-hex>/{fingerprint,out,run}`, no `deps/`, and the
//! complete three-lock protocol. Those exact versions are evidence for the
//! shapes, not a claim that unobserved toolchains are identical. Callers must
//! pass the era explicitly; this module does not infer an era from a version
//! string or from a path name.
//!
//! On the local macOS/APFS host, Cargo copied uplifted binaries rather than
//! hardlinking them (`nlink == 1`), matching Cargo's platform copy branch.
//! On platforms where Cargo hardlinks uplifted outputs, the same member has an
//! external link. The validator does not assume either platform behaviour: a
//! claimed hardlink must have a coherent identity and all links observed, or
//! the whole unit is diagnostic only.
//!
//! Local source check: `refs/cargo-upstream` (Cargo 0.103/master) defines
//! `pkg_dir` as `{package}/{unit_hash}`, derives `fingerprint` and `out` from
//! the same `build_unit`, and `use_pkg_dir` is true for compile units.
//! `uplift_to` names a path outside the output directory, and `cargo-util`'s
//! link helper copies on macOS while hardlinking elsewhere. The local refs do
//! not contain 1.9x Cargo source, so the legacy shape evidence above comes from
//! the real disposable fixtures, not from a copied or invented implementation.
//!
//! # Caller attestations
//!
//! This seam never infers these facts:
//!
//! * [`ObservationCompleteness::Complete`] attests that the observation is
//!   complete for the supplied granularity and that the containment directory
//!   is not shared with another live unit.
//! * `locked_profile_verified` attests the single profile lock that produced
//!   these exact paths.
//! * Every `profile_root` and [`ScopedPath`] root is caller-canonical and
//!   trusted. This module normalises lexically, but never resolves symlinks or
//!   canonicalises a root.
//!
//! `nlink == 1` rules out an observed hardlink; it does not rule out an
//! independent copy or uplift. Known copies, uplifts, and retention must be
//! supplied with exact paths and identities, never inferred from a name or from
//! `nlink`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// Cargo versions whose legacy layout was observed while implementing this
/// seam. Exact values only; this is not a compatibility promise for others.
pub const LEGACY_OBSERVED_CARGO_VERSIONS: &[&str] = &["1.91.1", "1.94.0", "1.99.0"];

/// Cargo versions whose modern layout was observed while implementing this
/// seam. Exact values only; this is not a compatibility promise for others.
pub const MODERN_OBSERVED_CARGO_VERSIONS: &[&str] = &["1.100.1"];

/// Native file identity supplied by the caller.
///
/// `volume`/`file_id` match the volume and inode/file-index idea used by the
/// existing stat seam. `nlink` is required because a hardlink claim is not
/// membership unless every link of the inode is accounted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileIdentity {
    pub volume: u64,
    pub file_id: u128,
    pub nlink: u64,
}

impl FileIdentity {
    /// Two observations name the same physical file.
    #[must_use]
    pub fn same_file(self, other: Self) -> bool {
        self.volume == other.volume && self.file_id == other.file_id
    }

    /// Same physical file and the same observed link count. A claim whose two
    /// observations disagree about `nlink` is treated as a changed or racing
    /// identity and fails closed.
    #[must_use]
    pub fn coherent_with(self, other: Self) -> bool {
        self.same_file(other) && self.nlink == other.nlink
    }
}

/// The observed kind of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedKind {
    File,
    Directory,
    Symlink,
}

impl ObservedKind {
    #[must_use]
    pub fn is_file(self) -> bool {
        matches!(self, Self::File)
    }

    #[must_use]
    pub fn is_directory(self) -> bool {
        matches!(self, Self::Directory)
    }
}

/// A path rooted at a caller-trusted absolute directory.
///
/// Only strict relative paths are accepted: no absolute child, no `..`, no
/// root/prefix component. The absolute root itself is normalised lexically but
/// never canonicalised, so this module stays pure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopedPath {
    root: PathBuf,
    relative: PathBuf,
}

impl ScopedPath {
    /// Builds a strictly relative path under an absolute root.
    pub fn new(root: impl AsRef<Path>, relative: impl AsRef<Path>) -> Result<Self, String> {
        let root = normalize_absolute(root.as_ref())?;
        let relative = normalize_relative(relative.as_ref())?;
        let absolute = root.join(&relative);
        // Re-assert containment independently of how the components were
        // parsed. A platform-specific prefix or separator is never allowed to
        // turn a relative path into a path outside the trusted root.
        if absolute == root || !absolute.starts_with(&root) {
            return Err(format!(
                "relative path {} does not stay strictly inside trusted root {}",
                relative.display(),
                root.display()
            ));
        }
        Ok(Self { root, relative })
    }

    /// Converts an absolute path to a scoped path, rejecting paths outside the
    /// supplied root.
    pub fn from_absolute(
        root: impl AsRef<Path>,
        absolute: impl AsRef<Path>,
    ) -> Result<Self, String> {
        let root = normalize_absolute(root.as_ref())?;
        let absolute = normalize_absolute(absolute.as_ref())?;
        let relative = absolute.strip_prefix(&root).map_err(|_| {
            format!(
                "path {} is outside trusted root {}",
                absolute.display(),
                root.display()
            )
        })?;
        Self::new(root, relative)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn absolute(&self) -> PathBuf {
        self.root.join(&self.relative)
    }
}

/// One observed path plus its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPath {
    pub path: ScopedPath,
    pub kind: ObservedKind,
    pub identity: FileIdentity,
}

impl ObservedPath {
    pub fn new(
        root: impl AsRef<Path>,
        relative: impl AsRef<Path>,
        kind: ObservedKind,
        identity: FileIdentity,
    ) -> Result<Self, String> {
        Ok(Self {
            path: ScopedPath::new(root, relative)?,
            kind,
            identity,
        })
    }

    #[must_use]
    pub fn absolute(&self) -> PathBuf {
        self.path.absolute()
    }
}

/// An observed external path claimed to be the same physical file as an
/// internal unit member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasClaim {
    pub internal: ObservedPath,
    pub external: ObservedPath,
}

/// An observed path that must be retained regardless of the candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedClaim {
    pub path: ObservedPath,
}

/// Whether the caller observed the complete group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationCompleteness {
    /// Every internal member, every external alias/link, every known
    /// copy/uplift, and every retained consumer the caller is prepared to
    /// vouch for was observed. The caller also attests that the containment
    /// directory is not shared with another live unit and that every member is
    /// accounted for.
    Complete,
    /// Some part of the group could not be observed. The candidate is
    /// diagnostic only.
    Incomplete(String),
}

/// One structured refusal or ambiguity reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub detail: String,
}

impl Diagnostic {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// A verified external alias member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAlias {
    pub identity: FileIdentity,
    pub internal: PathBuf,
    pub external: PathBuf,
}

/// The only value that grants actionable whole-unit membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WholeUnit {
    pub era: UnitEra,
    pub stable_id: String,
    pub package: String,
    pub unit_hash: String,
    /// Every internal path in the group, including the unit/containment
    /// directory and observed descendants.
    pub internal: Vec<PathBuf>,
    /// Verified hardlink/cross-root aliases that belong to the same physical
    /// files as internal members.
    pub aliases: Vec<VerifiedAlias>,
    /// Exact external paths that are retained consumers. None is part of a
    /// deletion group.
    pub protected_consumers: Vec<PathBuf>,
}

/// The two outcomes this seam distinguishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Membership {
    /// The complete group is authoritative and may be passed to a later planner.
    Actionable(WholeUnit),
    /// The candidate is ambiguous or unsafe. No membership is granted.
    Diagnostic(Vec<Diagnostic>),
}

/// Cargo unit layout era.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitEra {
    /// Cargo 1.100+ observed layout:
    /// `profile/build/<package>/<16-hex>/{fingerprint,out,run,...}`.
    Modern,
    /// Cargo 1.91-1.99 observed layout:
    /// `profile/.fingerprint/<name>-<hash>`, `profile/deps/`,
    /// `profile/build/<name>-<hash>/`.
    Legacy,
}

impl UnitEra {
    /// Exact Cargo versions whose layout was observed for this era.
    #[must_use]
    pub fn observed_cargo_versions(self) -> &'static [&'static str] {
        match self {
            Self::Modern => MODERN_OBSERVED_CARGO_VERSIONS,
            Self::Legacy => LEGACY_OBSERVED_CARGO_VERSIONS,
        }
    }
}

/// The typed role of one endpoint in a legacy correspondence edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LegacyRole {
    /// The declared fingerprint directory anchor.
    Fingerprint,
    /// The observed `build/<name>-<hash>` directory.
    Build,
    /// An observed `deps/` or build-directory artifact.
    Artifact,
}

/// One typed endpoint of a legacy correspondence edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyEndpoint {
    pub role: LegacyRole,
    pub path: ObservedPath,
}

/// One exact observed correspondence in the legacy layout.
///
/// Exactly one endpoint must be [`LegacyRole::Fingerprint`] and the other must
/// be [`LegacyRole::Build`] or [`LegacyRole::Artifact`]. Endpoints must match
/// the declared anchor and build/artifact observations exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyMappingEdge {
    pub from: LegacyEndpoint,
    pub to: LegacyEndpoint,
}

/// Caller-trusted evidence for a modern whole unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModernUnitEvidence {
    pub profile_root: PathBuf,
    pub package: String,
    pub unit_hash: String,
    /// The `build/<package>/<hash>` directory itself.
    pub unit_dir: ObservedPath,
    /// Every observed path inside the unit directory. The unit directory is
    /// separate and need not be repeated here.
    pub members: Vec<ObservedPath>,
    pub aliases: Vec<AliasClaim>,
    pub retained: Vec<RetainedClaim>,
    pub completeness: ObservationCompleteness,
    /// The caller verified the single profile lock and that this same locked
    /// profile produced these exact paths.
    pub locked_profile_verified: bool,
}

/// Caller-trusted evidence for a legacy whole unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyUnitEvidence {
    pub profile_root: PathBuf,
    pub package: String,
    /// `.fingerprint/<name>-<hash>`.
    pub fingerprint_dir: ObservedPath,
    /// Explicitly observed descendants of the fingerprint directory. These
    /// are checked like modern internal members, not used as mapping anchors.
    pub fingerprint_members: Vec<ObservedPath>,
    /// `build/<name>-<hash>` when this unit has a build-script/build output.
    pub build_dir: Option<ObservedPath>,
    /// Exact `deps/` artifacts and/or files under the build directory.
    pub artifacts: Vec<ObservedPath>,
    /// Exact successful Cargo observations. Every declared build/artifact path
    /// must have an edge directly to `fingerprint_dir`. Neither suffix matching
    /// nor ancestor containment proves correspondence.
    pub observed_edges: Vec<LegacyMappingEdge>,
    /// Cargo reported the relevant build successful.
    pub successful_build: bool,
    /// The caller verified the single profile lock and that this same locked
    /// profile produced these exact paths.
    pub locked_profile_verified: bool,
    pub aliases: Vec<AliasClaim>,
    pub retained: Vec<RetainedClaim>,
    pub completeness: ObservationCompleteness,
}

impl ModernUnitEvidence {
    #[must_use]
    pub fn assess(&self) -> Membership {
        let mut diagnostics = Vec::new();
        let profile_root = match normalize_absolute(&self.profile_root) {
            Ok(root) => root,
            Err(error) => {
                return Membership::Diagnostic(vec![Diagnostic::new("profile-root", error)]);
            }
        };
        check_completeness(&self.completeness, &mut diagnostics);
        if !self.locked_profile_verified {
            diagnostics.push(Diagnostic::new(
                "modern-lock",
                "modern whole-unit evidence requires a caller-verified single locked profile",
            ));
        }
        if !valid_hex_hash(&self.unit_hash) {
            diagnostics.push(Diagnostic::new(
                "modern-hash",
                format!(
                    "unit hash {:?} is not 16 hexadecimal digits",
                    self.unit_hash
                ),
            ));
        }
        if !valid_package_component(&self.package) {
            diagnostics.push(Diagnostic::new(
                "modern-package",
                format!(
                    "package component {:?} is not a single path component",
                    self.package
                ),
            ));
        }
        if self.unit_dir.path.root() != profile_root {
            diagnostics.push(Diagnostic::new(
                "modern-root",
                format!(
                    "unit directory root {} differs from profile root {}",
                    self.unit_dir.path.root().display(),
                    profile_root.display()
                ),
            ));
        }
        if !self.unit_dir.kind.is_directory() {
            diagnostics.push(Diagnostic::new(
                "modern-unit-dir",
                "modern unit directory observation is not a directory",
            ));
        }
        let expected_relative = Path::new("build").join(&self.package).join(&self.unit_hash);
        if self.unit_dir.path.relative() != expected_relative {
            diagnostics.push(Diagnostic::new(
                "modern-shape",
                format!(
                    "unit directory {} does not match build/<package>/<hash>={}",
                    self.unit_dir.path.relative().display(),
                    expected_relative.display()
                ),
            ));
        }
        let unit_dir_absolute = self.unit_dir.absolute();
        if !self.members.iter().any(|member| member.kind.is_file()) {
            diagnostics.push(Diagnostic::new(
                "modern-empty",
                "modern whole unit has no observed internal file members",
            ));
        }
        let mut observations: Vec<&ObservedPath> = vec![&self.unit_dir];
        observations.extend(self.members.iter());
        for alias in &self.aliases {
            observations.push(&alias.internal);
            observations.push(&alias.external);
        }
        for claim in &self.retained {
            observations.push(&claim.path);
        }
        check_observation_consistency(&observations, &mut diagnostics);
        check_alias_retained_overlap(&self.aliases, &self.retained, &mut diagnostics);
        let member_refs = self.members.iter().collect::<Vec<_>>();
        check_internal_members(
            &profile_root,
            &unit_dir_absolute,
            &self.members,
            &mut diagnostics,
        );
        check_aliases(
            &profile_root,
            &unit_dir_absolute,
            &self.members,
            &self.aliases,
            &mut diagnostics,
        );
        check_retained(&unit_dir_absolute, &self.retained, &mut diagnostics);
        check_hardlinks(
            &member_refs,
            &self.aliases,
            &self.retained,
            &mut diagnostics,
        );
        if !diagnostics.is_empty() {
            return Membership::Diagnostic(diagnostics);
        }

        let mut internal_paths = vec![unit_dir_absolute.clone()];
        internal_paths.extend(self.members.iter().map(ObservedPath::absolute));
        internal_paths.sort();
        internal_paths.dedup();

        Membership::Actionable(WholeUnit {
            era: UnitEra::Modern,
            stable_id: format!("modern:{}:{}", self.package, self.unit_hash),
            package: self.package.clone(),
            unit_hash: self.unit_hash.clone(),
            internal: internal_paths,
            aliases: verified_aliases(&self.aliases),
            protected_consumers: retained_paths(&self.retained),
        })
    }
}

impl LegacyUnitEvidence {
    #[must_use]
    pub fn assess(&self) -> Membership {
        let mut diagnostics = Vec::new();
        let profile_root = match normalize_absolute(&self.profile_root) {
            Ok(root) => root,
            Err(error) => {
                return Membership::Diagnostic(vec![Diagnostic::new("profile-root", error)]);
            }
        };
        check_completeness(&self.completeness, &mut diagnostics);
        if !self.successful_build {
            diagnostics.push(Diagnostic::new(
                "legacy-build",
                "legacy correspondence requires an observed successful Cargo build",
            ));
        }
        if !self.locked_profile_verified {
            diagnostics.push(Diagnostic::new(
                "legacy-lock",
                "legacy correspondence requires a caller-verified locked profile",
            ));
        }
        if self.fingerprint_dir.path.root() != profile_root {
            diagnostics.push(Diagnostic::new(
                "legacy-root",
                "fingerprint directory is not under the profile root",
            ));
        }
        if !self.fingerprint_dir.kind.is_directory() {
            diagnostics.push(Diagnostic::new(
                "legacy-fingerprint",
                "fingerprint observation is not a directory",
            ));
        }
        check_legacy_dir_shape(
            self.fingerprint_dir.path.relative(),
            ".fingerprint",
            "fingerprint",
            &mut diagnostics,
        );
        check_internal_members(
            &profile_root,
            &self.fingerprint_dir.absolute(),
            &self.fingerprint_members,
            &mut diagnostics,
        );
        if let Some(build_dir) = &self.build_dir {
            if build_dir.path.root() != profile_root {
                diagnostics.push(Diagnostic::new(
                    "legacy-root",
                    "build directory is not under the profile root",
                ));
            }
            if !build_dir.kind.is_directory() {
                diagnostics.push(Diagnostic::new(
                    "legacy-build-dir",
                    "build observation is not a directory",
                ));
            }
            check_legacy_dir_shape(
                build_dir.path.relative(),
                "build",
                "build",
                &mut diagnostics,
            );
        }
        for artifact in &self.artifacts {
            if artifact.path.root() != profile_root {
                diagnostics.push(Diagnostic::new(
                    "legacy-root",
                    "artifact is not under the profile root",
                ));
                continue;
            }
            if artifact.kind == ObservedKind::Symlink {
                diagnostics.push(Diagnostic::new(
                    "legacy-symlink",
                    format!("artifact is a symlink: {}", artifact.absolute().display()),
                ));
                continue;
            }
            let relative = artifact.path.relative();
            if relative == Path::new("deps") || relative == Path::new("build") {
                diagnostics.push(Diagnostic::new(
                    "legacy-artifact-scope",
                    format!(
                        "artifact {} is a whole shared directory, not one unit's output",
                        relative.display()
                    ),
                ));
                continue;
            }
            if relative.starts_with("deps") {
                if !artifact.kind.is_file() {
                    diagnostics.push(Diagnostic::new(
                        "legacy-artifact-scope",
                        format!("deps artifact {} is not a file", relative.display()),
                    ));
                }
            } else if relative.starts_with("build") {
                let Some(build_dir) = &self.build_dir else {
                    diagnostics.push(Diagnostic::new(
                        "legacy-artifact-scope",
                        format!(
                            "build artifact {} has no observed build directory",
                            relative.display()
                        ),
                    ));
                    continue;
                };
                if artifact.absolute() != build_dir.absolute()
                    && !artifact.absolute().starts_with(build_dir.absolute())
                {
                    diagnostics.push(Diagnostic::new(
                        "legacy-artifact-scope",
                        format!(
                            "build artifact {} is outside observed build directory {}",
                            relative.display(),
                            build_dir.path.relative().display()
                        ),
                    ));
                }
            } else {
                diagnostics.push(Diagnostic::new(
                    "legacy-artifact",
                    format!("artifact is not a deps/build path: {}", relative.display()),
                ));
            }
        }
        if !self
            .artifacts
            .iter()
            .any(|artifact| artifact.kind.is_file())
            && !self
                .fingerprint_members
                .iter()
                .any(|member| member.kind.is_file())
            && self.build_dir.is_none()
        {
            diagnostics.push(Diagnostic::new(
                "legacy-empty",
                "legacy whole unit has no observed artifact or fingerprint file",
            ));
        }
        let mut observations: Vec<&ObservedPath> = vec![&self.fingerprint_dir];
        observations.extend(self.fingerprint_members.iter());
        if let Some(build_dir) = &self.build_dir {
            observations.push(build_dir);
        }
        observations.extend(self.artifacts.iter());
        for alias in &self.aliases {
            observations.push(&alias.internal);
            observations.push(&alias.external);
        }
        for claim in &self.retained {
            observations.push(&claim.path);
        }
        check_observation_consistency(&observations, &mut diagnostics);
        check_alias_retained_overlap(&self.aliases, &self.retained, &mut diagnostics);
        check_legacy_mapping(self, &profile_root, &mut diagnostics);
        check_legacy_aliases(self, &profile_root, &mut diagnostics);
        check_legacy_retained(self, &mut diagnostics);
        let mut internal_refs: Vec<&ObservedPath> = Vec::new();
        internal_refs.extend(self.artifacts.iter());
        internal_refs.extend(self.fingerprint_members.iter());
        check_hardlinks(
            &internal_refs,
            &self.aliases,
            &self.retained,
            &mut diagnostics,
        );
        if !diagnostics.is_empty() {
            return Membership::Diagnostic(diagnostics);
        }

        let mut internal_paths = vec![self.fingerprint_dir.absolute()];
        internal_paths.extend(self.fingerprint_members.iter().map(ObservedPath::absolute));
        if let Some(build_dir) = &self.build_dir {
            internal_paths.push(build_dir.absolute());
        }
        internal_paths.extend(self.artifacts.iter().map(ObservedPath::absolute));
        internal_paths.sort();
        internal_paths.dedup();
        let fingerprint_name = self
            .fingerprint_dir
            .path
            .relative()
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let unit_hash = fingerprint_name
            .rsplit_once('-')
            .map(|(_, hash)| hash.to_owned())
            .unwrap_or_default();

        Membership::Actionable(WholeUnit {
            era: UnitEra::Legacy,
            stable_id: format!("legacy:{fingerprint_name}"),
            package: self.package.clone(),
            unit_hash,
            internal: internal_paths,
            aliases: verified_aliases(&self.aliases),
            protected_consumers: retained_paths(&self.retained),
        })
    }
}

fn check_completeness(completeness: &ObservationCompleteness, diagnostics: &mut Vec<Diagnostic>) {
    if let ObservationCompleteness::Incomplete(detail) = completeness {
        diagnostics.push(Diagnostic::new("incomplete", detail.clone()));
    }
}

fn check_observation_consistency(
    observations: &[&ObservedPath],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut by_path: BTreeMap<PathBuf, (ObservedKind, FileIdentity)> = BTreeMap::new();
    let mut by_identity_kind: BTreeMap<(u64, u128), ObservedKind> = BTreeMap::new();
    let mut observed_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for observation in observations {
        let path = observation.absolute();
        match by_path.get(&path) {
            Some((previous_kind, previous_identity)) => {
                if *previous_kind != observation.kind {
                    diagnostics.push(Diagnostic::new(
                        "observation-kind-conflict",
                        format!(
                            "path {} was observed as both {:?} and {:?}",
                            path.display(),
                            previous_kind,
                            observation.kind
                        ),
                    ));
                }
                if *previous_identity != observation.identity {
                    diagnostics.push(Diagnostic::new(
                        "observation-identity-conflict",
                        format!("path {} was observed with two identities", path.display()),
                    ));
                }
            }
            None => {
                by_path.insert(path.clone(), (observation.kind, observation.identity));
            }
        }
        let key = (observation.identity.volume, observation.identity.file_id);
        if let Some(previous_kind) = by_identity_kind.insert(key, observation.kind)
            && previous_kind != observation.kind
        {
            diagnostics.push(Diagnostic::new(
                "identity-kind-conflict",
                format!(
                    "file identity {}:{} was observed as both {:?} and {:?}",
                    key.0, key.1, previous_kind, observation.kind
                ),
            ));
        }
        observed_paths.insert(path);
    }
    for (path, (kind, _)) in &by_path {
        if *kind != ObservedKind::File {
            continue;
        }
        if let Some(next) = observed_paths.range(path.clone()..).nth(1)
            && next.starts_with(path)
        {
            diagnostics.push(Diagnostic::new(
                "file-as-ancestor",
                format!(
                    "file {} is an ancestor of observed path {}",
                    path.display(),
                    next.display()
                ),
            ));
        }
    }
}

fn check_alias_retained_overlap(
    aliases: &[AliasClaim],
    retained: &[RetainedClaim],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for alias in aliases {
        let external = alias.external.absolute();
        for claim in retained {
            let retained_path = claim.path.absolute();
            if external == retained_path
                || external.starts_with(&retained_path)
                || retained_path.starts_with(&external)
            {
                diagnostics.push(Diagnostic::new(
                    "retained-alias-overlap",
                    format!(
                        "removable alias {} overlaps retained path {}; failing closed",
                        external.display(),
                        retained_path.display()
                    ),
                ));
            }
        }
    }
}

fn check_internal_members(
    profile_root: &Path,
    unit_dir: &Path,
    members: &[ObservedPath],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut seen: BTreeMap<PathBuf, FileIdentity> = BTreeMap::new();
    for member in members {
        if member.path.root() != profile_root {
            diagnostics.push(Diagnostic::new(
                "member-root",
                format!(
                    "member {} is not under the profile root",
                    member.absolute().display()
                ),
            ));
            continue;
        }
        if member.kind == ObservedKind::Symlink {
            diagnostics.push(Diagnostic::new(
                "member-symlink",
                format!("member is a symlink: {}", member.absolute().display()),
            ));
            continue;
        }
        if member.absolute() == unit_dir || !member.absolute().starts_with(unit_dir) {
            diagnostics.push(Diagnostic::new(
                "member-containment",
                format!(
                    "member {} is not inside unit directory {}",
                    member.absolute().display(),
                    unit_dir.display()
                ),
            ));
            continue;
        }
        if let Some(previous) = seen.insert(member.absolute(), member.identity)
            && previous != member.identity
        {
            diagnostics.push(Diagnostic::new(
                "member-duplicate",
                format!(
                    "member {} was observed with conflicting identities",
                    member.absolute().display()
                ),
            ));
        }
    }
}

fn check_aliases(
    profile_root: &Path,
    unit_dir: &Path,
    members: &[ObservedPath],
    aliases: &[AliasClaim],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let member_paths = members
        .iter()
        .filter(|member| member.kind.is_file())
        .map(ObservedPath::absolute)
        .collect::<BTreeSet<_>>();
    let mut seen: BTreeMap<PathBuf, FileIdentity> = BTreeMap::new();
    for alias in aliases {
        if alias.internal.path.root() != profile_root
            || !alias.internal.absolute().starts_with(unit_dir)
        {
            diagnostics.push(Diagnostic::new(
                "alias-internal",
                format!(
                    "alias internal {} is not inside unit directory",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !alias.internal.kind.is_file() {
            diagnostics.push(Diagnostic::new(
                "alias-kind",
                format!(
                    "alias internal {} is not a file",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !member_paths.contains(&alias.internal.absolute()) {
            diagnostics.push(Diagnostic::new(
                "alias-membership",
                format!(
                    "alias internal {} is not an observed member",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !alias.external.kind.is_file() {
            diagnostics.push(Diagnostic::new(
                "alias-kind",
                format!(
                    "alias external {} is not a file",
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if alias.external.absolute() == unit_dir || alias.external.absolute().starts_with(unit_dir)
        {
            diagnostics.push(Diagnostic::new(
                "alias-containment",
                format!(
                    "alias external {} is inside the unit directory",
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if !alias
            .internal
            .identity
            .coherent_with(alias.external.identity)
        {
            diagnostics.push(Diagnostic::new(
                "alias-identity",
                format!(
                    "alias identity mismatch for {} -> {}",
                    alias.internal.absolute().display(),
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if alias.internal.identity.nlink < 2 {
            diagnostics.push(Diagnostic::new(
                "alias-nlink",
                format!(
                    "alias {} -> {} has nlink {}, not a hardlink",
                    alias.internal.absolute().display(),
                    alias.external.absolute().display(),
                    alias.internal.identity.nlink
                ),
            ));
            continue;
        }
        if let Some(previous) = seen.insert(alias.external.absolute(), alias.external.identity)
            && previous != alias.external.identity
        {
            diagnostics.push(Diagnostic::new(
                "alias-duplicate",
                format!(
                    "alias external {} was observed with conflicting identities",
                    alias.external.absolute().display()
                ),
            ));
        }
    }
}

fn check_retained(unit_dir: &Path, retained: &[RetainedClaim], diagnostics: &mut Vec<Diagnostic>) {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    for claim in retained {
        if claim.path.kind == ObservedKind::Symlink {
            diagnostics.push(Diagnostic::new(
                "retained-symlink",
                format!(
                    "retained consumer is a symlink and cannot be proven safe: {}",
                    claim.path.absolute().display()
                ),
            ));
            continue;
        }
        if claim.path.absolute() == unit_dir || claim.path.absolute().starts_with(unit_dir) {
            diagnostics.push(Diagnostic::new(
                "retained-containment",
                format!(
                    "retained consumer {} is inside the candidate unit directory",
                    claim.path.absolute().display()
                ),
            ));
            continue;
        }
        if !seen.insert(claim.path.absolute()) {
            diagnostics.push(Diagnostic::new(
                "retained-duplicate",
                format!(
                    "retained consumer {} was observed more than once",
                    claim.path.absolute().display()
                ),
            ));
        }
    }
}

fn check_hardlinks(
    members: &[&ObservedPath],
    aliases: &[AliasClaim],
    retained: &[RetainedClaim],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut groups: BTreeMap<(u64, u128), BTreeSet<PathBuf>> = BTreeMap::new();
    let mut path_identities: BTreeMap<PathBuf, FileIdentity> = BTreeMap::new();
    let mut key_identities: BTreeMap<(u64, u128), FileIdentity> = BTreeMap::new();
    let mut internal_files: BTreeMap<PathBuf, FileIdentity> = BTreeMap::new();
    let mut add = |path: PathBuf, identity: FileIdentity| {
        let key = (identity.volume, identity.file_id);
        if let Some(previous) = path_identities.insert(path.clone(), identity)
            && previous != identity
        {
            diagnostics.push(Diagnostic::new(
                "identity-path-conflict",
                format!(
                    "path {} was observed with conflicting identities",
                    path.display()
                ),
            ));
        }
        if let Some(previous) = key_identities.insert(key, identity)
            && previous.nlink != identity.nlink
        {
            diagnostics.push(Diagnostic::new(
                "identity-nlink-conflict",
                format!(
                    "inode {}:{} was observed with nlink {} and {}",
                    key.0, key.1, previous.nlink, identity.nlink
                ),
            ));
        }
        groups.entry(key).or_default().insert(path);
    };
    for member in members.iter().filter(|member| member.kind.is_file()) {
        internal_files.insert(member.absolute(), member.identity);
        add(member.absolute(), member.identity);
    }
    for alias in aliases {
        if alias.internal.kind.is_file() {
            internal_files.insert(alias.internal.absolute(), alias.internal.identity);
            add(alias.internal.absolute(), alias.internal.identity);
        }
        if alias.external.kind.is_file() {
            add(alias.external.absolute(), alias.external.identity);
        }
    }
    for claim in retained {
        if claim.path.kind.is_file() {
            add(claim.path.absolute(), claim.path.identity);
        }
    }
    for (path, identity) in &internal_files {
        if identity.nlink == 0 {
            diagnostics.push(Diagnostic::new(
                "hardlink-nlink",
                format!("internal file {} has invalid nlink 0", path.display()),
            ));
            continue;
        }
        let observed = groups
            .get(&(identity.volume, identity.file_id))
            .map_or(0, BTreeSet::len);
        if observed != identity.nlink as usize {
            diagnostics.push(Diagnostic::new(
                "hardlink-incomplete",
                format!(
                    "internal file {} has nlink {} but only {} distinct links were observed; failing closed",
                    path.display(),
                    identity.nlink,
                    observed
                ),
            ));
        }
    }
}

fn check_legacy_mapping(
    evidence: &LegacyUnitEvidence,
    profile_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if evidence.observed_edges.is_empty() {
        diagnostics.push(Diagnostic::new(
            "legacy-mapping",
            "no exact typed artifact/fingerprint edge observed; suffix matching is not evidence",
        ));
        return;
    }

    let mut declared: BTreeMap<PathBuf, (LegacyRole, &ObservedPath)> = BTreeMap::new();
    declare_legacy_node(
        &mut declared,
        LegacyRole::Fingerprint,
        &evidence.fingerprint_dir,
        diagnostics,
    );
    if let Some(build_dir) = &evidence.build_dir {
        declare_legacy_node(&mut declared, LegacyRole::Build, build_dir, diagnostics);
    }
    for artifact in &evidence.artifacts {
        declare_legacy_node(&mut declared, LegacyRole::Artifact, artifact, diagnostics);
    }

    let mut tied: BTreeSet<PathBuf> = BTreeSet::new();
    for edge in &evidence.observed_edges {
        if edge.from.path.absolute() == edge.to.path.absolute() {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-self",
                format!(
                    "self edge at {} is not an observed correspondence",
                    edge.from.path.absolute().display()
                ),
            ));
            continue;
        }
        let (fingerprint_endpoint, related_endpoint) = match (edge.from.role, edge.to.role) {
            (LegacyRole::Fingerprint, LegacyRole::Build | LegacyRole::Artifact) => {
                (&edge.from, &edge.to)
            }
            (LegacyRole::Build | LegacyRole::Artifact, LegacyRole::Fingerprint) => {
                (&edge.to, &edge.from)
            }
            _ => {
                diagnostics.push(Diagnostic::new(
                    "legacy-mapping-role",
                    format!(
                        "edge must join one fingerprint endpoint to one build/artifact endpoint: {:?} -> {:?}",
                        edge.from.role, edge.to.role
                    ),
                ));
                continue;
            }
        };
        let mut endpoint_paths_valid = true;
        for endpoint in [fingerprint_endpoint, related_endpoint] {
            if endpoint.path.path.root() != profile_root {
                diagnostics.push(Diagnostic::new(
                    "legacy-mapping-path",
                    format!(
                        "mapping endpoint {} is not under the trusted profile root",
                        endpoint.path.absolute().display()
                    ),
                ));
                endpoint_paths_valid = false;
            }
        }
        if !endpoint_paths_valid {
            continue;
        }
        let fingerprint_absolute = fingerprint_endpoint.path.absolute();
        let related_absolute = related_endpoint.path.absolute();
        let Some((fingerprint_role, fingerprint_declared)) = declared.get(&fingerprint_absolute)
        else {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-unknown",
                format!(
                    "fingerprint endpoint {} is not the declared fingerprint directory anchor",
                    fingerprint_absolute.display()
                ),
            ));
            continue;
        };
        if *fingerprint_role != LegacyRole::Fingerprint {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-role",
                format!(
                    "fingerprint endpoint {} was declared as {:?}",
                    fingerprint_absolute.display(),
                    fingerprint_role
                ),
            ));
            continue;
        }
        let Some((related_role, related_declared)) = declared.get(&related_absolute) else {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-unknown",
                format!(
                    "related endpoint {} is not an asserted build/artifact path",
                    related_absolute.display()
                ),
            ));
            continue;
        };
        if *related_role != related_endpoint.role {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-role",
                format!(
                    "related endpoint {} was declared as {:?}, not {:?}",
                    related_absolute.display(),
                    related_role,
                    related_endpoint.role
                ),
            ));
            continue;
        }
        if fingerprint_declared.kind != fingerprint_endpoint.path.kind
            || fingerprint_declared.identity != fingerprint_endpoint.path.identity
            || related_declared.kind != related_endpoint.path.kind
            || related_declared.identity != related_endpoint.path.identity
        {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-observation",
                format!(
                    "mapping endpoint observation does not match the asserted {:?}/{:?} path",
                    fingerprint_role, related_role
                ),
            ));
            continue;
        }
        tied.insert(fingerprint_absolute);
        tied.insert(related_absolute);
    }

    for (absolute, (role, _)) in &declared {
        if !tied.contains(absolute) {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-coverage",
                format!(
                    "asserted {:?} path {} has no exact observed mapping to the fingerprint directory anchor",
                    role,
                    absolute.display()
                ),
            ));
        }
    }
}

fn declare_legacy_node<'a>(
    declared: &mut BTreeMap<PathBuf, (LegacyRole, &'a ObservedPath)>,
    role: LegacyRole,
    path: &'a ObservedPath,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let absolute = path.absolute();
    if let Some((previous_role, previous_path)) = declared.get(&absolute) {
        if *previous_role != role {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-role",
                format!(
                    "path {} was asserted as both {:?} and {:?}",
                    absolute.display(),
                    previous_role,
                    role
                ),
            ));
        } else if previous_path.kind != path.kind || previous_path.identity != path.identity {
            diagnostics.push(Diagnostic::new(
                "legacy-mapping-observation",
                format!(
                    "path {} was asserted with contradictory observations",
                    absolute.display()
                ),
            ));
        }
        return;
    }
    declared.insert(absolute, (role, path));
}

fn check_legacy_dir_shape(
    relative: &Path,
    parent: &str,
    role: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if relative.parent() != Some(Path::new(parent)) {
        diagnostics.push(Diagnostic::new(
            "legacy-shape",
            format!(
                "{role} directory {} is not directly under {parent}/",
                relative.display()
            ),
        ));
        return;
    }
    let Some(name) = relative.file_name().and_then(|name| name.to_str()) else {
        diagnostics.push(Diagnostic::new(
            "legacy-shape",
            format!("{role} directory name is not UTF-8"),
        ));
        return;
    };
    let Some((prefix, hash)) = name.rsplit_once('-') else {
        diagnostics.push(Diagnostic::new(
            "legacy-shape",
            format!("{role} directory name has no hash suffix: {name}"),
        ));
        return;
    };
    if prefix.is_empty() || !valid_hex_hash(hash) {
        diagnostics.push(Diagnostic::new(
            "legacy-shape",
            format!("{role} directory name does not end in a 16-hex hash: {name}"),
        ));
    }
}

fn check_legacy_aliases(
    evidence: &LegacyUnitEvidence,
    profile_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let group_paths = legacy_group_paths(evidence);
    let declared_paths = legacy_declared_paths(evidence);
    let mut seen: BTreeMap<PathBuf, FileIdentity> = BTreeMap::new();
    for alias in &evidence.aliases {
        if alias.internal.path.root() != profile_root {
            diagnostics.push(Diagnostic::new(
                "alias-root",
                format!(
                    "legacy alias internal {} is not under the profile root",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !alias.internal.kind.is_file() {
            diagnostics.push(Diagnostic::new(
                "alias-kind",
                format!(
                    "legacy alias internal {} is not a file",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !declared_paths.contains(&alias.internal.absolute()) {
            diagnostics.push(Diagnostic::new(
                "alias-membership",
                format!(
                    "legacy alias internal {} is not an exact declared fingerprint/build/artifact path",
                    alias.internal.absolute().display()
                ),
            ));
            continue;
        }
        if !alias.external.kind.is_file() {
            diagnostics.push(Diagnostic::new(
                "alias-kind",
                format!(
                    "legacy alias external {} is not a file",
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if group_paths.iter().any(|group| {
            alias.external.absolute() == *group || alias.external.absolute().starts_with(group)
        }) {
            diagnostics.push(Diagnostic::new(
                "alias-containment",
                format!(
                    "legacy alias external {} is inside the observed group",
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if !alias
            .internal
            .identity
            .coherent_with(alias.external.identity)
        {
            diagnostics.push(Diagnostic::new(
                "alias-identity",
                format!(
                    "legacy alias identity mismatch for {} -> {}",
                    alias.internal.absolute().display(),
                    alias.external.absolute().display()
                ),
            ));
            continue;
        }
        if alias.internal.identity.nlink < 2 {
            diagnostics.push(Diagnostic::new(
                "alias-nlink",
                format!(
                    "legacy alias {} -> {} has nlink {}, not a hardlink",
                    alias.internal.absolute().display(),
                    alias.external.absolute().display(),
                    alias.internal.identity.nlink
                ),
            ));
            continue;
        }
        if let Some(previous) = seen.insert(alias.external.absolute(), alias.external.identity)
            && previous != alias.external.identity
        {
            diagnostics.push(Diagnostic::new(
                "alias-duplicate",
                format!(
                    "legacy alias external {} was observed with conflicting identities",
                    alias.external.absolute().display()
                ),
            ));
        }
    }
}

fn check_legacy_retained(evidence: &LegacyUnitEvidence, diagnostics: &mut Vec<Diagnostic>) {
    let group_paths = legacy_group_paths(evidence);
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    for claim in &evidence.retained {
        if claim.path.kind == ObservedKind::Symlink {
            diagnostics.push(Diagnostic::new(
                "retained-symlink",
                format!(
                    "retained legacy consumer is a symlink and cannot be proven safe: {}",
                    claim.path.absolute().display()
                ),
            ));
            continue;
        }
        if group_paths.iter().any(|group| {
            claim.path.absolute() == *group || claim.path.absolute().starts_with(group)
        }) {
            diagnostics.push(Diagnostic::new(
                "retained-containment",
                format!(
                    "retained legacy consumer {} is inside the candidate group",
                    claim.path.absolute().display()
                ),
            ));
            continue;
        }
        if !seen.insert(claim.path.absolute()) {
            diagnostics.push(Diagnostic::new(
                "retained-duplicate",
                format!(
                    "retained legacy consumer {} was observed more than once",
                    claim.path.absolute().display()
                ),
            ));
        }
    }
}

fn legacy_group_paths(evidence: &LegacyUnitEvidence) -> Vec<PathBuf> {
    let mut paths = vec![evidence.fingerprint_dir.absolute()];
    paths.extend(
        evidence
            .fingerprint_members
            .iter()
            .map(ObservedPath::absolute),
    );
    if let Some(build_dir) = &evidence.build_dir {
        paths.push(build_dir.absolute());
    }
    paths.extend(evidence.artifacts.iter().map(ObservedPath::absolute));
    paths.sort();
    paths.dedup();
    paths
}

fn legacy_declared_paths(evidence: &LegacyUnitEvidence) -> BTreeSet<PathBuf> {
    let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
    paths.insert(evidence.fingerprint_dir.absolute());
    paths.extend(
        evidence
            .fingerprint_members
            .iter()
            .map(ObservedPath::absolute),
    );
    if let Some(build_dir) = &evidence.build_dir {
        paths.insert(build_dir.absolute());
    }
    paths.extend(evidence.artifacts.iter().map(ObservedPath::absolute));
    paths
}

fn verified_aliases(aliases: &[AliasClaim]) -> Vec<VerifiedAlias> {
    let mut result = aliases
        .iter()
        .map(|alias| VerifiedAlias {
            identity: alias.internal.identity,
            internal: alias.internal.absolute(),
            external: alias.external.absolute(),
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| {
        left.internal
            .cmp(&right.internal)
            .then_with(|| left.external.cmp(&right.external))
    });
    result.dedup();
    result
}

fn retained_paths(retained: &[RetainedClaim]) -> Vec<PathBuf> {
    let mut result = retained
        .iter()
        .map(|claim| claim.path.absolute())
        .collect::<Vec<_>>();
    result.sort();
    result.dedup();
    result
}

fn valid_hex_hash(hash: &str) -> bool {
    hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_package_component(package: &str) -> bool {
    !package.is_empty()
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn normalize_absolute(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("path is not absolute: {}", path.display()));
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(component.as_os_str()),
            Component::Normal(part) => {
                // An interior drive spelling can replace the root when pushed.
                if has_windows_prefix_shape(part) {
                    return Err(format!(
                        "absolute path contains a Windows drive/colon component: {}",
                        path.display()
                    ));
                }
                result.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("absolute path contains '..': {}", path.display()));
            }
        }
    }
    if !result.is_absolute() {
        return Err(format!(
            "normalized path is not absolute: {}",
            path.display()
        ));
    }
    Ok(result)
}

fn normalize_relative(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Err(format!("path is not relative: {}", path.display()));
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                if has_windows_prefix_shape(part) {
                    return Err(format!(
                        "relative path contains a Windows drive/colon component: {}",
                        path.display()
                    ));
                }
                result.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path escapes its root: {}", path.display()));
            }
        }
    }
    if result.as_os_str().is_empty() {
        return Err("empty relative path".to_owned());
    }
    Ok(result)
}

/// Reject components that are Windows drive/prefix shaped even when the host
/// parser does not classify them as `Component::Prefix`.
fn has_windows_prefix_shape(component: &OsStr) -> bool {
    component.as_encoded_bytes().contains(&b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "/target/debug";

    fn id(file_id: u128, nlink: u64) -> FileIdentity {
        FileIdentity {
            volume: 1,
            file_id,
            nlink,
        }
    }

    fn file(root: &str, relative: &str, file_id: u128, nlink: u64) -> ObservedPath {
        ObservedPath::new(root, relative, ObservedKind::File, id(file_id, nlink)).unwrap()
    }

    fn dir(root: &str, relative: &str, file_id: u128) -> ObservedPath {
        ObservedPath::new(root, relative, ObservedKind::Directory, id(file_id, 1)).unwrap()
    }

    fn retained(root: &str, relative: &str, file_id: u128, nlink: u64) -> RetainedClaim {
        RetainedClaim {
            path: file(root, relative, file_id, nlink),
        }
    }

    fn alias(internal: ObservedPath, external: ObservedPath) -> AliasClaim {
        AliasClaim { internal, external }
    }

    fn typed_edge(
        from_role: LegacyRole,
        from: ObservedPath,
        to_role: LegacyRole,
        to: ObservedPath,
    ) -> LegacyMappingEdge {
        LegacyMappingEdge {
            from: LegacyEndpoint {
                role: from_role,
                path: from,
            },
            to: LegacyEndpoint {
                role: to_role,
                path: to,
            },
        }
    }

    fn edge(
        fingerprint: ObservedPath,
        related: ObservedPath,
        related_role: LegacyRole,
    ) -> LegacyMappingEdge {
        typed_edge(LegacyRole::Fingerprint, fingerprint, related_role, related)
    }

    fn modern() -> ModernUnitEvidence {
        ModernUnitEvidence {
            profile_root: PathBuf::from(PROFILE),
            package: "pkg".to_owned(),
            unit_hash: "0123456789abcdef".to_owned(),
            unit_dir: dir(PROFILE, "build/pkg/0123456789abcdef", 10),
            members: vec![file(
                PROFILE,
                "build/pkg/0123456789abcdef/out/libpkg-0123456789abcdef.rlib",
                20,
                1,
            )],
            aliases: Vec::new(),
            retained: Vec::new(),
            completeness: ObservationCompleteness::Complete,
            locked_profile_verified: true,
        }
    }

    fn legacy() -> LegacyUnitEvidence {
        let fingerprint_dir = dir(PROFILE, ".fingerprint/pkg-aaaaaaaaaaaaaaaa", 30);
        let build_dir = dir(PROFILE, "build/pkg-bbbbbbbbbbbbbbbb", 31);
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 40, 1);
        LegacyUnitEvidence {
            profile_root: PathBuf::from(PROFILE),
            package: "pkg".to_owned(),
            fingerprint_dir: fingerprint_dir.clone(),
            fingerprint_members: Vec::new(),
            build_dir: Some(build_dir.clone()),
            artifacts: vec![artifact.clone()],
            observed_edges: vec![
                edge(fingerprint_dir.clone(), build_dir, LegacyRole::Build),
                edge(fingerprint_dir, artifact, LegacyRole::Artifact),
            ],
            successful_build: true,
            locked_profile_verified: true,
            aliases: Vec::new(),
            retained: Vec::new(),
            completeness: ObservationCompleteness::Complete,
        }
    }

    fn diagnostic_codes(membership: &Membership) -> Vec<&'static str> {
        match membership {
            Membership::Diagnostic(diagnostics) => diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code)
                .collect(),
            Membership::Actionable(_) => Vec::new(),
        }
    }

    fn actionable(membership: Membership) -> WholeUnit {
        match membership {
            Membership::Actionable(unit) => unit,
            Membership::Diagnostic(diagnostics) => {
                panic!("expected actionable membership, got {diagnostics:?}")
            }
        }
    }

    #[test]
    fn observed_cargo_versions_are_exact() {
        assert_eq!(
            LEGACY_OBSERVED_CARGO_VERSIONS,
            &["1.91.1", "1.94.0", "1.99.0"]
        );
        assert_eq!(MODERN_OBSERVED_CARGO_VERSIONS, &["1.100.1"]);
        assert_eq!(
            UnitEra::Legacy.observed_cargo_versions(),
            LEGACY_OBSERVED_CARGO_VERSIONS
        );
        assert_eq!(
            UnitEra::Modern.observed_cargo_versions(),
            MODERN_OBSERVED_CARGO_VERSIONS
        );
    }

    #[test]
    fn scoped_paths_are_strictly_relative() {
        assert!(ScopedPath::new("/root", "a/b").is_ok());
        assert!(ScopedPath::new("/root", "../escape").is_err());
        assert!(ScopedPath::new("/root", "/absolute").is_err());
        assert!(ScopedPath::new("/root", "").is_err());
        assert!(ScopedPath::new("relative-root", "a").is_err());
        assert!(ScopedPath::new("/root", ".").is_err());
        assert_eq!(
            ScopedPath::from_absolute("/root", "/root/a/b")
                .unwrap()
                .relative(),
            Path::new("a/b")
        );
        assert!(ScopedPath::from_absolute("/root", "/other/a").is_err());
    }

    #[test]
    fn windows_drive_colon_components_are_rejected_and_path_stays_in_root() {
        let root = if cfg!(windows) {
            PathBuf::from(r"C:\trusted")
        } else {
            PathBuf::from("/trusted")
        };
        let good = ScopedPath::new(&root, Path::new("build").join("pkg")).unwrap();
        assert!(good.absolute().starts_with(&root));
        assert_ne!(good.absolute(), root);

        assert!(ScopedPath::new(&root, "C:escape").is_err());
        assert!(ScopedPath::new(&root, Path::new("build").join("C:").join("escape")).is_err());
        assert!(
            ScopedPath::new(&root, Path::new("build").join("foo:bar")).is_err(),
            "interior colon/drive components are rejected on every host"
        );
    }

    #[test]
    fn absolute_root_rejects_colon_component_on_every_host() {
        let root = if cfg!(windows) {
            Path::new(r"C:\trusted\foo:bar")
        } else {
            Path::new("/trusted/foo:bar")
        };
        assert!(ScopedPath::new(root, "child").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn absolute_root_rejects_nested_windows_drive() {
        assert!(ScopedPath::new(r"C:\safe\D:\other", "child").is_err());
    }

    #[test]
    fn modern_shape_requires_exact_profile_build_package_hash() {
        assert!(matches!(modern().assess(), Membership::Actionable(_)));

        let mut wrong_root = modern();
        wrong_root.unit_dir = dir("/other/debug", "build/pkg/0123456789abcdef", 10);
        assert!(diagnostic_codes(&wrong_root.assess()).contains(&"modern-root"));

        let mut traversal = modern();
        traversal.package = "../pkg".to_owned();
        assert!(diagnostic_codes(&traversal.assess()).contains(&"modern-package"));

        let mut bad_hash = modern();
        bad_hash.unit_hash = "0123456789abcde".to_owned();
        assert!(diagnostic_codes(&bad_hash.assess()).contains(&"modern-hash"));

        let mut wrong_shape = modern();
        wrong_shape.unit_dir = dir(PROFILE, "build/pkg/0123456789abcdef/out", 10);
        assert!(diagnostic_codes(&wrong_shape.assess()).contains(&"modern-shape"));
    }

    #[test]
    fn modern_member_must_be_contained_and_not_symlinked() {
        let mut outside = modern();
        outside.members = vec![file(PROFILE, "deps/libpkg-0123456789abcdef.rlib", 20, 1)];
        assert!(
            diagnostic_codes(&outside.assess()).contains(&"member-containment"),
            "a modern member outside its unit directory must fail closed"
        );

        let mut symlink = modern();
        symlink.members.push(
            ObservedPath::new(
                PROFILE,
                "build/pkg/0123456789abcdef/out/link",
                ObservedKind::Symlink,
                id(21, 1),
            )
            .unwrap(),
        );
        assert!(diagnostic_codes(&symlink.assess()).contains(&"member-symlink"));
    }

    #[test]
    fn modern_unverified_external_alias_fails_closed() {
        let mut evidence = modern();
        let internal = evidence.members[0].clone();
        evidence.aliases = vec![alias(internal, file(PROFILE, "app", 21, 1))];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"alias-identity"));
    }

    #[test]
    fn modern_alias_requires_observed_member_and_nlink_two() {
        let mut evidence = modern();
        let internal = evidence.members[0].clone();
        evidence.aliases = vec![alias(
            internal,
            file(PROFILE, "libpkg-0123456789abcdef.rlib", 20, 1),
        )];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"alias-nlink"));

        let mut not_member = modern();
        not_member.aliases = vec![alias(
            file(PROFILE, "build/pkg/0123456789abcdef/out/other.rlib", 20, 2),
            file(PROFILE, "libpkg.rlib", 20, 2),
        )];
        assert!(diagnostic_codes(&not_member.assess()).contains(&"alias-membership"));
    }

    #[test]
    fn modern_hardlink_must_be_fully_observed() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 50, 2)];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"hardlink-incomplete"));

        let mut complete = evidence.clone();
        complete.aliases = vec![alias(
            complete.members[0].clone(),
            file(PROFILE, "app", 50, 2),
        )];
        let unit = actionable(complete.assess());
        assert_eq!(
            unit.aliases,
            vec![VerifiedAlias {
                identity: id(50, 2),
                internal: PathBuf::from("/target/debug/build/pkg/0123456789abcdef/out/app"),
                external: PathBuf::from("/target/debug/app"),
            }]
        );
    }

    #[test]
    fn modern_identity_disagreement_is_diagnostic() {
        let mut alias_disagrees = modern();
        alias_disagrees.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 55, 2)];
        alias_disagrees.aliases = vec![alias(
            file(PROFILE, "build/pkg/0123456789abcdef/out/app", 55, 3),
            file(PROFILE, "app", 55, 3),
        )];
        let codes = diagnostic_codes(&alias_disagrees.assess());
        assert!(
            codes.contains(&"observation-identity-conflict")
                || codes.contains(&"identity-nlink-conflict"),
            "the same path/inode observed with two link counts must fail closed: {codes:?}"
        );

        let mut retained_disagrees = modern();
        retained_disagrees.members =
            vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 56, 2)];
        retained_disagrees.retained = vec![retained(PROFILE, "bin/consumer", 56, 3)];
        let codes = diagnostic_codes(&retained_disagrees.assess());
        assert!(
            codes.contains(&"observation-identity-conflict")
                || codes.contains(&"identity-nlink-conflict"),
            "a retained consumer must carry a coherent identity: {codes:?}"
        );
    }

    #[test]
    fn verified_cross_root_hardlink_alias_is_actionable() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 57, 2)];
        evidence.aliases = vec![alias(
            evidence.members[0].clone(),
            ObservedPath::new(
                "/shared/artifact-store",
                "app",
                ObservedKind::File,
                id(57, 2),
            )
            .unwrap(),
        )];
        let unit = actionable(evidence.assess());
        assert_eq!(
            unit.aliases[0].external,
            PathBuf::from("/shared/artifact-store/app")
        );

        let mut legacy_cross_root = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 58, 2);
        legacy_cross_root.artifacts = vec![artifact.clone()];
        legacy_cross_root.observed_edges = vec![
            edge(
                legacy_cross_root.fingerprint_dir.clone(),
                legacy_cross_root.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                legacy_cross_root.fingerprint_dir.clone(),
                artifact.clone(),
                LegacyRole::Artifact,
            ),
        ];
        legacy_cross_root.aliases = vec![alias(
            artifact,
            ObservedPath::new(
                "/shared/artifact-store",
                "libpkg.rlib",
                ObservedKind::File,
                id(58, 2),
            )
            .unwrap(),
        )];
        let unit = actionable(legacy_cross_root.assess());
        assert_eq!(
            unit.aliases[0].external,
            PathBuf::from("/shared/artifact-store/libpkg.rlib")
        );
    }

    #[test]
    fn modern_retained_consumer_shared_inode_is_protected() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 60, 2)];
        evidence.retained = vec![retained(PROFILE, "bin/consumer", 60, 2)];
        let unit = actionable(evidence.assess());
        assert_eq!(
            unit.protected_consumers,
            vec![PathBuf::from("/target/debug/bin/consumer")]
        );
    }

    #[test]
    fn modern_alias_and_retained_dual_claim_fails_closed() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 61, 2)];
        evidence.aliases = vec![alias(
            evidence.members[0].clone(),
            file(PROFILE, "app", 61, 2),
        )];
        evidence.retained = vec![retained(PROFILE, "app", 61, 2)];
        let codes = diagnostic_codes(&evidence.assess());
        assert!(
            codes.contains(&"retained-alias-overlap"),
            "the same identity/nlink=2 path cannot be both removable and retained: {codes:?}"
        );
        assert!(
            !matches!(evidence.assess(), Membership::Actionable(_)),
            "the dual claim must not grant membership"
        );
    }

    #[test]
    fn modern_retained_directory_overlapping_alias_fails_closed() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 62, 2)];
        evidence.aliases = vec![alias(
            evidence.members[0].clone(),
            file(PROFILE, "bin/app", 62, 2),
        )];
        evidence.retained = vec![RetainedClaim {
            path: dir(PROFILE, "bin", 63),
        }];
        let codes = diagnostic_codes(&evidence.assess());
        assert!(
            codes.contains(&"retained-alias-overlap"),
            "a removable alias inside a retained directory must fail closed: {codes:?}"
        );
    }

    #[test]
    fn retained_copy_with_distinct_identity_is_protected_not_an_alias() {
        let mut evidence = modern();
        evidence.members = vec![file(PROFILE, "build/pkg/0123456789abcdef/out/app", 64, 1)];
        evidence.retained = vec![retained(PROFILE, "copy/app", 65, 1)];
        let unit = actionable(evidence.assess());
        assert!(unit.aliases.is_empty());
        assert_eq!(
            unit.protected_consumers,
            vec![PathBuf::from("/target/debug/copy/app")]
        );

        let mut legacy_evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 66, 1);
        legacy_evidence.artifacts = vec![artifact.clone()];
        legacy_evidence.observed_edges = vec![
            edge(
                legacy_evidence.fingerprint_dir.clone(),
                legacy_evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                legacy_evidence.fingerprint_dir.clone(),
                artifact,
                LegacyRole::Artifact,
            ),
        ];
        legacy_evidence.retained = vec![retained(PROFILE, "copy/libpkg.rlib", 67, 1)];
        let unit = actionable(legacy_evidence.assess());
        assert!(unit.aliases.is_empty());
        assert_eq!(
            unit.protected_consumers,
            vec![PathBuf::from("/target/debug/copy/libpkg.rlib")]
        );
    }

    #[test]
    fn modern_retained_consumer_inside_unit_fails_closed() {
        let mut evidence = modern();
        evidence.retained = vec![retained(
            PROFILE,
            "build/pkg/0123456789abcdef/out/keep",
            99,
            1,
        )];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"retained-containment"));
    }

    #[test]
    fn modern_incomplete_or_empty_group_is_diagnostic() {
        let mut incomplete = modern();
        incomplete.completeness =
            ObservationCompleteness::Incomplete("directory scan was interrupted".to_owned());
        assert!(diagnostic_codes(&incomplete.assess()).contains(&"incomplete"));

        let mut empty = modern();
        empty.members.clear();
        assert!(diagnostic_codes(&empty.assess()).contains(&"modern-empty"));

        let mut unlocked = modern();
        unlocked.locked_profile_verified = false;
        assert!(diagnostic_codes(&unlocked.assess()).contains(&"modern-lock"));

        let mut directory_only = modern();
        directory_only.members = vec![dir(PROFILE, "build/pkg/0123456789abcdef/out", 11)];
        assert!(
            diagnostic_codes(&directory_only.assess()).contains(&"modern-empty"),
            "a whole-unit candidate must contain at least one observed file"
        );
    }

    #[test]
    fn modern_retained_symlink_fails_closed() {
        let mut evidence = modern();
        evidence.retained = vec![RetainedClaim {
            path: ObservedPath::new(PROFILE, "bin/consumer", ObservedKind::Symlink, id(70, 1))
                .unwrap(),
        }];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"retained-symlink"));
    }

    #[test]
    fn contradictory_kind_identity_and_file_ancestor_observations_are_diagnostic() {
        let mut same_path_different_kind = modern();
        same_path_different_kind.members.push(dir(
            PROFILE,
            "build/pkg/0123456789abcdef/out/libpkg-0123456789abcdef.rlib",
            20,
        ));
        assert!(
            diagnostic_codes(&same_path_different_kind.assess())
                .contains(&"observation-kind-conflict"),
            "a path cannot be both a file and a directory"
        );

        let mut same_path_different_identity = modern();
        same_path_different_identity.members.push(file(
            PROFILE,
            "build/pkg/0123456789abcdef/out/libpkg-0123456789abcdef.rlib",
            22,
            1,
        ));
        assert!(
            diagnostic_codes(&same_path_different_identity.assess())
                .contains(&"observation-identity-conflict"),
            "a path cannot carry two identities"
        );

        let mut same_identity_different_kind = modern();
        same_identity_different_kind.aliases = vec![alias(
            same_identity_different_kind.members[0].clone(),
            file(PROFILE, "bin/app", 20, 1),
        )];
        same_identity_different_kind.retained = vec![RetainedClaim {
            path: dir(PROFILE, "bin", 20),
        }];
        assert!(
            diagnostic_codes(&same_identity_different_kind.assess())
                .contains(&"identity-kind-conflict"),
            "one identity cannot be both a file and a directory"
        );

        let mut file_ancestor = modern();
        file_ancestor.members.push(file(
            PROFILE,
            "build/pkg/0123456789abcdef/out/libpkg-0123456789abcdef.rlib/child",
            23,
            1,
        ));
        assert!(
            diagnostic_codes(&file_ancestor.assess()).contains(&"file-as-ancestor"),
            "a file must not be an ancestor of any observed path"
        );
    }

    #[test]
    fn legacy_alias_and_retained_dual_claim_fails_closed() {
        let mut evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 84, 2);
        evidence.artifacts = vec![artifact.clone()];
        evidence.observed_edges = vec![
            edge(
                evidence.fingerprint_dir.clone(),
                evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                evidence.fingerprint_dir.clone(),
                artifact.clone(),
                LegacyRole::Artifact,
            ),
        ];
        evidence.aliases = vec![alias(artifact, file(PROFILE, "libpkg.rlib", 84, 2))];
        evidence.retained = vec![retained(PROFILE, "libpkg.rlib", 84, 2)];
        let codes = diagnostic_codes(&evidence.assess());
        assert!(
            codes.contains(&"retained-alias-overlap"),
            "legacy dual claim must fail closed: {codes:?}"
        );
        assert!(!matches!(evidence.assess(), Membership::Actionable(_)));
    }

    #[test]
    fn legacy_retained_directory_overlapping_alias_fails_closed() {
        let mut evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 85, 2);
        evidence.artifacts = vec![artifact.clone()];
        evidence.observed_edges = vec![
            edge(
                evidence.fingerprint_dir.clone(),
                evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                evidence.fingerprint_dir.clone(),
                artifact.clone(),
                LegacyRole::Artifact,
            ),
        ];
        evidence.aliases = vec![alias(artifact, file(PROFILE, "bin/libpkg.rlib", 85, 2))];
        evidence.retained = vec![RetainedClaim {
            path: dir(PROFILE, "bin", 86),
        }];
        let codes = diagnostic_codes(&evidence.assess());
        assert!(
            codes.contains(&"retained-alias-overlap"),
            "legacy retained directory overlap must fail closed: {codes:?}"
        );
    }

    #[test]
    fn legacy_suffix_match_without_fingerprint_mapping_is_diagnostic() {
        let mut evidence = legacy();
        evidence.observed_edges = vec![typed_edge(
            LegacyRole::Build,
            evidence.build_dir.clone().unwrap(),
            LegacyRole::Artifact,
            evidence.artifacts[0].clone(),
        )];
        let diagnostics = diagnostic_codes(&evidence.assess());
        assert!(
            diagnostics.contains(&"legacy-mapping-coverage"),
            "a matching dep/build suffix must not stand in for a fingerprint mapping: {diagnostics:?}"
        );
    }

    #[test]
    fn legacy_exact_mapping_with_different_hashes_is_actionable() {
        // Synthetic unit fixture deliberately uses different hex strings for
        // .fingerprint, build and deps. The real 1.91.1/1.94.0/1.99.0 fixtures
        // showed the same hash in simple cases; the source-level point is that
        // membership must come from the observation, not a string join.
        let unit = actionable(legacy().assess());
        assert_eq!(unit.era, UnitEra::Legacy);
        assert_eq!(unit.unit_hash, "aaaaaaaaaaaaaaaa");
        assert_eq!(unit.internal.len(), 3);
    }

    #[test]
    fn legacy_disconnected_mapping_pairs_are_diagnostic() {
        let mut evidence = legacy();
        let member = file(PROFILE, ".fingerprint/pkg-aaaaaaaaaaaaaaaa/lib-foo", 87, 1);
        evidence.fingerprint_members = vec![member.clone()];
        evidence.observed_edges[1] =
            edge(member, evidence.artifacts[0].clone(), LegacyRole::Artifact);

        let membership = evidence.assess();
        assert!(
            matches!(membership, Membership::Diagnostic(_)),
            "an artifact mapped only to a fingerprint descendant is not mapped to the anchor: {membership:?}"
        );
    }

    #[test]
    fn legacy_exact_anchor_mappings_allow_observed_fingerprint_descendant() {
        let mut evidence = legacy();
        let member = file(PROFILE, ".fingerprint/pkg-aaaaaaaaaaaaaaaa/lib-foo", 87, 1);
        evidence.fingerprint_members = vec![member.clone()];
        let unit = actionable(evidence.assess());
        assert_eq!(unit.internal.len(), 4);
        assert!(
            unit.internal.contains(&member.absolute()),
            "an explicit fingerprint descendant must stay in the whole-unit group"
        );
    }

    #[test]
    fn legacy_mapping_rejects_undeclared_fingerprint_endpoint() {
        let mut evidence = legacy();
        evidence.observed_edges.push(edge(
            file(
                PROFILE,
                ".fingerprint/pkg-aaaaaaaaaaaaaaaa/undeclared-file",
                88,
                1,
            ),
            evidence.artifacts[0].clone(),
            LegacyRole::Artifact,
        ));
        assert!(
            diagnostic_codes(&evidence.assess()).contains(&"legacy-mapping-unknown"),
            "an artificial fingerprint endpoint must be refused even with valid anchor mappings"
        );
    }

    #[test]
    fn legacy_mapping_rejects_self_roles_and_uncovered_descendants() {
        let mut self_edge = legacy();
        self_edge.observed_edges = vec![edge(
            self_edge.fingerprint_dir.clone(),
            self_edge.fingerprint_dir.clone(),
            LegacyRole::Build,
        )];
        assert!(diagnostic_codes(&self_edge.assess()).contains(&"legacy-mapping-self"));

        let mut role_mismatch = legacy();
        role_mismatch.observed_edges = vec![typed_edge(
            LegacyRole::Artifact,
            role_mismatch.artifacts[0].clone(),
            LegacyRole::Build,
            role_mismatch.build_dir.clone().unwrap(),
        )];
        assert!(diagnostic_codes(&role_mismatch.assess()).contains(&"legacy-mapping-role"));

        let mut endpoint_only = legacy();
        let nested = file(PROFILE, "build/pkg-bbbbbbbbbbbbbbbb/out/file", 89, 1);
        endpoint_only.observed_edges = vec![edge(
            endpoint_only.fingerprint_dir.clone(),
            endpoint_only.build_dir.clone().unwrap(),
            LegacyRole::Build,
        )];
        endpoint_only.artifacts = vec![nested];
        assert!(
            diagnostic_codes(&endpoint_only.assess()).contains(&"legacy-mapping-coverage"),
            "a build-directory edge must not stand in for an unmapped descendant artifact"
        );
    }

    #[test]
    fn legacy_mapping_endpoint_observation_must_match_declared_path() {
        let mut evidence = legacy();
        let wrong_artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 90, 1);
        evidence.observed_edges = vec![
            edge(
                evidence.fingerprint_dir.clone(),
                evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                evidence.fingerprint_dir.clone(),
                wrong_artifact,
                LegacyRole::Artifact,
            ),
        ];
        assert!(
            diagnostic_codes(&evidence.assess()).contains(&"legacy-mapping-observation"),
            "an edge must use the exact declared observation, not merely the same path"
        );
    }

    #[test]
    fn legacy_missing_build_mapping_is_diagnostic() {
        let mut evidence = legacy();
        evidence.observed_edges = vec![edge(
            evidence.fingerprint_dir.clone(),
            evidence.artifacts[0].clone(),
            LegacyRole::Artifact,
        )];
        let diagnostics = diagnostic_codes(&evidence.assess());
        assert!(
            diagnostics.contains(&"legacy-mapping-coverage"),
            "the observed build directory must be mapped too: {diagnostics:?}"
        );
    }

    #[test]
    fn legacy_shared_directories_and_foreign_build_units_are_rejected() {
        let mut whole_deps = legacy();
        let deps_dir = dir(PROFILE, "deps", 42);
        whole_deps.observed_edges.push(edge(
            whole_deps.fingerprint_dir.clone(),
            deps_dir.clone(),
            LegacyRole::Artifact,
        ));
        whole_deps.artifacts = vec![deps_dir];
        assert!(
            diagnostic_codes(&whole_deps.assess()).contains(&"legacy-artifact-scope"),
            "one unit may not claim the whole shared deps directory"
        );

        let mut foreign_build = legacy();
        let foreign_artifact = file(PROFILE, "build/other-dddddddddddddddd/out/file", 43, 1);
        foreign_build.observed_edges.push(edge(
            foreign_build.fingerprint_dir.clone(),
            foreign_artifact.clone(),
            LegacyRole::Artifact,
        ));
        foreign_build.artifacts = vec![foreign_artifact];
        assert!(
            diagnostic_codes(&foreign_build.assess()).contains(&"legacy-artifact-scope"),
            "a legacy unit may not claim another build unit's directory"
        );

        let mut build_without_dir = legacy();
        build_without_dir.build_dir = None;
        let build_artifact = file(PROFILE, "build/pkg-bbbbbbbbbbbbbbbb/out/file", 44, 1);
        build_without_dir.observed_edges = vec![edge(
            build_without_dir.fingerprint_dir.clone(),
            build_artifact.clone(),
            LegacyRole::Artifact,
        )];
        build_without_dir.artifacts = vec![build_artifact];
        assert!(diagnostic_codes(&build_without_dir.assess()).contains(&"legacy-artifact-scope"));
    }

    #[test]
    fn legacy_unmapped_artifact_is_diagnostic() {
        let mut evidence = legacy();
        evidence
            .artifacts
            .push(file(PROFILE, "deps/libpkg-dddddddddddddddd.rlib", 41, 1));
        assert!(diagnostic_codes(&evidence.assess()).contains(&"legacy-mapping-coverage"));
    }

    #[test]
    fn legacy_unknown_or_escaping_mapping_endpoint_is_diagnostic() {
        let mut evidence = legacy();
        evidence.observed_edges.push(edge(
            evidence.fingerprint_dir.clone(),
            file(PROFILE, "unrelated/file", 95, 1),
            LegacyRole::Artifact,
        ));
        assert!(diagnostic_codes(&evidence.assess()).contains(&"legacy-mapping-unknown"));

        let mut escaping = legacy();
        escaping.observed_edges.push(edge(
            escaping.fingerprint_dir.clone(),
            ObservedPath::new("/outside", "file", ObservedKind::File, id(96, 1)).unwrap(),
            LegacyRole::Artifact,
        ));
        assert!(diagnostic_codes(&escaping.assess()).contains(&"legacy-mapping-path"));
    }

    #[test]
    fn legacy_requires_successful_build_and_locked_profile() {
        let mut unsuccessful = legacy();
        unsuccessful.successful_build = false;
        assert!(diagnostic_codes(&unsuccessful.assess()).contains(&"legacy-build"));

        let mut unlocked = legacy();
        unlocked.locked_profile_verified = false;
        assert!(diagnostic_codes(&unlocked.assess()).contains(&"legacy-lock"));
    }

    #[test]
    fn legacy_shape_does_not_join_hashes() {
        let mut evidence = legacy();
        evidence.fingerprint_dir = dir(PROFILE, ".fingerprint/pkg-not-a-hash", 30);
        assert!(diagnostic_codes(&evidence.assess()).contains(&"legacy-shape"));

        let mut wrong_parent = legacy();
        wrong_parent.fingerprint_dir = dir(PROFILE, "deps/pkg-aaaaaaaaaaaaaaaa", 30);
        assert!(diagnostic_codes(&wrong_parent.assess()).contains(&"legacy-shape"));
    }

    #[test]
    fn legacy_verified_alias_and_retained_consumer_are_protected() {
        let mut evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 80, 2);
        evidence.artifacts = vec![artifact.clone()];
        evidence.observed_edges = vec![
            edge(
                evidence.fingerprint_dir.clone(),
                evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                evidence.fingerprint_dir.clone(),
                artifact.clone(),
                LegacyRole::Artifact,
            ),
        ];
        evidence.aliases = vec![alias(artifact, file(PROFILE, "libpkg.rlib", 80, 2))];
        let unit = actionable(evidence.assess());
        assert_eq!(
            unit.aliases[0].external,
            PathBuf::from("/target/debug/libpkg.rlib")
        );

        let mut retained_evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 81, 2);
        retained_evidence.artifacts = vec![artifact.clone()];
        retained_evidence.observed_edges = vec![
            edge(
                retained_evidence.fingerprint_dir.clone(),
                retained_evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                retained_evidence.fingerprint_dir.clone(),
                artifact,
                LegacyRole::Artifact,
            ),
        ];
        retained_evidence.retained = vec![retained(PROFILE, "bin/consumer", 81, 2)];
        let retained_unit = actionable(retained_evidence.assess());
        assert_eq!(
            retained_unit.protected_consumers,
            vec![PathBuf::from("/target/debug/bin/consumer")]
        );
    }

    #[test]
    fn legacy_alias_internal_file_must_have_all_links_observed() {
        let mut evidence = legacy();
        evidence.artifacts.clear();
        let member = file(
            PROFILE,
            ".fingerprint/pkg-aaaaaaaaaaaaaaaa/run-build-script-build-script-build.json",
            92,
            3,
        );
        evidence.fingerprint_members = vec![member.clone()];
        let build_dir = evidence.build_dir.clone().unwrap();
        evidence.observed_edges = vec![edge(
            evidence.fingerprint_dir.clone(),
            build_dir,
            LegacyRole::Build,
        )];
        evidence.aliases = vec![alias(member, file(PROFILE, "build-script-build", 92, 3))];
        assert!(
            diagnostic_codes(&evidence.assess()).contains(&"hardlink-incomplete"),
            "an aliased internal file with an unobserved third link must fail closed"
        );
    }

    #[test]
    fn legacy_alias_identity_mismatch_fails_closed() {
        let mut evidence = legacy();
        let artifact = file(PROFILE, "deps/libpkg-cccccccccccccccc.rlib", 82, 2);
        evidence.artifacts = vec![artifact.clone()];
        evidence.observed_edges = vec![
            edge(
                evidence.fingerprint_dir.clone(),
                evidence.build_dir.clone().unwrap(),
                LegacyRole::Build,
            ),
            edge(
                evidence.fingerprint_dir.clone(),
                artifact.clone(),
                LegacyRole::Artifact,
            ),
        ];
        evidence.aliases = vec![alias(artifact, file(PROFILE, "libpkg.rlib", 83, 2))];
        assert!(diagnostic_codes(&evidence.assess()).contains(&"alias-identity"));
    }

    #[test]
    fn legacy_retained_inside_group_and_symlink_are_diagnostic() {
        let mut inside = legacy();
        inside.retained = vec![retained(
            PROFILE,
            "build/pkg-bbbbbbbbbbbbbbbb/out/keep",
            90,
            1,
        )];
        assert!(diagnostic_codes(&inside.assess()).contains(&"retained-containment"));

        let mut symlink = legacy();
        symlink.artifacts = vec![
            ObservedPath::new(
                PROFILE,
                "deps/libpkg-cccccccccccccccc.rlib",
                ObservedKind::Symlink,
                id(91, 1),
            )
            .unwrap(),
        ];
        assert!(diagnostic_codes(&symlink.assess()).contains(&"legacy-symlink"));
    }

    #[test]
    fn legacy_incomplete_group_is_diagnostic() {
        let mut evidence = legacy();
        evidence.completeness =
            ObservationCompleteness::Incomplete("deps directory was unreadable".to_owned());
        assert!(diagnostic_codes(&evidence.assess()).contains(&"incomplete"));

        let mut fingerprint_only = legacy();
        fingerprint_only.build_dir = None;
        fingerprint_only.artifacts.clear();
        fingerprint_only.observed_edges.clear();
        assert!(
            diagnostic_codes(&fingerprint_only.assess()).contains(&"legacy-empty"),
            "a legacy candidate of only a fingerprint directory is not a whole unit"
        );
    }

    #[test]
    fn identity_coherence_rejects_changed_link_count() {
        let first = id(1, 2);
        let second = id(1, 3);
        assert!(first.same_file(second));
        assert!(!first.coherent_with(second));
    }
}
