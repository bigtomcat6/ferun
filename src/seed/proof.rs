//! Pure seed-reuse proof slice.
//!
//! This module answers one narrow question: given explicit evidence about how
//! a build unit was produced, may its outputs be seeded into another build
//! space without invoking rustc again? It deliberately does **not** read or
//! write the filesystem, clone artifacts, or adjust timestamps. Staging and
//! mtime policy belong to separate layers; this module only classifies proof.
//!
//! # Why mtimes are not proof
//!
//! Cargo's normal freshness check is a filesystem heuristic: source files are
//! compared against the mtime of a dep-info anchor, and outputs are compared
//! against dependency invocation stamps. That is insufficient for seed reuse:
//! a changed source whose mtime is backdated behind the cloned outputs looks
//! fresh even though it would produce different bytes, and two checkouts that
//! happen to contain the same source bytes now do not prove they contained
//! those bytes when an old output was produced. [`MtimeOrder`] exists only so
//! that tests and reports can *demonstrate* this trap; classification never
//! consults it.
//!
//! # What is required for reuse
//!
//! Every reusable unit needs [`Provenance`] captured while the build ran and
//! carrying an explicit [`CompleteAttestation`]:
//!
//! * the compiler toolchain identity and a digest of the complete option set;
//! * a positive [`Relocation::Attested`] claim for the actual compiler-visible
//!   paths, working directories, and outputs (a relative `.d` alone is not
//!   relocation proof);
//! * complete input, output, and environment sets, including native linker or
//!   static-archive inputs that rustc dep-info does not list;
//! * for every direct dependency edge, the exact artifact paths and build-time
//!   content digests the consumer read;
//! * env dependencies only when each entry is positively attested as a
//!   non-path, checkout-invariant value; an unattested relative value such as
//!   `ASSET=bundle` is never assumed safe;
//! * a unit kind that does not execute arbitrary code (`build.rs` runs are
//!   rejected, as are unknown units and unmodelled proc macros).
//!
//! Current observations have to enumerate the same complete sets, with the
//! provenance sets compared in both directions: a build-time input missing now
//! is a missing source, and a current input absent from the provenance is
//! unrecorded coverage that also invalidates. The same is true for outputs and
//! environment names. Dependency edges are checked against the selected donor
//! artifact's build-time *and* current bytes, so a consumer genuinely compiled
//! against leaf v1 cannot be reused when leaf v2 now occupies the same unit ID.
//!
//! Invalid units propagate to every transitive consumer. Self-edges and
//! multi-unit dependency cycles are rejected outright, and their consumers are
//! invalidated to a deterministic fixpoint.
//!
//! A Cargo fingerprint hash ([`UnitHash`]) may be supplied as an extra
//! consistency check, but it is never sufficient evidence on its own.
//!
//! # What the collector must still attest
//!
//! This slice is a *classifier*, not a proof collector. The following remain
//! external contracts and cannot be verified from the supplied structs:
//!
//! * **Build-time capture**: input/output digests and env values were captured
//!   while the unit was being produced (or against artifacts that provably
//!   came from that build), not computed after the fact.
//! * **Complete coverage**: the attested sets really are complete, including
//!   native linker/static-archive inputs and anything a build script or proc
//!   macro read. This slice refuses those unit kinds, but cannot discover an
//!   unmodelled one.
//! * **Dep-info binding**: if using a `.d` record, the collector must supply
//!   the complete, losslessly captured output targets from the same compiler
//!   invocation to [`parse_dep_info`]. Neither that record nor a match on its
//!   targets establishes complete coverage.
//! * **Relocation**: the collector positively verified compiler-visible paths,
//!   working directories, and output content do not embed checkout-dependent
//!   state, including debug/source paths and path-valued env reads.
//! * **Environment classification**: each allowed env value was independently
//!   established to be non-path and invariant across the seed destination.
//! * **Canonical containment**: source paths are canonical and do not traverse
//!   symlinks or reparse points outside [`ControlledSources`].
//! * **Toolchain/option identity**: the supplied identities are complete; this
//!   layer only compares them.
//! * **No unmodelled arbitrary code**: all build-script and proc-macro units
//!   are labelled [`UnitKind::BuildScript`] or [`UnitKind::Unknown`], never
//!   [`UnitKind::Verified`].
//!
//! # What this slice does not prove
//!
//! * Paths are compared lexically. Symlinks are not resolved.
//! * A Makefile-like `.d` file cannot losslessly represent all paths. This
//!   parser refuses unsupported rule shapes and requires independently
//!   recorded targets because malformed paths can look like ordinary rules.
//! * Registry and Git dependency immutability is not assumed. Absolute inputs
//!   outside the caller-supplied [`ControlledSources`] are rejected even when
//!   they live in a package cache.
//! * Dependency identity is the caller's [`UnitId`]. Binding to artifact
//!   digests protects against a rebuilt dependency under the same ID, but the
//!   ID must still identify the intended unit, features, target, and profile.
//!
//! The slice is intentionally not declared from `lib.rs` yet; it is a
//! standalone, std-only module exercised with
//! `rustc --edition=2024 --test src/seed/proof.rs` until the seed entrypoint
//! owns the module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Content digest supplied by the evidence collector. The proof layer never
/// hashes bytes itself and never invents a digest.
pub type Digest = [u8; 32];

// ---------------------------------------------------------------------------
// rustc dep-info parsing
// ---------------------------------------------------------------------------

/// Parser implementation for rustc's Makefile-like `.d` dep-info format.
///
/// rustc escapes spaces in paths as `\ ` and escapes `\\`, `\n`, and `\r`
/// inside `# env-dep:` comments. It writes one rule per emitted artifact plus
/// one phony rule for every source. Normal rustc output contains no comments
/// other than `# env-dep:`.
///
/// Raw newlines inside a path are not escaped, so a path can leak across lines
/// and masquerade as a comment or a phony rule. The parser therefore rejects
/// every unrecognised comment line and requires the phony-target set to equal
/// the source set exactly. Those grammar checks alone cannot detect a split
/// output path whose fragments both look like valid rules.
mod parser {
    use super::DepInfoError;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EnvDependency {
        pub name: String,
        /// `None` means the variable was unset at build time. `Some("")` means
        /// it was set to the empty string; the two cases are not interchangeable.
        pub value: Option<String>,
    }

    /// A corroborated dependency record, not an attestation of complete sets.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DepInfo {
        /// Target of the first rule that has prerequisites. For rustc output
        /// this is the dep-info file itself.
        pub target: PathBuf,
        /// Every target mentioned by a rule, in file order.
        pub targets: Vec<PathBuf>,
        /// Prerequisites from the first non-empty rule. All non-empty rules
        /// must agree, otherwise the file is rejected as ambiguous.
        pub sources: Vec<PathBuf>,
        /// `# env-dep:` declarations in file order, with duplicate identical
        /// declarations collapsed.
        pub env: Vec<EnvDependency>,
    }

    /// Parse dep-info only with the exact targets recorded independently from
    /// the same successful rustc invocation, including the `.d` path itself.
    /// Supply the original path spellings, in the compiler's path coordinate
    /// space; `other_targets` may be in any order. If the collector cannot
    /// capture those targets completely and losslessly, it must refuse reuse
    /// based on this record. Do not infer them from `.d` rules, Cargo-promoted
    /// artifacts, or an after-the-fact directory listing.
    pub fn parse_dep_info(
        bytes: &[u8],
        dep_info_target: &Path,
        other_targets: &[PathBuf],
    ) -> Result<DepInfo, DepInfoError> {
        let mut recorded = BTreeSet::new();
        for target in
            std::iter::once(dep_info_target).chain(other_targets.iter().map(PathBuf::as_path))
        {
            if !target.to_str().is_some_and(|name| {
                !name.is_empty()
                    && !name.starts_with('#')
                    && !name.starts_with(char::is_whitespace)
                    && !name.chars().any(char::is_control)
            }) {
                return Err(DepInfoError::NonRepresentableInvocationTarget);
            }
            // Path equality normalizes some spellings. Match the emitted names
            // exactly, and reject duplicate targets on either side.
            if !recorded.insert(target.as_os_str()) {
                return Err(DepInfoError::InvocationTargetsMismatch);
            }
        }

        let (info, output_targets) = parse(bytes)?;
        let parsed: BTreeSet<_> = output_targets.iter().map(|path| path.as_os_str()).collect();
        if info.target.as_os_str() != dep_info_target.as_os_str()
            || parsed.len() != output_targets.len()
            || parsed != recorded
        {
            return Err(DepInfoError::InvocationTargetsMismatch);
        }
        Ok(info)
    }

    #[cfg(test)]
    pub(super) fn parse_syntax(bytes: &[u8]) -> Result<DepInfo, DepInfoError> {
        parse(bytes).map(|(info, _)| info)
    }

    fn parse(bytes: &[u8]) -> Result<(DepInfo, Vec<PathBuf>), DepInfoError> {
        let text = std::str::from_utf8(bytes).map_err(|_| DepInfoError::NonUtf8)?;
        parse_text(text)
    }

    fn parse_text(text: &str) -> Result<(DepInfo, Vec<PathBuf>), DepInfoError> {
        let mut targets = Vec::new();
        let mut source_rules: Vec<(usize, PathBuf, Vec<PathBuf>)> = Vec::new();
        let mut phony_targets: BTreeSet<PathBuf> = BTreeSet::new();
        let mut env: Vec<EnvDependency> = Vec::new();
        let mut previous_was_blank = true;
        let mut env_started = false;

        for (index, raw_line) in text.split('\n').enumerate() {
            let line_number = index + 1;
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                previous_was_blank = true;
                continue;
            }
            let preceded_by_blank = previous_was_blank;
            previous_was_blank = false;
            if line.starts_with(char::is_whitespace) {
                // rustc starts rules and comments at column zero. A leading
                // space almost always means a raw newline split a path.
                return Err(DepInfoError::UnexpectedIndentation { line: line_number });
            }
            if let Some(rest) = line.strip_prefix("# env-dep:") {
                if !env_started && !preceded_by_blank {
                    return Err(DepInfoError::UnexpectedEnvPosition { line: line_number });
                }
                env_started = true;
                let entry = parse_env(rest, line_number)?;
                if let Some(existing) = env.iter().find(|existing| existing.name == entry.name) {
                    if existing.value != entry.value {
                        return Err(DepInfoError::AmbiguousEnv {
                            name: entry.name,
                            line: line_number,
                        });
                    }
                } else {
                    env.push(entry);
                }
                continue;
            }
            if line.starts_with('#') {
                // Normal rustc output only uses `# env-dep:`. Everything else
                // (including `# env-var:`, `# checksum:`, or a path fragment
                // whose first byte was `#`) is unsupported.
                return Err(DepInfoError::UnsupportedComment { line: line_number });
            }
            if env_started {
                // rustc writes env-dep comments as a terminal block. A rule
                // after it cannot be trusted as a complete rule list.
                return Err(DepInfoError::RuleAfterEnv { line: line_number });
            }

            if let Some(pos) = line.find(": ") {
                let targets_text = &line[..pos];
                let sources_text = &line[pos + 2..];
                let rule_targets = parse_path_list(targets_text, line_number)?;
                if rule_targets.is_empty() {
                    return Err(DepInfoError::MissingTarget { line: line_number });
                }
                if rule_targets.len() != 1 {
                    return Err(DepInfoError::MultipleTargets { line: line_number });
                }
                let rule_sources = parse_path_list(sources_text, line_number)?;
                if rule_sources.is_empty() {
                    return Err(DepInfoError::MissingPrerequisites { line: line_number });
                }
                targets.push(rule_targets[0].clone());
                source_rules.push((
                    line_number,
                    rule_targets[0].clone(),
                    dedupe_paths(rule_sources),
                ));
            } else if let Some(target_text) = line.strip_suffix(':') {
                // A phony rule (`path/to/source.rs:`). It carries a target but
                // no dependencies; rustc emits one for every source path.
                let rule_targets = parse_path_list(target_text, line_number)?;
                if rule_targets.is_empty() {
                    return Err(DepInfoError::MissingTarget { line: line_number });
                }
                if rule_targets.len() != 1 {
                    return Err(DepInfoError::MultipleTargets { line: line_number });
                }
                phony_targets.insert(rule_targets[0].clone());
                targets.push(rule_targets[0].clone());
            } else {
                return Err(DepInfoError::MissingSeparator { line: line_number });
            }
        }

        let Some((_, target, sources)) = source_rules.first() else {
            return Err(DepInfoError::NoSources);
        };
        for (line, _, other) in source_rules.iter().skip(1) {
            if other != sources {
                return Err(DepInfoError::AmbiguousRules { line: *line });
            }
        }
        let source_set: BTreeSet<&PathBuf> = sources.iter().collect();
        if phony_targets.iter().collect::<BTreeSet<_>>() != source_set {
            return Err(DepInfoError::PhonyMismatch);
        }

        let info = DepInfo {
            target: target.clone(),
            targets,
            sources: sources.clone(),
            env,
        };
        let output_targets = source_rules
            .into_iter()
            .map(|(_, target, _)| target)
            .collect();
        Ok((info, output_targets))
    }

    fn parse_env(rest: &str, line: usize) -> Result<EnvDependency, DepInfoError> {
        let mut parts = rest.splitn(2, '=');
        let name = parts.next().unwrap_or_default();
        if name.is_empty() {
            return Err(DepInfoError::MissingEnvName { line });
        }
        let name = unescape_env(name, line)?;
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(DepInfoError::NonRepresentableEnvName { line });
        }
        let value = match parts.next() {
            Some(value) => {
                if value.contains('\0') || value.contains('\r') || value.contains('\n') {
                    // Raw line breaks/NUL are not part of rustc's escape syntax.
                    return Err(DepInfoError::NonRepresentableEnvValue { line });
                }
                Some(unescape_env(value, line)?)
            }
            None => None,
        };
        Ok(EnvDependency { name, value })
    }

    fn unescape_env(text: &str, line: usize) -> Result<String, DepInfoError> {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(_) => return Err(DepInfoError::UnknownEnvEscape { line }),
                None => return Err(DepInfoError::UnterminatedEnvEscape { line }),
            }
        }
        Ok(out)
    }

    /// Split a rustc path list. rustc escapes a space inside a path as `\ `;
    /// the parser joins the fragments back into one path. Backslashes that are
    /// not followed by a space are literal path bytes (rustc does not escape
    /// them). Tabs and other control bytes cannot be represented unambiguously
    /// because the format splits on whitespace, so they fail closed.
    fn parse_path_list(text: &str, line: usize) -> Result<Vec<PathBuf>, DepInfoError> {
        let mut paths = Vec::new();
        let mut current = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.peek() {
                    Some(' ') => {
                        chars.next();
                        current.push(' ');
                    }
                    Some(_) => current.push('\\'),
                    None => return Err(DepInfoError::TrailingEscape { line }),
                },
                ' ' => {
                    if !current.is_empty() {
                        paths.push(PathBuf::from(std::mem::take(&mut current)));
                    }
                }
                c if c.is_control() => {
                    return Err(DepInfoError::NonRepresentablePath { line });
                }
                c => current.push(c),
            }
        }
        if !current.is_empty() {
            paths.push(PathBuf::from(current));
        }
        for path in &paths {
            if path.as_os_str().is_empty() || path.to_str().is_none() {
                return Err(DepInfoError::NonRepresentablePath { line });
            }
            // rustc writes phony rules as `target:` and does not escape `:`.
            // A prerequisite ending in `:` is therefore ambiguous with a
            // phony target that contains `": "` in its path; fail closed.
            if path.to_str().is_some_and(|text| text.ends_with(':')) {
                return Err(DepInfoError::NonRepresentablePath { line });
            }
        }
        Ok(paths)
    }

    fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
        let mut seen = BTreeSet::new();
        paths
            .into_iter()
            .filter(|path| seen.insert(path.clone()))
            .collect()
    }
}

pub use parser::{DepInfo, EnvDependency, parse_dep_info};

/// Errors from parsing a rustc dep-info file. Every case is fail-closed: the
/// caller must not fabricate provenance from a file that produces one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepInfoError {
    NonUtf8,
    MissingTarget { line: usize },
    MultipleTargets { line: usize },
    MissingSeparator { line: usize },
    MissingPrerequisites { line: usize },
    AmbiguousRules { line: usize },
    PhonyMismatch,
    NonRepresentableInvocationTarget,
    InvocationTargetsMismatch,
    NoSources,
    UnexpectedIndentation { line: usize },
    UnexpectedEnvPosition { line: usize },
    RuleAfterEnv { line: usize },
    TrailingEscape { line: usize },
    NonRepresentablePath { line: usize },
    MissingEnvName { line: usize },
    NonRepresentableEnvName { line: usize },
    NonRepresentableEnvValue { line: usize },
    UnknownEnvEscape { line: usize },
    UnterminatedEnvEscape { line: usize },
    UnsupportedComment { line: usize },
    AmbiguousEnv { name: String, line: usize },
}

impl fmt::Display for DepInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonUtf8 => write!(f, "dep-info is not valid UTF-8"),
            Self::MissingTarget { line } => write!(f, "line {line}: rule has no target"),
            Self::MultipleTargets { line } => {
                write!(f, "line {line}: rule has more than one target")
            }
            Self::MissingSeparator { line } => {
                write!(f, "line {line}: expected a `target: source` rule")
            }
            Self::MissingPrerequisites { line } => {
                write!(f, "line {line}: an output rule has no prerequisites")
            }
            Self::AmbiguousRules { line } => write!(
                f,
                "line {line}: rule prerequisites disagree with the first rule"
            ),
            Self::PhonyMismatch => {
                write!(f, "phony target set does not exactly match the source set")
            }
            Self::NonRepresentableInvocationTarget => {
                write!(
                    f,
                    "a recorded compiler output target is not losslessly representable"
                )
            }
            Self::InvocationTargetsMismatch => {
                write!(
                    f,
                    "dep-info output rules do not exactly match the recorded compiler targets"
                )
            }
            Self::NoSources => write!(f, "dep-info has no rule with source prerequisites"),
            Self::UnexpectedIndentation { line } => {
                write!(
                    f,
                    "line {line}: leading whitespace is not valid rustc output"
                )
            }
            Self::UnexpectedEnvPosition { line } => {
                write!(f, "line {line}: env-dep block must follow a blank line")
            }
            Self::RuleAfterEnv { line } => {
                write!(f, "line {line}: rule after the terminal env-dep block")
            }
            Self::TrailingEscape { line } => {
                write!(f, "line {line}: trailing `\\` cannot be resolved")
            }
            Self::NonRepresentablePath { line } => {
                write!(f, "line {line}: path contains an unrepresentable byte")
            }
            Self::MissingEnvName { line } => write!(f, "line {line}: env-dep has no name"),
            Self::NonRepresentableEnvName { line } => {
                write!(f, "line {line}: env-dep name is not representable")
            }
            Self::NonRepresentableEnvValue { line } => {
                write!(f, "line {line}: env-dep value contains a raw control byte")
            }
            Self::UnknownEnvEscape { line } => {
                write!(f, "line {line}: env-dep value has an unknown escape")
            }
            Self::UnterminatedEnvEscape { line } => {
                write!(f, "line {line}: env-dep value ends with an escape")
            }
            Self::UnsupportedComment { line } => write!(
                f,
                "line {line}: unrecognised comment/ambiguous path fragment"
            ),
            Self::AmbiguousEnv { name, line } => write!(
                f,
                "line {line}: env-dep `{name}` is declared twice with different values"
            ),
        }
    }
}

impl std::error::Error for DepInfoError {}

// ---------------------------------------------------------------------------
// Cargo fingerprint hash parsing
// ---------------------------------------------------------------------------

/// A Cargo fingerprint hash: exactly 16 hex digits, which encode eight bytes.
///
/// Cargo writes the on-disk hash as the hex of `u64::to_le_bytes()`, so this
/// type preserves the eight bytes in wire order instead of imposing an
/// integer-endianness interpretation. Equality is the only operation the
/// proof layer needs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitHash([u8; 8]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashError {
    Empty,
    BadLength { length: usize },
    NotHex,
}

impl UnitHash {
    /// Parse a fingerprint hash file. One trailing line ending is accepted;
    /// any other whitespace, prefix, suffix, or 15/17-digit value is rejected.
    pub fn parse(text: &str) -> Result<Self, HashError> {
        let body = text.strip_suffix('\n').map_or(text, |without_newline| {
            without_newline
                .strip_suffix('\r')
                .unwrap_or(without_newline)
        });
        if body.is_empty() {
            return Err(HashError::Empty);
        }
        if body.len() != 16 {
            return Err(HashError::BadLength { length: body.len() });
        }
        let mut bytes = [0_u8; 8];
        for (index, chunk) in body.as_bytes().chunks_exact(2).enumerate() {
            let high = hex_nibble(chunk[0]).ok_or(HashError::NotHex)?;
            let low = hex_nibble(chunk[1]).ok_or(HashError::NotHex)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> [u8; 8] {
        self.0
    }

    /// The `u64` value whose little-endian bytes Cargo encoded as hex. Useful
    /// when comparing against the `deps` values in Cargo's fingerprint JSON.
    #[must_use]
    pub fn as_u64(&self) -> u64 {
        u64::from_le_bytes(self.0)
    }
}

impl fmt::Display for UnitHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for UnitHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnitHash({self})")
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Evidence model
// ---------------------------------------------------------------------------

/// Identifier for one build unit in the caller's graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitId(String);

impl UnitId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<&str> for UnitId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for UnitId {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// When the evidence was captured. Only evidence captured while producing the
/// output (or against artifacts provably from that build) may support reuse.
/// A digest taken afterwards only says what the bytes look like now and cannot
/// prove what the compiler consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceBasis {
    BuildTime,
    PostHoc,
}

/// Positive collector attestation that the adjacent complete sets really
/// enumerate everything the unit read or wrote for that specific unit.
///
/// The private field prevents construction from a partial source; the
/// collector must call [`CompleteAttestation::witnessed`] at the seam where it
/// actually observed the build. The bound unit ID is checked during
/// classification so the token cannot be copied onto a different unit. This is
/// an API contract, not cryptographic proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteAttestation {
    unit: UnitId,
}

impl CompleteAttestation {
    /// Record that a real build-time collector enumerated the complete sets
    /// for `unit`. A dep-info record, even after [`parse_dep_info`] corroborates
    /// its output targets, must not be used as an attestation of completeness.
    #[must_use]
    pub fn witnessed(unit: UnitId) -> Self {
        Self { unit }
    }

    #[must_use]
    pub fn unit(&self) -> &UnitId {
        &self.unit
    }
}

/// Whether a unit's complete input set can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    /// A normal rustc unit whose inputs rustc can enumerate and for which the
    /// collector attested complete coverage.
    Verified,
    /// A unit that runs a build script (or otherwise executes arbitrary code).
    /// Its reads are not fully enumerated by dep-info, so it is never reusable.
    BuildScript,
    /// The evidence collector could not classify the unit. Never reusable.
    Unknown,
}

/// Positive attestation that compiler-visible paths, working directories, and
/// outputs do not embed checkout-dependent state. A relative `.d` is not proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relocation {
    Attested,
    NotAttested,
}

/// Positive collector classification for one tracked environment dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvInvariant {
    /// The collector independently established that this specific value is
    /// non-path and invariant across seed destinations.
    NonPathInvariant,
    /// No positive invariant attestation; refuse reuse.
    Unattested,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvEvidence {
    pub name: String,
    /// `None` = unset at build time; `Some("")` = set to the empty string.
    pub value: Option<String>,
    pub invariant: EnvInvariant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputEvidence {
    pub path: PathBuf,
    pub digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputEvidence {
    pub path: PathBuf,
    pub digest: Digest,
}

/// One dependency artifact the consumer actually read, with the digest seen at
/// build time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DependencyArtifact {
    pub path: PathBuf,
    pub digest: Digest,
}

/// A direct dependency edge bound to the concrete artifact bytes read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyEdge {
    pub unit: UnitId,
    pub artifacts: Vec<DependencyArtifact>,
}

/// Independently attested complete build-time evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteEvidence {
    pub attestation: CompleteAttestation,
    /// Complete env set. Each allowed entry carries a positive invariant claim.
    pub env: Vec<EnvEvidence>,
    /// Complete input set, including non-`.d` linker/static-archive inputs.
    pub inputs: Vec<InputEvidence>,
    /// Complete output set with build-time content digests.
    pub outputs: Vec<OutputEvidence>,
    /// Exact direct dependency closure, each edge bound to artifact digests.
    pub dependencies: Vec<DependencyEdge>,
    /// Optional Cargo fingerprint hash. A consistency hint, never proof alone.
    pub fingerprint: Option<UnitHash>,
}

/// Build-time evidence for one unit, tied to the outputs it actually produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub basis: EvidenceBasis,
    pub kind: UnitKind,
    pub relocation: Relocation,
    /// Compiler identity, for example `rustc 1.91.1 (host triple ...)`.
    pub toolchain: String,
    /// Digest of the complete compiler option set (features, profile, flags,
    /// target, crate name, etc.). Its construction belongs to the caller.
    pub options: Digest,
    pub complete: CompleteEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvObservation {
    pub name: String,
    pub value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputObservation {
    pub path: PathBuf,
    /// `None` means the file is absent or could not be read; fail closed.
    pub digest: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputObservation {
    pub path: PathBuf,
    /// `None` means the artifact is absent or could not be read; fail closed.
    pub digest: Option<Digest>,
}

/// Whether the current observation enumerates the complete set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationCoverage {
    Complete,
    Partial,
}

/// The filesystem mtime relationship as observed now.
///
/// This is recorded for diagnostics and for demonstrating the backdating trap.
/// Classification must never consult it; Cargo's mtime freshness is not proof
/// of build inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MtimeOrder {
    /// Every input is older than the outputs (Cargo may call this fresh).
    InputsOlderThanOutputs,
    /// Some input is newer than an output.
    InputNewerThanOutput,
    /// Not measured.
    Unknown,
}

/// Current observations for one unit. These are compared against, never
/// substituted for, [`Provenance`].
///
/// With [`ObservationCoverage::Complete`] the sets are the full observed
/// coverage. Every env name, input path, output path, and dependency recorded
/// by the provenance has to be represented here, and every observed entry has
/// to be represented in the provenance. Missing entries are never assumed to
/// mean "unset" or "unchanged".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentUnit {
    pub toolchain: String,
    pub options: Digest,
    pub coverage: ObservationCoverage,
    pub env: Vec<EnvObservation>,
    pub inputs: Vec<InputObservation>,
    pub outputs: Vec<OutputObservation>,
    pub dependencies: Vec<UnitId>,
    pub fingerprint: Option<UnitHash>,
    pub mtimes: MtimeOrder,
}

/// One unit: its explicit provenance (or its absence) and its current state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    pub id: UnitId,
    pub provenance: Option<Provenance>,
    pub current: CurrentUnit,
}

// ---------------------------------------------------------------------------
// Controlled source roots
// ---------------------------------------------------------------------------

/// Roots that may contain source inputs. Absolute inputs outside these roots
/// are rejected even if a package cache considers them immutable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlledSources {
    roots: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlledSourcesError {
    Empty,
    RelativeRoot(PathBuf),
    NotNormalizable(PathBuf),
}

impl fmt::Display for ControlledSourcesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "no controlled source roots were supplied"),
            Self::RelativeRoot(path) => {
                write!(f, "controlled source root is not absolute: {path:?}")
            }
            Self::NotNormalizable(path) => {
                write!(f, "controlled source root cannot be normalised: {path:?}")
            }
        }
    }
}

impl std::error::Error for ControlledSourcesError {}

impl ControlledSources {
    /// Build a set of absolute, lexically normalised roots.
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Result<Self, ControlledSourcesError> {
        let mut normalised = BTreeSet::new();
        for root in roots {
            if !root.is_absolute() {
                return Err(ControlledSourcesError::RelativeRoot(root));
            }
            let path = normalize_lexically(&root)
                .ok_or_else(|| ControlledSourcesError::NotNormalizable(root.clone()))?;
            normalised.insert(path);
        }
        if normalised.is_empty() {
            return Err(ControlledSourcesError::Empty);
        }
        Ok(Self {
            roots: normalised.into_iter().collect(),
        })
    }

    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Relative inputs are accepted after lexical normalisation because they
    /// were recorded relative to the managed source root. Absolute inputs must
    /// normalise beneath one of the roots.
    #[must_use]
    pub fn accepts(&self, input: &Path) -> bool {
        if !input.is_absolute()
            && input
                .components()
                .any(|component| matches!(component, Component::Prefix(_)))
        {
            // A drive-relative Windows path is not anchored to a controlled root.
            return false;
        }
        let Some(normalised) = normalize_lexically(input) else {
            return false;
        };
        if input.is_absolute() {
            self.roots.iter().any(|root| normalised.starts_with(root))
        } else {
            !normalised.as_os_str().is_empty()
        }
    }
}

fn normalize_lexically(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// A stable, human-readable reason that a unit was not reused.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    MissingProvenance,
    PostHocEvidence,
    BuildScriptInputs,
    UnknownInputs,
    IncompleteProvenance,
    RelocationNotAttested,
    AttestationMismatch {
        attested: UnitId,
    },
    IncompleteObservation,
    AmbiguousProvenance {
        field: String,
    },
    AmbiguousObservation {
        field: String,
    },
    ToolchainChanged,
    OptionsChanged,
    EnvironmentNotRelocatable {
        name: String,
    },
    EnvironmentUnknown {
        name: String,
    },
    EnvironmentChanged {
        name: String,
    },
    UnrecordedEnvironment {
        name: String,
    },
    SourceNotRepresentable {
        path: PathBuf,
    },
    SourceOutsideControlledRoots {
        path: PathBuf,
    },
    SourceMissing {
        path: PathBuf,
    },
    SourceChanged {
        path: PathBuf,
    },
    UnrecordedInput {
        path: PathBuf,
    },
    OutputMissing {
        path: PathBuf,
    },
    OutputChanged {
        path: PathBuf,
    },
    UnrecordedOutput {
        path: PathBuf,
    },
    FingerprintChanged,
    UnboundDependency {
        unit: UnitId,
    },
    DependencyArtifactNotProduced {
        unit: UnitId,
        path: PathBuf,
    },
    DependencyArtifactMismatch {
        unit: UnitId,
        path: PathBuf,
    },
    DependencyArtifactMissing {
        unit: UnitId,
        path: PathBuf,
    },
    DependencyArtifactChanged {
        unit: UnitId,
        path: PathBuf,
    },
    DependencyGraphChanged {
        added: Vec<UnitId>,
        removed: Vec<UnitId>,
    },
    UnknownDependency {
        unit: UnitId,
    },
    DependencyInvalid {
        unit: UnitId,
    },
    DependencyCycle {
        members: Arc<[UnitId]>,
    },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingProvenance => {
                write!(f, "no build-time provenance exists for this unit")
            }
            Self::PostHocEvidence => write!(
                f,
                "evidence was captured after the build, not while producing the output"
            ),
            Self::BuildScriptInputs => {
                write!(
                    f,
                    "unit runs a build script with inputs rustc cannot enumerate"
                )
            }
            Self::UnknownInputs => {
                write!(f, "unit has unknown or unenumerated inputs")
            }
            Self::IncompleteProvenance => {
                write!(f, "provenance is incomplete")
            }
            Self::RelocationNotAttested => {
                write!(f, "relocation invariance was not positively attested")
            }
            Self::AttestationMismatch { attested } => write!(
                f,
                "complete-set attestation names unit `{attested}`, not this unit"
            ),
            Self::IncompleteObservation => {
                write!(
                    f,
                    "current observation does not enumerate complete coverage"
                )
            }
            Self::AmbiguousProvenance { field } => {
                write!(f, "provenance is ambiguous for {field}")
            }
            Self::AmbiguousObservation { field } => {
                write!(f, "current observation is ambiguous for {field}")
            }
            Self::ToolchainChanged => {
                write!(f, "toolchain differs from the one that produced the output")
            }
            Self::OptionsChanged => {
                write!(
                    f,
                    "compiler options differ from the ones that produced the output"
                )
            }
            Self::EnvironmentNotRelocatable { name } => {
                write!(
                    f,
                    "environment dependency `{name}` is not positively attested non-path"
                )
            }
            Self::EnvironmentUnknown { name } => {
                write!(f, "environment dependency `{name}` was not observed now")
            }
            Self::EnvironmentChanged { name } => {
                write!(f, "environment dependency `{name}` differs from build time")
            }
            Self::UnrecordedEnvironment { name } => {
                write!(f, "current environment `{name}` is absent from provenance")
            }
            Self::SourceNotRepresentable { path } => {
                write!(f, "source path is not representable: {path:?}")
            }
            Self::SourceOutsideControlledRoots { path } => {
                write!(f, "source path is outside controlled sources: {path:?}")
            }
            Self::SourceMissing { path } => {
                write!(f, "source input is missing or unreadable: {path:?}")
            }
            Self::SourceChanged { path } => {
                write!(f, "source input changed since the build: {path:?}")
            }
            Self::UnrecordedInput { path } => {
                write!(f, "current input is absent from provenance: {path:?}")
            }
            Self::OutputMissing { path } => {
                write!(f, "recorded output is missing or unreadable: {path:?}")
            }
            Self::OutputChanged { path } => {
                write!(f, "recorded output changed since the build: {path:?}")
            }
            Self::UnrecordedOutput { path } => {
                write!(f, "current output is absent from provenance: {path:?}")
            }
            Self::FingerprintChanged => {
                write!(f, "Cargo fingerprint hash differs from the recorded one")
            }
            Self::UnboundDependency { unit } => {
                write!(f, "dependency `{unit}` has no artifact digest binding")
            }
            Self::DependencyArtifactNotProduced { unit, path } => write!(
                f,
                "dependency `{unit}` did not produce recorded artifact {path:?}"
            ),
            Self::DependencyArtifactMismatch { unit, path } => write!(
                f,
                "consumer recorded different build-time bytes for `{unit}` artifact {path:?}"
            ),
            Self::DependencyArtifactMissing { unit, path } => {
                write!(f, "dependency `{unit}` artifact is missing now: {path:?}")
            }
            Self::DependencyArtifactChanged { unit, path } => {
                write!(f, "dependency `{unit}` artifact changed now: {path:?}")
            }
            Self::DependencyGraphChanged { added, removed } => {
                write!(f, "dependency closure changed")?;
                if !added.is_empty() {
                    write!(f, "; added {added:?}")?;
                }
                if !removed.is_empty() {
                    write!(f, "; removed {removed:?}")?;
                }
                Ok(())
            }
            Self::UnknownDependency { unit } => {
                write!(f, "dependency `{unit}` is absent from the proof set")
            }
            Self::DependencyInvalid { unit } => {
                write!(f, "dependency `{unit}` is not reusable")
            }
            Self::DependencyCycle { members } => {
                write!(f, "dependency cycle rejected: {members:?}")
            }
        }
    }
}

/// The per-unit classification result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnitDecision {
    Reuse { unit: UnitId },
    Invalidate { unit: UnitId, reasons: Vec<Reason> },
}

impl UnitDecision {
    #[must_use]
    pub fn unit(&self) -> &UnitId {
        match self {
            Self::Reuse { unit } | Self::Invalidate { unit, .. } => unit,
        }
    }

    #[must_use]
    pub fn is_reusable(&self) -> bool {
        matches!(self, Self::Reuse { .. })
    }

    #[must_use]
    pub fn reasons(&self) -> &[Reason] {
        match self {
            Self::Reuse { .. } => &[],
            Self::Invalidate { reasons, .. } => reasons,
        }
    }
}

/// Hard errors that prevent producing a per-unit answer at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifyError {
    DuplicateUnit(UnitId),
}

impl fmt::Display for ClassifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateUnit(unit) => {
                write!(f, "unit `{unit}` appears more than once in the proof set")
            }
        }
    }
}

impl std::error::Error for ClassifyError {}

/// Classify every unit, rejecting cycles and propagating invalidation to all
/// transitive consumers.
///
/// The result has one decision per input unit, in input order. Invalid units
/// carry their complete sorted reason list. Duplicate unit identifiers are
/// rejected because the graph would be ambiguous; every other fault is a
/// per-unit fail-closed reason. Cycles are not usable: self-edges and
/// multi-unit SCCs invalidate their members, and dependent closures follow.
pub fn classify_units(
    units: &[Unit],
    sources: &ControlledSources,
) -> Result<Vec<UnitDecision>, ClassifyError> {
    let mut index: BTreeMap<UnitId, usize> = BTreeMap::new();
    for (position, unit) in units.iter().enumerate() {
        if index.insert(unit.id.clone(), position).is_some() {
            return Err(ClassifyError::DuplicateUnit(unit.id.clone()));
        }
    }

    let cycle_reasons = cycle_reasons(units, &index);
    let mut reasons: Vec<Vec<Reason>> = units
        .iter()
        .enumerate()
        .map(|(position, _unit)| {
            let mut reasons = direct_reasons(units, position, sources, &index);
            if let Some(reason) = &cycle_reasons[position] {
                reasons.push(reason.clone());
            }
            reasons
        })
        .collect();
    let mut invalid: Vec<bool> = reasons.iter().map(|reasons| !reasons.is_empty()).collect();

    // Propagate invalidation along the observed (current) dependency edges.
    // Repeat to a fixpoint so a change deep in the closure reaches every
    // transitive consumer. Cycles are already invalid, so their consumers
    // follow in the next round.
    loop {
        let mut changed = false;
        for (position, unit) in units.iter().enumerate() {
            if invalid[position] {
                continue;
            }
            let mut invalid_dependencies: Vec<UnitId> = unit
                .current
                .dependencies
                .iter()
                .filter(|dependency| {
                    index
                        .get(dependency)
                        .is_some_and(|&dependency_position| invalid[dependency_position])
                })
                .cloned()
                .collect();
            invalid_dependencies.sort();
            invalid_dependencies.dedup();
            if !invalid_dependencies.is_empty() {
                for dependency in invalid_dependencies {
                    reasons[position].push(Reason::DependencyInvalid { unit: dependency });
                }
                invalid[position] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Final reason completion: an invalid unit that was marked in an early
    // round may have skipped dependencies that became invalid later. Add every
    // invalid current dependency to every invalid unit so the reason set is
    // independent of unit order and round timing.
    for (position, unit) in units.iter().enumerate() {
        if !invalid[position] {
            continue;
        }
        let mut invalid_dependencies: Vec<UnitId> = unit
            .current
            .dependencies
            .iter()
            .filter(|dependency| {
                index
                    .get(dependency)
                    .is_some_and(|&dependency_position| invalid[dependency_position])
            })
            .cloned()
            .collect();
        invalid_dependencies.sort();
        invalid_dependencies.dedup();
        for dependency in invalid_dependencies {
            reasons[position].push(Reason::DependencyInvalid { unit: dependency });
        }
    }

    let mut decisions = Vec::with_capacity(units.len());
    for (position, unit) in units.iter().enumerate() {
        reasons[position].sort();
        reasons[position].dedup();
        decisions.push(if invalid[position] {
            UnitDecision::Invalidate {
                unit: unit.id.clone(),
                reasons: std::mem::take(&mut reasons[position]),
            }
        } else {
            UnitDecision::Reuse {
                unit: unit.id.clone(),
            }
        });
    }
    Ok(decisions)
}

fn direct_reasons(
    units: &[Unit],
    position: usize,
    sources: &ControlledSources,
    index: &BTreeMap<UnitId, usize>,
) -> Vec<Reason> {
    let unit = &units[position];
    let Some(provenance) = &unit.provenance else {
        return vec![Reason::MissingProvenance];
    };
    let mut reasons = Vec::new();

    if provenance.basis != EvidenceBasis::BuildTime {
        reasons.push(Reason::PostHocEvidence);
    }
    match provenance.kind {
        UnitKind::Verified => {}
        UnitKind::BuildScript => reasons.push(Reason::BuildScriptInputs),
        UnitKind::Unknown => reasons.push(Reason::UnknownInputs),
    }
    if provenance.relocation != Relocation::Attested {
        reasons.push(Reason::RelocationNotAttested);
    }
    if provenance.complete.attestation.unit() != &unit.id {
        reasons.push(Reason::AttestationMismatch {
            attested: provenance.complete.attestation.unit().clone(),
        });
    }
    if unit.current.coverage != ObservationCoverage::Complete {
        reasons.push(Reason::IncompleteObservation);
    }
    if provenance.toolchain.is_empty()
        || provenance.complete.inputs.is_empty()
        || provenance.complete.outputs.is_empty()
    {
        reasons.push(Reason::IncompleteProvenance);
    }

    if provenance.toolchain != unit.current.toolchain {
        reasons.push(Reason::ToolchainChanged);
    }
    if provenance.options != unit.current.options {
        reasons.push(Reason::OptionsChanged);
    }

    check_environment(unit, provenance, &mut reasons);
    check_input_sets(unit, provenance, sources, &mut reasons);
    check_output_sets(unit, provenance, &mut reasons);
    check_fingerprint(unit, provenance, &mut reasons);
    check_dependency_edges(units, unit, provenance, index, &mut reasons);

    reasons
}

fn check_environment(unit: &Unit, provenance: &Provenance, reasons: &mut Vec<Reason>) {
    let mut recorded: BTreeMap<String, &EnvEvidence> = BTreeMap::new();
    for env in &provenance.complete.env {
        if env.name.is_empty() || env.name.chars().any(char::is_control) {
            reasons.push(Reason::AmbiguousProvenance {
                field: format!("environment name {:?}", env.name),
            });
            continue;
        }
        if let Some(previous) = recorded.insert(env.name.clone(), env)
            && (previous.value != env.value || previous.invariant != env.invariant)
        {
            reasons.push(Reason::AmbiguousProvenance {
                field: format!("environment variable {}", env.name),
            });
        }
    }

    let mut observed: BTreeMap<String, &EnvObservation> = BTreeMap::new();
    for env in &unit.current.env {
        if let Some(previous) = observed.insert(env.name.clone(), env)
            && previous.value != env.value
        {
            reasons.push(Reason::AmbiguousObservation {
                field: format!("environment variable {}", env.name),
            });
        }
    }

    for (name, evidence) in &recorded {
        // Default deny: only a positive non-path invariant attestation is usable.
        // A relative value such as `ASSET=bundle` is not safe by shape alone.
        let safe = evidence.invariant == EnvInvariant::NonPathInvariant
            && !path_like_env_name(name)
            && !evidence.value.as_deref().is_some_and(path_like_env_value);
        if !safe {
            reasons.push(Reason::EnvironmentNotRelocatable { name: name.clone() });
        }
        match observed.get(name) {
            None => reasons.push(Reason::EnvironmentUnknown { name: name.clone() }),
            Some(current) if current.value != evidence.value => {
                reasons.push(Reason::EnvironmentChanged { name: name.clone() });
            }
            Some(_) => {}
        }
    }
    for name in observed.keys() {
        if !recorded.contains_key(name) {
            reasons.push(Reason::UnrecordedEnvironment { name: name.clone() });
        }
    }
}

fn check_input_sets(
    unit: &Unit,
    provenance: &Provenance,
    sources: &ControlledSources,
    reasons: &mut Vec<Reason>,
) {
    let mut recorded: BTreeMap<PathBuf, Digest> = BTreeMap::new();
    for input in &provenance.complete.inputs {
        if let Some(previous) = recorded.insert(input.path.clone(), input.digest)
            && previous != input.digest
        {
            reasons.push(Reason::AmbiguousProvenance {
                field: format!("input {:?}", input.path),
            });
        }
    }

    let mut observed: BTreeMap<PathBuf, Option<Digest>> = BTreeMap::new();
    for input in &unit.current.inputs {
        if let Some(previous) = observed.insert(input.path.clone(), input.digest)
            && previous != input.digest
        {
            reasons.push(Reason::AmbiguousObservation {
                field: format!("input {:?}", input.path),
            });
        }
    }

    for (path, digest) in &recorded {
        if !representable_path(path) {
            reasons.push(Reason::SourceNotRepresentable { path: path.clone() });
            continue;
        }
        if !sources.accepts(path) {
            reasons.push(Reason::SourceOutsideControlledRoots { path: path.clone() });
            continue;
        }
        match observed.get(path) {
            None | Some(None) => reasons.push(Reason::SourceMissing { path: path.clone() }),
            Some(Some(current)) if current != digest => {
                reasons.push(Reason::SourceChanged { path: path.clone() });
            }
            Some(Some(_)) => {}
        }
    }
    for path in observed.keys() {
        if !recorded.contains_key(path) {
            reasons.push(Reason::UnrecordedInput { path: path.clone() });
        }
    }
}

fn check_output_sets(unit: &Unit, provenance: &Provenance, reasons: &mut Vec<Reason>) {
    let mut recorded: BTreeMap<PathBuf, Digest> = BTreeMap::new();
    for output in &provenance.complete.outputs {
        if let Some(previous) = recorded.insert(output.path.clone(), output.digest)
            && previous != output.digest
        {
            reasons.push(Reason::AmbiguousProvenance {
                field: format!("output {:?}", output.path),
            });
        }
    }

    let mut observed: BTreeMap<PathBuf, Option<Digest>> = BTreeMap::new();
    for output in &unit.current.outputs {
        if let Some(previous) = observed.insert(output.path.clone(), output.digest)
            && previous != output.digest
        {
            reasons.push(Reason::AmbiguousObservation {
                field: format!("output {:?}", output.path),
            });
        }
    }

    for (path, digest) in &recorded {
        match observed.get(path) {
            None | Some(None) => reasons.push(Reason::OutputMissing { path: path.clone() }),
            Some(Some(current)) if current != digest => {
                reasons.push(Reason::OutputChanged { path: path.clone() });
            }
            Some(Some(_)) => {}
        }
    }
    for path in observed.keys() {
        if !recorded.contains_key(path) {
            reasons.push(Reason::UnrecordedOutput { path: path.clone() });
        }
    }
}

fn check_fingerprint(unit: &Unit, provenance: &Provenance, reasons: &mut Vec<Reason>) {
    if let (Some(recorded), Some(current)) =
        (provenance.complete.fingerprint, unit.current.fingerprint)
        && recorded != current
    {
        reasons.push(Reason::FingerprintChanged);
    }
}

fn check_dependency_edges(
    units: &[Unit],
    unit: &Unit,
    provenance: &Provenance,
    index: &BTreeMap<UnitId, usize>,
    reasons: &mut Vec<Reason>,
) {
    let mut recorded_edges: BTreeMap<UnitId, &DependencyEdge> = BTreeMap::new();
    for edge in &provenance.complete.dependencies {
        if recorded_edges.insert(edge.unit.clone(), edge).is_some() {
            reasons.push(Reason::AmbiguousProvenance {
                field: format!("dependency edge {}", edge.unit),
            });
        }
    }

    let mut current_dependencies: BTreeSet<UnitId> = BTreeSet::new();
    for dependency in &unit.current.dependencies {
        current_dependencies.insert(dependency.clone());
    }
    let recorded_dependency_set: BTreeSet<UnitId> = recorded_edges.keys().cloned().collect();

    if recorded_dependency_set != current_dependencies {
        reasons.push(Reason::DependencyGraphChanged {
            added: current_dependencies
                .difference(&recorded_dependency_set)
                .cloned()
                .collect(),
            removed: recorded_dependency_set
                .difference(&current_dependencies)
                .cloned()
                .collect(),
        });
    }

    for (dependency, edge) in &recorded_edges {
        if edge.artifacts.is_empty() {
            reasons.push(Reason::UnboundDependency {
                unit: dependency.clone(),
            });
        }
        let mut artifacts: BTreeMap<PathBuf, Digest> = BTreeMap::new();
        for artifact in &edge.artifacts {
            if let Some(previous) = artifacts.insert(artifact.path.clone(), artifact.digest)
                && previous != artifact.digest
            {
                reasons.push(Reason::AmbiguousProvenance {
                    field: format!("dependency artifact {:?}", artifact.path),
                });
            }
        }

        let Some(&donor_position) = index.get(dependency) else {
            reasons.push(Reason::UnknownDependency {
                unit: dependency.clone(),
            });
            continue;
        };
        let donor = &units[donor_position];
        let donor_outputs: BTreeMap<PathBuf, Digest> = donor
            .provenance
            .as_ref()
            .map(|provenance| {
                provenance
                    .complete
                    .outputs
                    .iter()
                    .map(|output| (output.path.clone(), output.digest))
                    .collect()
            })
            .unwrap_or_default();
        let donor_current: BTreeMap<PathBuf, Option<Digest>> = donor
            .current
            .outputs
            .iter()
            .map(|output| (output.path.clone(), output.digest))
            .collect();

        for (path, digest) in &artifacts {
            let Some(donor_digest) = donor_outputs.get(path) else {
                reasons.push(Reason::DependencyArtifactNotProduced {
                    unit: dependency.clone(),
                    path: path.clone(),
                });
                continue;
            };
            if donor_digest != digest {
                reasons.push(Reason::DependencyArtifactMismatch {
                    unit: dependency.clone(),
                    path: path.clone(),
                });
                continue;
            }
            match donor_current.get(path) {
                None | Some(None) => reasons.push(Reason::DependencyArtifactMissing {
                    unit: dependency.clone(),
                    path: path.clone(),
                }),
                Some(Some(current)) if current != digest => {
                    reasons.push(Reason::DependencyArtifactChanged {
                        unit: dependency.clone(),
                        path: path.clone(),
                    });
                }
                Some(Some(_)) => {}
            }
        }
    }
}

/// Detect self-edges and multi-unit SCCs over the union of the recorded and
/// current dependency graphs. SCCs are computed deterministically with
/// Kosaraju's algorithm using sorted node and adjacency order.
fn cycle_reasons(units: &[Unit], index: &BTreeMap<UnitId, usize>) -> Vec<Option<Reason>> {
    let node_count = units.len();
    let mut adjacency: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
    let mut self_edges = vec![false; node_count];
    for (position, unit) in units.iter().enumerate() {
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        if let Some(provenance) = &unit.provenance {
            for edge in &provenance.complete.dependencies {
                if let Some(&target) = index.get(&edge.unit) {
                    targets.insert(target);
                }
            }
        }
        for dependency in &unit.current.dependencies {
            if let Some(&target) = index.get(dependency) {
                targets.insert(target);
            }
        }
        for target in targets {
            if target == position {
                self_edges[position] = true;
            } else {
                adjacency[position].insert(target);
            }
        }
    }

    let mut order = Vec::with_capacity(node_count);
    let mut visited = vec![false; node_count];
    let mut visits = Vec::new();
    for start in 0..node_count {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        visits.push((start, adjacency[start].iter()));
        while let Some((node, targets)) = visits.last_mut() {
            // Retain the edge cursor until all descendants have finished.
            if let Some(&next) = targets.next() {
                if !visited[next] {
                    visited[next] = true;
                    visits.push((next, adjacency[next].iter()));
                }
            } else {
                order.push(*node);
                visits.pop();
            }
        }
    }

    let mut reverse_adjacency: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
    for (source, targets) in adjacency.iter().enumerate() {
        for target in targets {
            reverse_adjacency[*target].insert(source);
        }
    }

    let mut reasons = vec![None; node_count];
    visited.fill(false);
    let mut pending = Vec::new();
    let mut members = Vec::new();
    for start in order.into_iter().rev() {
        if visited[start] {
            continue;
        }
        members.clear();
        visited[start] = true;
        pending.push(start);
        while let Some(node) = pending.pop() {
            members.push(node);
            for &next in reverse_adjacency[node].iter().rev() {
                if !visited[next] {
                    visited[next] = true;
                    pending.push(next);
                }
            }
        }
        if members.len() < 2 {
            continue;
        }
        let mut member_ids: Vec<UnitId> = members
            .iter()
            .map(|&member| units[member].id.clone())
            .collect();
        member_ids.sort();
        // Share the member list so reporting a large SCC costs linear space.
        let cycle = Reason::DependencyCycle {
            members: member_ids.into(),
        };
        for &member in &members {
            reasons[member] = Some(cycle.clone());
        }
    }
    // A self-edge is a one-node cycle only when the graph has that edge; keep
    // the reason specific to the unit so it sorts and reports plainly. A
    // self-edge inside a larger SCC is already covered by that SCC's reason.
    for (position, has_self_edge) in self_edges.into_iter().enumerate() {
        if has_self_edge && reasons[position].is_none() {
            reasons[position] = Some(Reason::DependencyCycle {
                members: Arc::from([units[position].id.clone()]),
            });
        }
    }
    reasons
}

fn representable_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    !text.is_empty() && !text.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn path_like_env_name(name: &str) -> bool {
    matches!(
        name,
        "OUT_DIR"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "CARGO_TARGET_DIR"
            | "CARGO_HOME"
            | "RUSTUP_HOME"
            | "CARGO"
            | "RUSTC"
            | "RUSTDOC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "LD_LIBRARY_PATH"
            | "DYLD_LIBRARY_PATH"
            | "PATH"
    ) || name.ends_with("_DIR")
        || name.ends_with("_PATH")
        || name.ends_with("_ROOT")
        || name.ends_with("_FILE")
}

fn path_like_env_value(value: &str) -> bool {
    let path = Path::new(value);
    if path.is_absolute() {
        return true;
    }
    // A URL is a value, not a filesystem path. Other values containing path
    // separators (including Windows separators) are treated conservatively as
    // paths because they can differ across checkouts.
    if value.contains("://") {
        return false;
    }
    value.contains('/') || value.contains('\\')
}

#[cfg(test)]
mod tests {
    use super::*;
    use parser::parse_syntax;

    fn digest(byte: u8) -> Digest {
        [byte; 32]
    }

    fn sources() -> ControlledSources {
        ControlledSources::new([PathBuf::from("/work")]).unwrap()
    }

    fn env_evidence(name: &str, value: Option<&str>, invariant: EnvInvariant) -> EnvEvidence {
        EnvEvidence {
            name: name.to_owned(),
            value: value.map(str::to_owned),
            invariant,
        }
    }

    fn env_observation(name: &str, value: Option<&str>) -> EnvObservation {
        EnvObservation {
            name: name.to_owned(),
            value: value.map(str::to_owned),
        }
    }

    fn provenance_for(id: &str) -> Provenance {
        Provenance {
            basis: EvidenceBasis::BuildTime,
            kind: UnitKind::Verified,
            relocation: Relocation::Attested,
            toolchain: "rustc 1.91.1".to_owned(),
            options: digest(0x11),
            complete: CompleteEvidence {
                attestation: CompleteAttestation::witnessed(UnitId::new(id)),
                env: Vec::new(),
                inputs: vec![InputEvidence {
                    path: PathBuf::from("src/lib.rs"),
                    digest: digest(0x22),
                }],
                outputs: vec![OutputEvidence {
                    path: PathBuf::from("target/debug/deps/libx.rlib"),
                    digest: digest(0x33),
                }],
                dependencies: Vec::new(),
                fingerprint: None,
            },
        }
    }

    fn current_from(provenance: &Provenance) -> CurrentUnit {
        CurrentUnit {
            toolchain: provenance.toolchain.clone(),
            options: provenance.options,
            coverage: ObservationCoverage::Complete,
            env: provenance
                .complete
                .env
                .iter()
                .map(|env| env_observation(&env.name, env.value.as_deref()))
                .collect(),
            inputs: provenance
                .complete
                .inputs
                .iter()
                .map(|input| InputObservation {
                    path: input.path.clone(),
                    digest: Some(input.digest),
                })
                .collect(),
            outputs: provenance
                .complete
                .outputs
                .iter()
                .map(|output| OutputObservation {
                    path: output.path.clone(),
                    digest: Some(output.digest),
                })
                .collect(),
            dependencies: provenance
                .complete
                .dependencies
                .iter()
                .map(|edge| edge.unit.clone())
                .collect(),
            fingerprint: provenance.complete.fingerprint,
            mtimes: MtimeOrder::Unknown,
        }
    }

    fn proven_unit(id: &str) -> Unit {
        let provenance = provenance_for(id);
        Unit {
            id: UnitId::new(id),
            current: current_from(&provenance),
            provenance: Some(provenance),
        }
    }

    fn set_output(unit: &mut Unit, path: &str, digest_value: Digest) {
        let path = PathBuf::from(path);
        let provenance = unit.provenance.as_mut().unwrap();
        provenance.complete.outputs = vec![OutputEvidence {
            path: path.clone(),
            digest: digest_value,
        }];
        unit.current.outputs = vec![OutputObservation {
            path,
            digest: Some(digest_value),
        }];
    }

    fn attach_dependency(
        consumer: &mut Unit,
        donor: &Unit,
        artifact_path: &str,
        edge_digest: Digest,
    ) {
        let edge = DependencyEdge {
            unit: donor.id.clone(),
            artifacts: vec![DependencyArtifact {
                path: PathBuf::from(artifact_path),
                digest: edge_digest,
            }],
        };
        let provenance = consumer.provenance.as_mut().unwrap();
        provenance.complete.dependencies = vec![edge];
        consumer.current.dependencies = vec![donor.id.clone()];
    }

    fn classify_one(unit: &Unit) -> UnitDecision {
        classify_units(std::slice::from_ref(unit), &sources())
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    }

    fn decision<'a>(decisions: &'a [UnitDecision], id: &str) -> &'a UnitDecision {
        decisions
            .iter()
            .find(|decision| decision.unit().as_str() == id)
            .unwrap_or_else(|| panic!("missing decision for {id}"))
    }

    fn assert_invalid(decision: &UnitDecision, expected: &Reason) {
        match decision {
            UnitDecision::Invalidate { reasons, .. } => {
                assert!(
                    reasons.contains(expected),
                    "expected {expected:?} in {reasons:?}"
                );
            }
            UnitDecision::Reuse { .. } => panic!("expected invalidation, got reuse"),
        }
    }

    fn assert_has_invalidating_reason(decision: &UnitDecision) {
        assert!(!decision.is_reusable(), "{decision:?}");
    }

    // ------------------------------------------------------------------
    // dep-info parser
    // ------------------------------------------------------------------

    #[test]
    fn corroborates_real_cargo_multi_rule_dep_info() {
        // Cargo build with rustc 1.91.1, rewriting only the fixture root.
        let text =
            b"/work/target/debug/deps/proof_fixture-e95012bfb03ff6d5.d: src/lib.rs src/leaf.rs

/work/target/debug/deps/libproof_fixture-e95012bfb03ff6d5.rlib: src/lib.rs src/leaf.rs

/work/target/debug/deps/libproof_fixture-e95012bfb03ff6d5.rmeta: src/lib.rs src/leaf.rs

src/lib.rs:
src/leaf.rs:

# env-dep:PROOF_FIXTURE_MODE=stable
";
        // Independent rustc artifact events, in emission (not rule) order.
        let dep_info = Path::new("/work/target/debug/deps/proof_fixture-e95012bfb03ff6d5.d");
        let targets = [
            "/work/target/debug/deps/libproof_fixture-e95012bfb03ff6d5.rmeta",
            "/work/target/debug/deps/libproof_fixture-e95012bfb03ff6d5.rlib",
        ]
        .map(PathBuf::from);
        let parsed: DepInfo = parse_dep_info(text, dep_info, &targets).unwrap();
        assert_eq!(parsed.target, dep_info);
        assert_eq!(
            parsed.sources,
            ["src/lib.rs", "src/leaf.rs"].map(PathBuf::from)
        );
        assert_eq!(parsed.targets.len(), 5);
        assert_eq!(
            parsed.env,
            [EnvDependency {
                name: "PROOF_FIXTURE_MODE".to_owned(),
                value: Some("stable".to_owned()),
            }]
        );
    }

    #[test]
    fn rejects_real_rustc_output_target_split_into_two_rules() {
        // rustc 1.91.1, --emit with one dep-info target and one link target.
        // The compiler's artifact events name `plain.d` and the single link
        // artifact `decoy: plain.rs\n\nghost/link`.
        let text = b"plain.d: plain.rs\n\ndecoy: plain.rs\n\nghost/link: plain.rs\n\nplain.rs:\n";
        assert!(parse_syntax(text).is_ok());
        assert_eq!(
            parse_dep_info(
                text,
                Path::new("plain.d"),
                &[PathBuf::from("decoy: plain.rs\n\nghost/link")],
            ),
            Err(DepInfoError::NonRepresentableInvocationTarget)
        );
    }

    #[test]
    fn requires_exact_output_targets_not_including_phony_rules() {
        let text = b"x.d: a.rs\n\nobj/./x: a.rs\n\na.rs:\n";
        let dep_info = Path::new("x.d");
        assert!(parse_dep_info(text, dep_info, &[PathBuf::from("obj/./x")]).is_ok());
        for targets in [
            vec![],
            vec!["obj/x"], // Path equality alone considers this a match.
            vec!["a.rs"],
            vec!["obj/./x", "a.rs"],
            vec!["obj/./x", "obj/./x"],
        ] {
            let targets: Vec<_> = targets.into_iter().map(PathBuf::from).collect();
            assert_eq!(
                parse_dep_info(text, dep_info, &targets),
                Err(DepInfoError::InvocationTargetsMismatch)
            );
        }
        assert_eq!(
            parse_dep_info(text, Path::new("obj/./x"), &[PathBuf::from("x.d")]),
            Err(DepInfoError::InvocationTargetsMismatch)
        );
        assert_eq!(
            parse_dep_info(b"x.d: a.rs\n\nx.d: a.rs\n\na.rs:\n", dep_info, &[]),
            Err(DepInfoError::InvocationTargetsMismatch)
        );
    }

    #[test]
    fn unescapes_spaces_but_not_literal_backslashes() {
        let text = "x.d: dir/a\\ b.rs dir/c\\d.rs\n\ndir/a\\ b.rs:\ndir/c\\d.rs:\n";
        let parsed = parse_syntax(text.as_bytes()).unwrap();
        assert_eq!(parsed.target, PathBuf::from("x.d"));
        assert_eq!(
            parsed.sources,
            vec![PathBuf::from("dir/a b.rs"), PathBuf::from(r"dir/c\d.rs")]
        );
    }

    #[test]
    fn joins_continuation_fragments_and_repeated_escaped_spaces() {
        let parsed = parse_syntax(b"x.d: one\\ two three\n\none\\ two:\nthree:\n").unwrap();
        assert_eq!(
            parsed.sources,
            vec![PathBuf::from("one two"), PathBuf::from("three")]
        );

        let parsed = parse_syntax(b"x.d: a\\ \\ b.rs\n\na\\ \\ b.rs:\n").unwrap();
        assert_eq!(parsed.sources, vec![PathBuf::from("a  b.rs")]);
    }

    #[test]
    fn accepts_crlf_dep_info() {
        let parsed = parse_syntax(b"x.d: a.rs\r\n\r\na.rs:\r\n").unwrap();
        assert_eq!(parsed.sources, vec![PathBuf::from("a.rs")]);
    }

    #[test]
    fn rejects_trailing_escape() {
        assert_eq!(
            parse_syntax(b"x.d: foo\\\n"),
            Err(DepInfoError::TrailingEscape { line: 1 })
        );
    }

    #[test]
    fn parses_env_dep_escaping_and_unset_values() {
        let text =
            "x.d: a.rs\n\na.rs:\n\n# env-dep:FOO=a\\nb\\rc\\\\d\n# env-dep:BAR\n# env-dep:EMPTY=\n";
        let parsed = parse_syntax(text.as_bytes()).unwrap();
        assert_eq!(
            parsed.env,
            vec![
                EnvDependency {
                    name: "FOO".to_owned(),
                    value: Some("a\nb\rc\\d".to_owned()),
                },
                EnvDependency {
                    name: "BAR".to_owned(),
                    value: None,
                },
                EnvDependency {
                    name: "EMPTY".to_owned(),
                    value: Some(String::new()),
                },
            ]
        );
    }

    #[test]
    fn rejects_malformed_env_dep() {
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n\n# env-dep:FOO=\\q\n"),
            Err(DepInfoError::UnknownEnvEscape { line: 4 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n\n# env-dep:FOO=\\\n"),
            Err(DepInfoError::UnterminatedEnvEscape { line: 4 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n\n# env-dep:\n"),
            Err(DepInfoError::MissingEnvName { line: 4 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n\n# env-dep:A\\nB=x\n"),
            Err(DepInfoError::NonRepresentableEnvName { line: 4 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n\n# env-dep:FOO=a\n# env-dep:FOO=b\n"),
            Err(DepInfoError::AmbiguousEnv {
                name: "FOO".to_owned(),
                line: 5,
            })
        );
    }

    #[test]
    fn rejects_unsupported_comments_instead_of_dropping_them() {
        // Normal rustc output has no comments other than `# env-dep:`.
        // `# env-var:`, `# checksum:`, and arbitrary `#` path fragments all
        // fail closed because dropping them would lose evidence.
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\na.rs:\n# env-var:FOO=bar\n"),
            Err(DepInfoError::UnsupportedComment { line: 4 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\na.rs:\n# checksum:abc file_len:1 a.rs\n"),
            Err(DepInfoError::UnsupportedComment { line: 4 })
        );
    }

    #[test]
    fn rejects_env_blocks_without_the_rustc_terminal_shape() {
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n# env-dep:FOO=bar\n"),
            Err(DepInfoError::UnexpectedEnvPosition { line: 3 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\na.rs:\n\n# env-dep:FOO=bar\nextra: thing\n"),
            Err(DepInfoError::RuleAfterEnv { line: 6 })
        );
    }

    #[test]
    fn rejects_the_exact_rustc_newline_hash_hidden_shape() {
        // Real rustc output for a module path whose string is
        // `#[path = "#leaf\n#hidden"]`: the raw newline splits the prerequisite
        // across two lines and the continuation begins with `#`.
        let text =
            "x.d: /src/lib.rs /src/#leaf\n#hidden.rs\n\n/src/lib.rs:\n/src/#leaf\n#hidden.rs:\n";
        assert_eq!(
            parse_syntax(text.as_bytes()),
            Err(DepInfoError::UnsupportedComment { line: 2 })
        );

        // Only the phony side is affected in this arrangement; the first
        // fragment line no longer looks like a rule, so it fails as malformed
        // rather than being silently accepted.
        let text = "x.d: /src/lib.rs /src/#leaf\n\n/src/lib.rs:\n/src/#leaf\n#hidden.rs:\n";
        assert_eq!(
            parse_syntax(text.as_bytes()),
            Err(DepInfoError::MissingSeparator { line: 4 })
        );
    }

    #[test]
    fn rejects_newline_split_that_breaks_phony_structure() {
        assert_eq!(
            parse_syntax(b"x.d: a\nb.rs\n\na:\nb.rs:\n"),
            Err(DepInfoError::MissingSeparator { line: 2 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\n\nb.rs:\n"),
            Err(DepInfoError::PhonyMismatch)
        );
    }

    #[test]
    fn rejects_indented_lines_and_mismatched_phony_targets() {
        assert_eq!(
            parse_syntax(b"x.d: a.rs\na.rs:\n a.rs:\n"),
            Err(DepInfoError::UnexpectedIndentation { line: 3 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n"),
            Err(DepInfoError::PhonyMismatch)
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\na.rs:\nb.rs:\n"),
            Err(DepInfoError::PhonyMismatch)
        );
    }

    #[test]
    fn rejects_ambiguous_or_malformed_rules() {
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\na.rs:\n\nx.d: b.rs\n\nb.rs:\n"),
            Err(DepInfoError::AmbiguousRules { line: 5 })
        );
        assert_eq!(
            parse_syntax(b"nonsense\n"),
            Err(DepInfoError::MissingSeparator { line: 1 })
        );
        assert_eq!(
            parse_syntax(b": src.rs\n"),
            Err(DepInfoError::MissingTarget { line: 1 })
        );
        assert_eq!(
            parse_syntax(b"a b: src.rs\n"),
            Err(DepInfoError::MultipleTargets { line: 1 })
        );
        assert_eq!(
            parse_syntax(b"x.d:\n\n# env-dep:FOO=bar\n"),
            Err(DepInfoError::NoSources)
        );
        assert_eq!(
            parse_syntax(b"x.d: a.rs\n\nunknown: \n\na.rs:\n"),
            Err(DepInfoError::MissingPrerequisites { line: 3 })
        );
        assert_eq!(parse_syntax(&[0xff, 0xfe]), Err(DepInfoError::NonUtf8));
    }

    #[test]
    fn rejects_non_representable_paths() {
        assert_eq!(
            parse_syntax(b"x.d: a\tb.rs\n"),
            Err(DepInfoError::NonRepresentablePath { line: 1 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a\0b.rs\n"),
            Err(DepInfoError::NonRepresentablePath { line: 1 })
        );
        assert_eq!(
            parse_syntax(b"x.d: a: b.rs\n"),
            Err(DepInfoError::NonRepresentablePath { line: 1 })
        );
        // A colon that is not followed by the field separator is ordinary
        // path content and stays representable.
        let parsed = parse_syntax(b"x.d: a:b.rs\n\na:b.rs:\n").unwrap();
        assert_eq!(parsed.sources, vec![PathBuf::from("a:b.rs")]);
    }

    // ------------------------------------------------------------------
    // fingerprint hash parser
    // ------------------------------------------------------------------

    #[test]
    fn parses_cargo_fingerprint_hash() {
        let hash = UnitHash::parse("55f887d511542c3b").unwrap();
        assert_eq!(
            hash.as_bytes(),
            [0x55, 0xf8, 0x87, 0xd5, 0x11, 0x54, 0x2c, 0x3b]
        );
        assert_eq!(hash.as_u64(), 0x3b2c5411d587f855);
        assert_eq!(hash.to_string(), "55f887d511542c3b");
        assert_eq!(UnitHash::parse("55F887D511542C3B\n").unwrap(), hash);
        assert_eq!(UnitHash::parse("55F887D511542C3B\r\n").unwrap(), hash);
    }

    #[test]
    fn rejects_bad_fingerprint_hashes() {
        assert_eq!(UnitHash::parse(""), Err(HashError::Empty));
        assert_eq!(
            UnitHash::parse("55f887d511542c3"),
            Err(HashError::BadLength { length: 15 })
        );
        assert_eq!(
            UnitHash::parse(" 55f887d511542c3b"),
            Err(HashError::BadLength { length: 17 })
        );
        assert_eq!(UnitHash::parse("55f887d511542c3g"), Err(HashError::NotHex));
        assert_eq!(
            UnitHash::parse("55f887d511542c3b\n\n"),
            Err(HashError::BadLength { length: 17 })
        );
    }

    // ------------------------------------------------------------------
    // controlled roots
    // ------------------------------------------------------------------

    #[test]
    fn controlled_sources_require_explicit_absolute_roots() {
        assert_eq!(
            ControlledSources::new(Vec::new()),
            Err(ControlledSourcesError::Empty)
        );
        assert!(matches!(
            ControlledSources::new([PathBuf::from("relative")]),
            Err(ControlledSourcesError::RelativeRoot(_))
        ));
        let controlled = ControlledSources::new([PathBuf::from("/work")]).unwrap();
        assert_eq!(controlled.roots(), &[PathBuf::from("/work")]);
        assert!(controlled.accepts(Path::new("src/lib.rs")));
        assert!(controlled.accepts(Path::new("/work/src/lib.rs")));
        assert!(controlled.accepts(Path::new("/work/other/../src/lib.rs")));
        assert!(!controlled.accepts(Path::new("/etc/passwd")));
        assert!(!controlled.accepts(Path::new("/work/../etc/passwd")));
        assert!(!controlled.accepts(Path::new("../../etc/passwd")));
    }

    // ------------------------------------------------------------------
    // classification: baseline and evidence freshness
    // ------------------------------------------------------------------

    #[test]
    fn verified_matching_unit_is_reused() {
        let decision = classify_one(&proven_unit("lib"));
        assert!(decision.is_reusable(), "{decision:?}");
        assert!(decision.reasons().is_empty());
    }

    #[test]
    fn missing_provenance_is_never_reused_even_when_backdated() {
        for mtimes in [
            MtimeOrder::InputsOlderThanOutputs,
            MtimeOrder::InputNewerThanOutput,
        ] {
            let mut unit = proven_unit("lib");
            unit.provenance = None;
            unit.current.mtimes = mtimes;
            let decision = classify_one(&unit);
            assert_invalid(&decision, &Reason::MissingProvenance);
        }
    }

    #[test]
    fn post_hoc_evidence_is_refused_even_with_matching_current_digests() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().basis = EvidenceBasis::PostHoc;
        assert_invalid(&classify_one(&unit), &Reason::PostHocEvidence);
    }

    #[test]
    fn relocation_must_be_positively_attested() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().relocation = Relocation::NotAttested;
        assert_invalid(&classify_one(&unit), &Reason::RelocationNotAttested);

        // Relative .d inputs do not substitute for relocation proof: the base
        // provenance already uses relative paths and is still refused above.
    }

    #[test]
    fn completeness_attestation_is_bound_to_the_unit_id() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.attestation =
            CompleteAttestation::witnessed(UnitId::new("other"));
        assert_invalid(
            &classify_one(&unit),
            &Reason::AttestationMismatch {
                attested: UnitId::new("other"),
            },
        );
    }

    #[test]
    fn toolchain_and_option_changes_invalidate() {
        let mut unit = proven_unit("lib");
        unit.current.toolchain = "rustc 1.92.0".to_owned();
        assert_invalid(&classify_one(&unit), &Reason::ToolchainChanged);

        let mut unit = proven_unit("lib");
        unit.current.options = digest(0x99);
        assert_invalid(&classify_one(&unit), &Reason::OptionsChanged);
    }

    #[test]
    fn source_change_invalidates_even_when_mtimes_look_fresh() {
        let mut unit = proven_unit("lib");
        unit.current.mtimes = MtimeOrder::InputsOlderThanOutputs;
        unit.current.inputs[0].digest = Some(digest(0xee));
        assert_invalid(
            &classify_one(&unit),
            &Reason::SourceChanged {
                path: PathBuf::from("src/lib.rs"),
            },
        );
    }

    #[test]
    fn missing_source_or_output_invalidates() {
        let mut unit = proven_unit("lib");
        unit.current.inputs[0].digest = None;
        assert_invalid(
            &classify_one(&unit),
            &Reason::SourceMissing {
                path: PathBuf::from("src/lib.rs"),
            },
        );

        let mut unit = proven_unit("lib");
        unit.current.outputs.clear();
        assert_invalid(
            &classify_one(&unit),
            &Reason::OutputMissing {
                path: PathBuf::from("target/debug/deps/libx.rlib"),
            },
        );

        let mut unit = proven_unit("lib");
        unit.current.outputs[0].digest = Some(digest(0x44));
        assert_invalid(
            &classify_one(&unit),
            &Reason::OutputChanged {
                path: PathBuf::from("target/debug/deps/libx.rlib"),
            },
        );
    }

    #[test]
    fn incomplete_provenance_and_partial_observation_invalidate() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.inputs.clear();
        assert_invalid(&classify_one(&unit), &Reason::IncompleteProvenance);

        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.outputs.clear();
        assert_invalid(&classify_one(&unit), &Reason::IncompleteProvenance);

        let mut unit = proven_unit("lib");
        unit.current.coverage = ObservationCoverage::Partial;
        assert_invalid(&classify_one(&unit), &Reason::IncompleteObservation);
    }

    #[test]
    fn absolute_inputs_outside_controlled_sources_invalidate() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.inputs[0].path = PathBuf::from("/etc/passwd");
        unit.current.inputs[0].path = PathBuf::from("/etc/passwd");
        assert_invalid(
            &classify_one(&unit),
            &Reason::SourceOutsideControlledRoots {
                path: PathBuf::from("/etc/passwd"),
            },
        );
    }

    #[test]
    fn relative_escape_and_non_representable_inputs_invalidate() {
        let mut unit = proven_unit("lib");
        let escaping = PathBuf::from("../../etc/passwd");
        unit.provenance.as_mut().unwrap().complete.inputs[0].path = escaping.clone();
        unit.current.inputs[0].path = escaping.clone();
        assert_invalid(
            &classify_one(&unit),
            &Reason::SourceOutsideControlledRoots { path: escaping },
        );

        let mut unit = proven_unit("lib");
        let control = PathBuf::from("src/\u{1}.rs");
        unit.provenance.as_mut().unwrap().complete.inputs[0].path = control.clone();
        unit.current.inputs[0].path = control.clone();
        assert_invalid(
            &classify_one(&unit),
            &Reason::SourceNotRepresentable { path: control },
        );
    }

    #[test]
    fn unrecorded_inputs_outputs_and_env_are_refused() {
        let mut unit = proven_unit("lib");
        unit.current.inputs.push(InputObservation {
            path: PathBuf::from("native/libfoo.a"),
            digest: Some(digest(0x77)),
        });
        assert_invalid(
            &classify_one(&unit),
            &Reason::UnrecordedInput {
                path: PathBuf::from("native/libfoo.a"),
            },
        );

        let mut unit = proven_unit("lib");
        unit.current.outputs.push(OutputObservation {
            path: PathBuf::from("target/debug/deps/libx.rmeta"),
            digest: Some(digest(0x88)),
        });
        assert_invalid(
            &classify_one(&unit),
            &Reason::UnrecordedOutput {
                path: PathBuf::from("target/debug/deps/libx.rmeta"),
            },
        );

        let mut unit = proven_unit("lib");
        unit.current
            .env
            .push(env_observation("SOMETHING", Some("x")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::UnrecordedEnvironment {
                name: "SOMETHING".to_owned(),
            },
        );
    }

    #[test]
    fn native_linker_inputs_must_be_in_the_complete_sets() {
        let mut unit = proven_unit("lib");
        let path = PathBuf::from("native/libfoo.a");
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .inputs
            .push(InputEvidence {
                path: path.clone(),
                digest: digest(0x77),
            });
        unit.current.inputs.push(InputObservation {
            path,
            digest: Some(digest(0x77)),
        });
        assert!(classify_one(&unit).is_reusable());

        let mut unit = proven_unit("lib");
        unit.current.inputs.push(InputObservation {
            path: PathBuf::from("native/libbar.a"),
            digest: Some(digest(0x88)),
        });
        assert_invalid(
            &classify_one(&unit),
            &Reason::UnrecordedInput {
                path: PathBuf::from("native/libbar.a"),
            },
        );
    }

    // ------------------------------------------------------------------
    // classification: environment policy
    // ------------------------------------------------------------------

    #[test]
    fn unattested_relative_environment_values_are_never_safe() {
        let mut unit = proven_unit("lib");
        let evidence = env_evidence("ASSET", Some("bundle"), EnvInvariant::Unattested);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence.clone());
        unit.current
            .env
            .push(env_observation("ASSET", Some("bundle")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentNotRelocatable {
                name: "ASSET".to_owned(),
            },
        );
    }

    #[test]
    fn positively_attested_non_path_environment_values_are_allowed() {
        let mut unit = proven_unit("lib");
        let evidence = env_evidence("ASSET", Some("bundle"), EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current
            .env
            .push(env_observation("ASSET", Some("bundle")));
        assert!(classify_one(&unit).is_reusable());

        let mut unit = proven_unit("lib");
        let evidence = env_evidence(
            "CARGO_PKG_REPOSITORY",
            Some("https://example.com/ferun"),
            EnvInvariant::NonPathInvariant,
        );
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current.env.push(env_observation(
            "CARGO_PKG_REPOSITORY",
            Some("https://example.com/ferun"),
        ));
        assert!(classify_one(&unit).is_reusable());
    }

    #[test]
    fn path_named_or_path_valued_env_is_refused_even_if_attested() {
        let mut unit = proven_unit("lib");
        let evidence = env_evidence(
            "OUT_DIR",
            Some("/work/target/out"),
            EnvInvariant::NonPathInvariant,
        );
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current
            .env
            .push(env_observation("OUT_DIR", Some("/work/target/out")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentNotRelocatable {
                name: "OUT_DIR".to_owned(),
            },
        );

        let mut unit = proven_unit("lib");
        let evidence = env_evidence("SOME_VAR", Some("/work/x"), EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current
            .env
            .push(env_observation("SOME_VAR", Some("/work/x")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentNotRelocatable {
                name: "SOME_VAR".to_owned(),
            },
        );

        let mut unit = proven_unit("lib");
        let evidence = env_evidence("OUT_DIR", None, EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current.env.push(env_observation("OUT_DIR", None));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentNotRelocatable {
                name: "OUT_DIR".to_owned(),
            },
        );
    }

    #[test]
    fn environment_values_must_match_exactly() {
        let mut unit = proven_unit("lib");
        let evidence = env_evidence("FOO", Some("x"), EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current.env.push(env_observation("FOO", Some("y")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentChanged {
                name: "FOO".to_owned(),
            },
        );

        let mut unit = proven_unit("lib");
        let evidence = env_evidence("FOO", None, EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current.env.push(env_observation("FOO", Some("")));
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentChanged {
                name: "FOO".to_owned(),
            },
        );

        let mut unit = proven_unit("lib");
        let evidence = env_evidence("FOO", Some("x"), EnvInvariant::NonPathInvariant);
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(evidence);
        unit.current.env.clear();
        assert_invalid(
            &classify_one(&unit),
            &Reason::EnvironmentUnknown {
                name: "FOO".to_owned(),
            },
        );
    }

    // ------------------------------------------------------------------
    // classification: dependency artifact binding
    // ------------------------------------------------------------------

    fn dependency_pair() -> (Unit, Unit) {
        let mut donor = proven_unit("donor");
        set_output(&mut donor, "target/debug/deps/libdonor.rlib", digest(0xd0));
        let mut consumer = proven_unit("consumer");
        attach_dependency(
            &mut consumer,
            &donor,
            "target/debug/deps/libdonor.rlib",
            digest(0xd0),
        );
        (consumer, donor)
    }

    #[test]
    fn bound_dependency_artifact_can_reuse() {
        let (consumer, donor) = dependency_pair();
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert!(decision(&decisions, "consumer").is_reusable());
        assert!(decision(&decisions, "donor").is_reusable());
    }

    #[test]
    fn consumer_edge_must_match_both_build_time_and_current_donor_bytes() {
        // Consumer was compiled against v1 bytes but the donor's build evidence
        // and selected artifact are v2. Matching IDs is not enough.
        let (mut consumer, donor) = dependency_pair();
        consumer.provenance.as_mut().unwrap().complete.dependencies[0].artifacts[0].digest =
            digest(0xd1);
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyArtifactMismatch {
                unit: UnitId::new("donor"),
                path: PathBuf::from("target/debug/deps/libdonor.rlib"),
            },
        );
        assert!(decision(&decisions, "donor").is_reusable());

        // Edge matches build-time donor bytes, but the donor artifact now has
        // different bytes: the consumer cannot silently follow the rebuild.
        let (consumer, mut donor) = dependency_pair();
        donor.current.outputs[0].digest = Some(digest(0xd2));
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyArtifactChanged {
                unit: UnitId::new("donor"),
                path: PathBuf::from("target/debug/deps/libdonor.rlib"),
            },
        );
        assert_invalid(
            decision(&decisions, "donor"),
            &Reason::OutputChanged {
                path: PathBuf::from("target/debug/deps/libdonor.rlib"),
            },
        );
    }

    #[test]
    fn dependency_artifact_must_be_produced_and_present() {
        let (mut consumer, donor) = dependency_pair();
        consumer.provenance.as_mut().unwrap().complete.dependencies[0].artifacts[0].path =
            PathBuf::from("target/debug/deps/libother.rlib");
        consumer.current.dependencies = vec![donor.id.clone()];
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyArtifactNotProduced {
                unit: UnitId::new("donor"),
                path: PathBuf::from("target/debug/deps/libother.rlib"),
            },
        );

        let (consumer, mut donor) = dependency_pair();
        donor.current.outputs[0].digest = None;
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyArtifactMissing {
                unit: UnitId::new("donor"),
                path: PathBuf::from("target/debug/deps/libdonor.rlib"),
            },
        );
    }

    #[test]
    fn dependency_edge_without_artifact_digest_is_unbound() {
        let (mut consumer, donor) = dependency_pair();
        consumer.provenance.as_mut().unwrap().complete.dependencies[0]
            .artifacts
            .clear();
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::UnboundDependency {
                unit: UnitId::new("donor"),
            },
        );
    }

    #[test]
    fn unknown_dependency_is_never_assumed_fresh() {
        let mut consumer = proven_unit("consumer");
        let ghost = UnitId::new("ghost");
        consumer.provenance.as_mut().unwrap().complete.dependencies = vec![DependencyEdge {
            unit: ghost.clone(),
            artifacts: vec![DependencyArtifact {
                path: PathBuf::from("target/debug/deps/libghost.rlib"),
                digest: digest(0xaa),
            }],
        }];
        consumer.current.dependencies = vec![ghost.clone()];
        let decisions = classify_units(&[consumer], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::UnknownDependency { unit: ghost },
        );
    }

    #[test]
    fn dependency_invalidation_propagates_to_transitive_consumers() {
        // `dependency_pair` returns (consumer, donor); they keep those IDs.
        let (mut consumer, mut donor) = dependency_pair();
        set_output(
            &mut consumer,
            "target/debug/deps/libconsumer.rlib",
            digest(0xe0),
        );
        donor.current.inputs[0].digest = Some(digest(0xee));

        let mut top = proven_unit("top");
        attach_dependency(
            &mut top,
            &consumer,
            "target/debug/deps/libconsumer.rlib",
            digest(0xe0),
        );

        let decisions = classify_units(&[top, consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "donor"),
            &Reason::SourceChanged {
                path: PathBuf::from("src/lib.rs"),
            },
        );
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("donor"),
            },
        );
        assert_invalid(
            decision(&decisions, "top"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("consumer"),
            },
        );
    }

    #[test]
    fn deep_chain_propagates_invalidation() {
        let mut leaf = proven_unit("leaf");
        set_output(&mut leaf, "target/debug/deps/libleaf.rlib", digest(0x10));
        let mut middle = proven_unit("middle");
        set_output(
            &mut middle,
            "target/debug/deps/libmiddle.rlib",
            digest(0x11),
        );
        attach_dependency(
            &mut middle,
            &leaf,
            "target/debug/deps/libleaf.rlib",
            digest(0x10),
        );
        let mut top = proven_unit("top");
        attach_dependency(
            &mut top,
            &middle,
            "target/debug/deps/libmiddle.rlib",
            digest(0x11),
        );

        leaf.current.inputs[0].digest = Some(digest(0xee));
        let decisions = classify_units(&[top, middle, leaf], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "leaf"),
            &Reason::SourceChanged {
                path: PathBuf::from("src/lib.rs"),
            },
        );
        assert_invalid(
            decision(&decisions, "middle"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("leaf"),
            },
        );
        assert_invalid(
            decision(&decisions, "top"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("middle"),
            },
        );
    }

    #[test]
    fn graph_changes_invalidate_both_directions() {
        let donor = proven_unit("donor");
        let mut consumer = proven_unit("consumer");
        consumer.current.dependencies = vec![donor.id.clone()];
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyGraphChanged {
                added: vec![UnitId::new("donor")],
                removed: Vec::new(),
            },
        );

        let donor = proven_unit("donor");
        let mut consumer = proven_unit("consumer");
        attach_dependency(
            &mut consumer,
            &donor,
            "target/debug/deps/libx.rlib",
            digest(0x33),
        );
        consumer.current.dependencies.clear();
        let decisions = classify_units(&[consumer, donor], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "consumer"),
            &Reason::DependencyGraphChanged {
                added: Vec::new(),
                removed: vec![UnitId::new("donor")],
            },
        );
    }

    // ------------------------------------------------------------------
    // classification: unsafe units and cycles
    // ------------------------------------------------------------------

    #[test]
    fn build_script_and_unknown_units_invalidate_consumers() {
        let mut build_script = proven_unit("build-script");
        build_script.provenance.as_mut().unwrap().kind = UnitKind::BuildScript;
        let mut consumer = proven_unit("lib");
        consumer.provenance.as_mut().unwrap().complete.dependencies = vec![DependencyEdge {
            unit: build_script.id.clone(),
            artifacts: vec![DependencyArtifact {
                path: PathBuf::from("target/debug/deps/libx.rlib"),
                digest: digest(0x33),
            }],
        }];
        consumer.current.dependencies = vec![build_script.id.clone()];
        let decisions = classify_units(&[consumer, build_script], &sources()).unwrap();
        assert_invalid(
            decision(&decisions, "build-script"),
            &Reason::BuildScriptInputs,
        );
        assert_invalid(
            decision(&decisions, "lib"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("build-script"),
            },
        );

        let mut unknown = proven_unit("unknown");
        unknown.provenance.as_mut().unwrap().kind = UnitKind::Unknown;
        let mut consumer = proven_unit("lib");
        consumer.provenance.as_mut().unwrap().complete.dependencies = vec![DependencyEdge {
            unit: unknown.id.clone(),
            artifacts: vec![DependencyArtifact {
                path: PathBuf::from("target/debug/deps/libx.rlib"),
                digest: digest(0x33),
            }],
        }];
        consumer.current.dependencies = vec![unknown.id.clone()];
        let decisions = classify_units(&[consumer, unknown], &sources()).unwrap();
        assert_invalid(decision(&decisions, "unknown"), &Reason::UnknownInputs);
        assert_invalid(
            decision(&decisions, "lib"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("unknown"),
            },
        );
    }

    #[test]
    fn self_edge_is_rejected() {
        let mut unit = proven_unit("lib");
        set_output(&mut unit, "target/debug/deps/libx.rlib", digest(0x33));
        unit.provenance.as_mut().unwrap().complete.dependencies = vec![DependencyEdge {
            unit: unit.id.clone(),
            artifacts: vec![DependencyArtifact {
                path: PathBuf::from("target/debug/deps/libx.rlib"),
                digest: digest(0x33),
            }],
        }];
        unit.current.dependencies = vec![unit.id.clone()];
        let decision = classify_one(&unit);
        assert_invalid(
            &decision,
            &Reason::DependencyCycle {
                members: Arc::from([UnitId::new("lib")]),
            },
        );
        assert_has_invalidating_reason(&decision);
    }

    #[test]
    fn multi_unit_cycle_is_rejected_and_dependents_invalidate() {
        let mut a = proven_unit("a");
        set_output(&mut a, "target/debug/deps/liba.rlib", digest(0xa0));
        let mut b = proven_unit("b");
        set_output(&mut b, "target/debug/deps/libb.rlib", digest(0xb0));
        attach_dependency(&mut a, &b, "target/debug/deps/libb.rlib", digest(0xb0));
        attach_dependency(&mut b, &a, "target/debug/deps/liba.rlib", digest(0xa0));
        let mut dependent = proven_unit("dependent");
        set_output(
            &mut dependent,
            "target/debug/deps/libdependent.rlib",
            digest(0xc0),
        );
        attach_dependency(
            &mut dependent,
            &a,
            "target/debug/deps/liba.rlib",
            digest(0xa0),
        );

        let expected_cycle = Reason::DependencyCycle {
            members: Arc::from([UnitId::new("a"), UnitId::new("b")]),
        };
        let decisions =
            classify_units(&[dependent.clone(), a.clone(), b.clone()], &sources()).unwrap();
        assert_invalid(decision(&decisions, "a"), &expected_cycle);
        assert_invalid(decision(&decisions, "b"), &expected_cycle);
        assert_invalid(
            decision(&decisions, "dependent"),
            &Reason::DependencyInvalid {
                unit: UnitId::new("a"),
            },
        );

        // Exact determinism across input ordering: reasons per unit ID are
        // identical and cycle members stay sorted.
        let reordered = classify_units(&[b, a, dependent], &sources()).unwrap();
        for id in ["a", "b", "dependent"] {
            assert_eq!(
                decision(&decisions, id).reasons(),
                decision(&reordered, id).reasons(),
                "decision reasons for {id} must not depend on input order"
            );
        }
    }

    #[test]
    fn deep_cycle_is_rejected_on_a_default_worker_thread() {
        const LEN: usize = 8192;
        std::thread::spawn(|| {
            let units: Vec<_> = (0..LEN)
                .map(|i| {
                    let mut unit = proven_unit(&format!("node-{i:04}"));
                    let next = (i + 1) % LEN;
                    let next_id = UnitId::new(format!("node-{next:04}"));
                    unit.provenance.as_mut().unwrap().complete.dependencies =
                        vec![DependencyEdge {
                            unit: next_id.clone(),
                            artifacts: vec![DependencyArtifact {
                                path: PathBuf::from("target/debug/deps/libx.rlib"),
                                digest: digest(0x33),
                            }],
                        }];
                    unit.current.dependencies = vec![next_id];
                    unit
                })
                .collect();

            let decisions = classify_units(&units, &sources()).unwrap();
            assert_eq!(decisions.len(), LEN);
            for decision in &decisions {
                assert!(!decision.is_reusable());
                let Some(Reason::DependencyCycle { members }) = decision
                    .reasons()
                    .iter()
                    .find(|reason| matches!(reason, Reason::DependencyCycle { .. }))
                else {
                    panic!("missing cycle reason for {}", decision.unit());
                };
                assert_eq!(members.len(), LEN);
                assert_eq!(members[0].as_str(), "node-0000");
                assert_eq!(members[LEN - 1].as_str(), "node-8191");
            }
        })
        .join()
        .unwrap();
    }

    // ------------------------------------------------------------------
    // classification: structural ambiguity and duplicates
    // ------------------------------------------------------------------

    #[test]
    fn fingerprint_mismatch_invalidates_but_missing_current_hash_is_not_proof() {
        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.fingerprint =
            Some(UnitHash::parse("0000000000000001").unwrap());
        unit.current.fingerprint = Some(UnitHash::parse("0000000000000002").unwrap());
        assert_invalid(&classify_one(&unit), &Reason::FingerprintChanged);

        let mut unit = proven_unit("lib");
        unit.provenance.as_mut().unwrap().complete.fingerprint =
            Some(UnitHash::parse("0000000000000001").unwrap());
        unit.current.fingerprint = None;
        assert!(classify_one(&unit).is_reusable());
    }

    #[test]
    fn duplicate_evidence_and_duplicate_units_fail_closed() {
        let mut unit = proven_unit("lib");
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(env_evidence(
                "FOO",
                Some("a"),
                EnvInvariant::NonPathInvariant,
            ));
        unit.provenance
            .as_mut()
            .unwrap()
            .complete
            .env
            .push(env_evidence(
                "FOO",
                Some("b"),
                EnvInvariant::NonPathInvariant,
            ));
        let decision = classify_one(&unit);
        let reasons = decision.reasons();
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, Reason::AmbiguousProvenance { .. })),
            "{reasons:?}"
        );
        assert_has_invalidating_reason(&decision);

        let mut unit = proven_unit("lib");
        unit.current.inputs.push(InputObservation {
            path: PathBuf::from("src/lib.rs"),
            digest: Some(digest(0x44)),
        });
        let decision = classify_one(&unit);
        let reasons = decision.reasons();
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, Reason::AmbiguousObservation { .. })),
            "{reasons:?}"
        );
        assert_has_invalidating_reason(&decision);

        assert_eq!(
            classify_units(&[proven_unit("same"), proven_unit("same")], &sources()),
            Err(ClassifyError::DuplicateUnit(UnitId::new("same")))
        );
    }
}
