//! Owner-controlled maintenance inputs shared with the scheduler contract.
//!
//! The file is regular JSON, lives outside every configured repository, and
//! contains only explicit absolute paths. Ferun never discovers Cargo, a
//! worktree, or an audit destination from the environment when consuming it.

use serde::Deserialize;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Exact shared schema name.
pub const SCHEMA: &str = "ferun.maintenance.inputs/v1";
/// Maximum accepted inputs file size.
pub const MAX_INPUTS_BYTES: u64 = 1024 * 1024;

/// One fully explicit maintenance target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceTarget {
    pub worktree: PathBuf,
    pub target: PathBuf,
    pub cargo: PathBuf,
    pub audit: PathBuf,
}

/// Owner-controlled inputs document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceInputs {
    pub schema: String,
    pub targets: Vec<MaintenanceTarget>,
}

/// Inputs loading or validation failure.
#[derive(Debug)]
pub enum InputsError {
    Io { path: PathBuf, source: io::Error },
    NotRegular { path: PathBuf, reason: &'static str },
    NotOwner { path: PathBuf },
    TooLarge { path: PathBuf },
    Parse { path: PathBuf, message: String },
    Invalid { path: PathBuf, message: String },
}

impl std::fmt::Display for InputsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "cannot read inputs {}: {source}", path.display())
            }
            Self::NotRegular { path, reason } => {
                write!(f, "refusing inputs {}: {reason}", path.display())
            }
            Self::NotOwner { path } => {
                write!(
                    f,
                    "refusing inputs {}: not owned by the effective user",
                    path.display()
                )
            }
            Self::TooLarge { path } => {
                write!(
                    f,
                    "refusing inputs {}: larger than {MAX_INPUTS_BYTES} bytes",
                    path.display()
                )
            }
            Self::Parse { path, message } => {
                write!(
                    f,
                    "invalid maintenance inputs {}: {message}",
                    path.display()
                )
            }
            Self::Invalid { path, message } => {
                write!(
                    f,
                    "invalid maintenance inputs {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for InputsError {}

impl MaintenanceInputs {
    /// Load and validate an owner-controlled inputs file.
    pub fn load(path: &Path) -> Result<Self, InputsError> {
        let absolute =
            require_absolute(path, "inputs path").map_err(|()| InputsError::Invalid {
                path: path.to_path_buf(),
                message: "inputs path must be absolute, normalized UTF-8".to_owned(),
            })?;
        let (canonical, bytes) = read_owned_file(&absolute, MAX_INPUTS_BYTES)?;
        let mut inputs: Self =
            serde_json::from_slice(&bytes).map_err(|error| InputsError::Parse {
                path: absolute.clone(),
                message: error.to_string(),
            })?;
        let audits = inputs.validate_paths(&absolute, &canonical)?;
        for (target, audit) in inputs.targets.iter_mut().zip(audits) {
            target.audit = audit;
        }
        Ok(inputs)
    }

    /// Validate schema, path shapes, uniqueness and repository separation.
    pub fn validate(&self, inputs_path: &Path) -> Result<(), InputsError> {
        let canonical = trusted_path(inputs_path, true)?;
        self.validate_paths(inputs_path, &canonical).map(|_| ())
    }

    fn validate_paths(
        &self,
        inputs_path: &Path,
        canonical_input: &Path,
    ) -> Result<Vec<PathBuf>, InputsError> {
        if self.schema != SCHEMA {
            return Err(InputsError::Invalid {
                path: inputs_path.to_path_buf(),
                message: format!("schema must be {SCHEMA}, got {:?}", self.schema),
            });
        }
        if self.targets.is_empty() {
            return Err(InputsError::Invalid {
                path: inputs_path.to_path_buf(),
                message: "targets must not be empty".to_owned(),
            });
        }

        let mut worktrees = Vec::with_capacity(self.targets.len());
        for (index, target) in self.targets.iter().enumerate() {
            for (role, path) in [
                ("worktree", &target.worktree),
                ("target", &target.target),
                ("cargo", &target.cargo),
                ("audit", &target.audit),
            ] {
                require_absolute(path, role).map_err(|_| InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: format!("targets[{index}].{role} must be an absolute normalized path"),
                })?;
            }
            if !target.target.starts_with(&target.worktree) {
                return Err(InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: format!(
                        "targets[{index}].target must be inside targets[{index}].worktree"
                    ),
                });
            }
            if target.audit.starts_with(&target.target) {
                return Err(InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: format!(
                        "targets[{index}].audit must be outside targets[{index}].target"
                    ),
                });
            }
            // The inputs file is owner-controlled, so every repository path it
            // names must also resolve through ancestors this user (or root)
            // controls without a group/other write bit. A worktree or target
            // that does not exist yet is still admitted through the same walk
            // for its existing prefix, but only when the missing suffix is not
            // directly below a root-owned sticky writable directory.
            trusted_directory_allow_missing(&target.worktree)?;
            trusted_directory_allow_missing(&target.target)?;
            worktrees.push(&target.worktree);
        }
        worktrees.sort();
        worktrees.dedup();
        if worktrees.len() != self.targets.len() {
            return Err(InputsError::Invalid {
                path: inputs_path.to_path_buf(),
                message: "targets must name each worktree once".to_owned(),
            });
        }
        // Lexical checks alone are bypassed by a symlinked parent. Canonicalize
        // both sides, resolving the nearest existing ancestor of an absent
        // audit file, so `/tmp` vs `/private/tmp` aliases compare correctly.
        let mut canonical_roots = Vec::new();
        for target in &self.targets {
            canonical_roots.push(canonical_allow_missing(&target.worktree)?);
            canonical_roots.push(canonical_allow_missing(&target.target)?);
        }
        let mut audits = Vec::with_capacity(self.targets.len());
        for (index, target) in self.targets.iter().enumerate() {
            if worktrees
                .iter()
                .any(|worktree| target.audit.starts_with(worktree))
            {
                return Err(InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: format!(
                        "targets[{index}].audit must be outside every configured repository"
                    ),
                });
            }
            let canonical_audit = trusted_path(&target.audit, true)?;
            if canonical_roots
                .iter()
                .any(|root| canonical_audit.starts_with(root))
            {
                return Err(InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: format!(
                        "targets[{index}].audit resolves inside a configured worktree or target"
                    ),
                });
            }
            audits.push(canonical_audit);
        }
        for worktree in &worktrees {
            if inputs_path.starts_with(worktree) {
                return Err(InputsError::Invalid {
                    path: inputs_path.to_path_buf(),
                    message: "inputs file must live outside every configured repository".to_owned(),
                });
            }
        }
        if canonical_roots
            .iter()
            .any(|root| canonical_input.starts_with(root))
        {
            return Err(InputsError::Invalid {
                path: inputs_path.to_path_buf(),
                message: "inputs file resolves inside a configured worktree or target".to_owned(),
            });
        }
        Ok(audits)
    }
}

/// Canonicalize `path`, walking up to the nearest existing ancestor when the
/// leaf does not exist yet. This never creates anything and preserves component
/// boundaries, so a symlinked temp root compares by its real spelling.
fn canonical_allow_missing(path: &Path) -> Result<PathBuf, InputsError> {
    let mut suffix: Vec<OsString> = Vec::new();
    let mut current = path;
    loop {
        match fs::canonicalize(current) {
            Ok(mut canonical) => {
                for part in suffix.iter().rev() {
                    canonical.push(part);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::symlink_metadata(current) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Ok(_) => return Err(unsafe_path(current, "existing path does not resolve")),
                    Err(error) => return Err(path_io(current, error)),
                }
            }
            Err(error) => return Err(path_io(current, error)),
        }
        let Some(parent) = current.parent() else {
            return Err(unsafe_path(path, "no resolvable ancestor"));
        };
        if parent == current {
            return Err(unsafe_path(path, "no resolvable ancestor"));
        }
        if let Some(name) = current.file_name() {
            suffix.push(name.to_os_string());
        }
        current = parent;
    }
}

fn require_absolute(path: &Path, _role: &str) -> Result<PathBuf, ()> {
    let text = path.to_str().ok_or(())?;
    if !path.is_absolute() || text.contains('\0') {
        return Err(());
    }
    for component in path.components() {
        use std::path::Component;
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(());
        }
    }
    if text.len() > 1 && (text.ends_with('/') || text.contains("//")) {
        return Err(());
    }
    Ok(path.to_path_buf())
}

fn unsafe_path(path: &Path, message: &str) -> InputsError {
    InputsError::Invalid {
        path: path.to_path_buf(),
        message: message.to_owned(),
    }
}

fn path_io(path: &Path, source: io::Error) -> InputsError {
    InputsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(unix)]
mod trust;
#[cfg(target_os = "macos")]
pub(crate) use trust::check_acl;
#[cfg(unix)]
pub(super) use trust::{
    read_owned_file, trusted_directory, trusted_directory_allow_missing, trusted_path,
};

#[cfg(not(unix))]
pub(super) fn read_owned_file(path: &Path, _limit: u64) -> Result<(PathBuf, Vec<u8>), InputsError> {
    Err(unsafe_path(
        path,
        "native owner and ancestor verification is unsupported on this platform",
    ))
}

#[cfg(not(unix))]
pub(super) fn trusted_path(path: &Path, _allow_missing: bool) -> Result<PathBuf, InputsError> {
    Err(unsafe_path(
        path,
        "native owner and ancestor verification is unsupported on this platform",
    ))
}

#[cfg(not(unix))]
pub(super) fn trusted_directory(path: &Path) -> Result<PathBuf, InputsError> {
    trusted_path(path, false)
}

#[cfg(not(unix))]
pub(super) fn trusted_directory_allow_missing(path: &Path) -> Result<PathBuf, InputsError> {
    Err(unsafe_path(
        path,
        "native owner and ancestor verification is unsupported on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inputs.json");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        (dir, path)
    }

    fn document(target: &Path) -> String {
        format!(
            r#"{{"schema":"{SCHEMA}","targets":[{{"worktree":"{}","target":"{}","cargo":"/abs/cargo","audit":"{}"}}]}}"#,
            target.display(),
            target.join("target").display(),
            target.parent().unwrap().join("audit.jsonl").display()
        )
    }

    #[test]
    fn loads_exact_contract_and_refuses_relative_or_inside_repo() {
        let (dir, path) = fixture("");
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(&path, document(&root)).unwrap();
        let inputs = MaintenanceInputs::load(&path).unwrap();
        assert_eq!(inputs.schema, SCHEMA);
        assert_eq!(inputs.targets.len(), 1);

        fs::write(&path, document(&root)).unwrap();
        let inside = root.join("inputs.json");
        fs::write(&inside, document(&root)).unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&inside),
            Err(InputsError::Invalid { .. })
        ));

        let relative = PathBuf::from("inputs.json");
        assert!(matches!(
            MaintenanceInputs::load(&relative),
            Err(InputsError::Invalid { .. })
        ));
    }

    #[test]
    fn refuses_unknown_fields_and_target_outside_worktree() {
        let (dir, path) = fixture("");
        fs::write(
            &path,
            format!(
                r#"{{"schema":"{SCHEMA}","targets":[{{"worktree":"/repo","target":"/elsewhere","cargo":"/cargo","audit":"/audit"}}]}}"#
            ),
        )
        .unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&path),
            Err(InputsError::Invalid { .. })
        ));

        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            &path,
            document(&root).replace(r#""schema":"#, r#""extra":1,"schema":"#),
        )
        .unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&path),
            Err(InputsError::Parse { .. })
        ));
    }
    #[cfg(unix)]
    fn contract_paths(worktree: &Path, target: &Path, audit: &Path) -> String {
        format!(
            r#"{{"schema":"{SCHEMA}","targets":[{{"worktree":"{}","target":"{}","cargo":"/abs/cargo","audit":"{}"}}]}}"#,
            worktree.display(),
            target.display(),
            audit.display()
        )
    }

    #[cfg(unix)]
    fn contract(worktree: &Path, audit: &Path) -> String {
        contract_paths(worktree, &worktree.join("target"), audit)
    }

    #[cfg(unix)]
    fn assert_untrusted(error: InputsError, offending: &Path) {
        match error {
            InputsError::Invalid { path, message } => {
                assert_eq!(path, offending, "{message}");
                assert_eq!(message, "ancestor is not a trusted directory");
            }
            other => panic!(
                "expected Invalid for {}, got {other:?}",
                offending.display()
            ),
        }
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode,
            "fixture {} did not keep mode {mode:o}",
            path.display()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_input_parent_inside_worktree_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("target")).unwrap();
        std::os::unix::fs::symlink(&repo, root.join("link")).unwrap();
        let path = root.join("link").join("inputs.json");
        fs::write(&path, contract(&repo, &root.join("audit.jsonl"))).unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&path),
            Err(InputsError::Invalid { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_audit_parent_or_absent_parent_inside_worktree_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("target")).unwrap();
        std::os::unix::fs::symlink(&repo, root.join("link")).unwrap();
        let path = root.join("inputs.json");

        fs::write(&path, contract(&repo, &root.join("link/audit.jsonl"))).unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&path),
            Err(InputsError::Invalid { .. })
        ));

        // The audit leaf is absent; the canonical nearest parent still resolves
        // through the symlink into the worktree.
        fs::write(
            &path,
            contract(&repo, &root.join("link/missing/dir/audit.jsonl")),
        )
        .unwrap();
        assert!(matches!(
            MaintenanceInputs::load(&path),
            Err(InputsError::Invalid { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn canonical_aliases_outside_every_worktree_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        let outside = root.join("outside");
        fs::create_dir_all(repo.join("target")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        // /tmp on macOS is itself a symlink; canonical comparison must accept
        // an alias whose real path is outside all roots.
        std::os::unix::fs::symlink(&outside, root.join("alias")).unwrap();
        let path = root.join("alias").join("inputs.json");
        fs::write(&path, contract(&repo, &root.join("audit.jsonl"))).unwrap();
        let inputs = MaintenanceInputs::load(&path).unwrap();
        assert_eq!(inputs.targets.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn writable_ancestor_cannot_redirect_inputs_or_audit() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let shared = root.join("shared");
        fs::create_dir(&shared).unwrap();
        set_mode(&shared, 0o777);
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("target")).unwrap();
        symlink(&root, shared.join("alias")).unwrap();
        let path = root.join("inputs.json");
        fs::write(&path, contract(&repo, &root.join("audit.jsonl"))).unwrap();
        assert!(MaintenanceInputs::load(&shared.join("alias/inputs.json")).is_err());
        fs::write(&path, contract(&repo, &shared.join("alias/audit.jsonl"))).unwrap();
        assert!(MaintenanceInputs::load(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn worktree_target_and_audit_ancestors_reject_each_writable_bit() {
        for (label, mode) in [("group", 0o770), ("other", 0o707)] {
            let dir = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(dir.path()).unwrap();

            // A writable ancestor above the worktree covers both the worktree
            // and the target leaf below it.
            let case = root.join(format!("{label}-worktree"));
            fs::create_dir(&case).unwrap();
            set_mode(&case, 0o700);
            let writable = case.join("writable");
            fs::create_dir(&writable).unwrap();
            set_mode(&writable, mode);
            let worktree = writable.join("repo");
            let target = worktree.join("target");
            fs::create_dir_all(&target).unwrap();
            set_mode(&worktree, 0o700);
            set_mode(&target, 0o700);
            let inputs = case.join("inputs.json");
            fs::write(
                &inputs,
                contract_paths(&worktree, &target, &case.join("audit.jsonl")),
            )
            .unwrap();
            assert_untrusted(MaintenanceInputs::load(&inputs).unwrap_err(), &writable);

            // Only the target's parent is writable; the worktree itself is
            // trusted so this exercises the target walk independently.
            let case = root.join(format!("{label}-target"));
            fs::create_dir(&case).unwrap();
            set_mode(&case, 0o700);
            let worktree = case.join("repo");
            let writable = worktree.join("writable");
            let target = writable.join("target");
            fs::create_dir_all(&target).unwrap();
            set_mode(&worktree, 0o700);
            set_mode(&writable, mode);
            set_mode(&target, 0o700);
            let inputs = case.join("inputs.json");
            fs::write(
                &inputs,
                contract_paths(&worktree, &target, &case.join("audit.jsonl")),
            )
            .unwrap();
            assert_untrusted(MaintenanceInputs::load(&inputs).unwrap_err(), &writable);

            // Only the audit parent is writable; both repository paths are
            // trusted.
            let case = root.join(format!("{label}-audit"));
            fs::create_dir(&case).unwrap();
            set_mode(&case, 0o700);
            let worktree = case.join("repo");
            let target = worktree.join("target");
            fs::create_dir_all(&target).unwrap();
            set_mode(&worktree, 0o700);
            set_mode(&target, 0o700);
            let writable = case.join("writable");
            fs::create_dir(&writable).unwrap();
            set_mode(&writable, mode);
            let inputs = case.join("inputs.json");
            fs::write(
                &inputs,
                contract_paths(&worktree, &target, &writable.join("audit.jsonl")),
            )
            .unwrap();
            assert_untrusted(MaintenanceInputs::load(&inputs).unwrap_err(), &writable);
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_absent_worktree_and_target_are_admitted() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let inputs = root.join("inputs.json");

        // Neither the worktree nor its target exists yet.
        let repo = root.join("repo");
        fs::write(&inputs, contract(&repo, &root.join("audit.jsonl"))).unwrap();
        let loaded = MaintenanceInputs::load(&inputs).unwrap();
        assert_eq!(loaded.targets[0].worktree, repo);
        assert_eq!(loaded.targets[0].target, repo.join("target"));

        // The worktree exists but its target does not.
        let repo = root.join("existing-repo");
        fs::create_dir(&repo).unwrap();
        set_mode(&repo, 0o700);
        fs::write(&inputs, contract(&repo, &root.join("audit-2.jsonl"))).unwrap();
        let loaded = MaintenanceInputs::load(&inputs).unwrap();
        assert_eq!(loaded.targets[0].worktree, repo);
        assert_eq!(loaded.targets[0].target, repo.join("target"));
    }

    #[cfg(unix)]
    #[test]
    fn missing_worktree_or_target_rejects_an_untrusted_existing_prefix() {
        for (label, mode) in [("group", 0o770), ("other", 0o707)] {
            let dir = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(dir.path()).unwrap();
            let inputs = root.join("inputs.json");

            // The worktree root itself is missing below a writable directory.
            let shared = root.join("shared");
            fs::create_dir(&shared).unwrap();
            set_mode(&shared, mode);
            let repo = shared.join("repo");
            fs::write(
                &inputs,
                contract(&repo, &root.join(format!("audit-{label}.jsonl"))),
            )
            .unwrap();
            assert_untrusted(MaintenanceInputs::load(&inputs).unwrap_err(), &shared);

            // The worktree is trusted, but a missing target is below a writable
            // directory inside it.
            let worktree = root.join("repo");
            fs::create_dir(&worktree).unwrap();
            set_mode(&worktree, 0o700);
            let writable = worktree.join("writable");
            fs::create_dir(&writable).unwrap();
            set_mode(&writable, mode);
            let target = writable.join("target");
            fs::write(
                &inputs,
                contract_paths(
                    &worktree,
                    &target,
                    &root.join(format!("audit-target-{label}.jsonl")),
                ),
            )
            .unwrap();
            assert_untrusted(MaintenanceInputs::load(&inputs).unwrap_err(), &writable);
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_alias_in_existing_prefix_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(root.join("missing"), &link).unwrap();
        let worktree = link.join("repo");
        let inputs = root.join("inputs.json");
        fs::write(&inputs, contract(&worktree, &root.join("audit.jsonl"))).unwrap();
        match MaintenanceInputs::load(&inputs).unwrap_err() {
            InputsError::Invalid { path, message } => {
                assert_eq!(path, root.join("missing"), "{message}");
                assert!(message.contains("missing leaf"), "{message}");
            }
            other => panic!("expected Invalid dangling alias, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn configured_root_rejects_a_root_owned_sticky_writable_directory() {
        use std::os::unix::fs::MetadataExt;
        let tmp = Path::new("/tmp");
        let Ok(metadata) = fs::metadata(tmp) else {
            return;
        };
        if metadata.uid() != 0 || metadata.mode() & 0o1000 == 0 || metadata.mode() & 0o022 == 0 {
            return;
        }
        match trusted_directory_allow_missing(tmp).unwrap_err() {
            InputsError::Invalid { message, .. } => {
                assert!(message.contains("sticky"), "{message}")
            }
            other => panic!("expected Invalid sticky root, got {other:?}"),
        }
        let child = tmp.join(format!("ferun-missing-{}-{}", std::process::id(), line!()));
        assert!(!child.exists(), "{} unexpectedly exists", child.display());
        match trusted_directory_allow_missing(&child).unwrap_err() {
            InputsError::Invalid { message, .. } => {
                assert!(message.contains("sticky"), "{message}")
            }
            other => panic!("expected Invalid sticky missing suffix, got {other:?}"),
        }
    }
}
