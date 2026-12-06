use super::*;
use crate::install::InstallEnvironment;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Component;
use std::process::{Command, Output, Stdio};

const LAUNCHCTL: &str = "/bin/launchctl";
const PLUTIL: &str = "/usr/bin/plutil";
const DIAGNOSTICS_ENV: &str = "FERUN_LAUNCHD_DIAGNOSTICS_DIR";
// Never use a `.plist` suffix: diagnostics may live beside LaunchAgents on a
// hostile host, and launchd must never autoload an evidence artifact.
const DIAGNOSTICS_DEFINITION: &str = "definition.plist.bytes";
const DIAGNOSTICS_BEFORE: &str = "bootstrap-before.txt";
const DIAGNOSTICS_RESULT: &str = "bootstrap-result.json";

pub(super) fn user_domain() -> Result<String, SchedulerError> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid != unsafe { libc::getuid() } {
        return Err(SchedulerError(
            "launchd requires a non-elevated GUI user".into(),
        ));
    }
    Ok(format!("gui/{uid}"))
}

fn run(args: &[&str]) -> Result<Output, SchedulerError> {
    Command::new(LAUNCHCTL)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|error| SchedulerError(format!("cannot run launchctl {}: {error}", args[0])))
}

fn checked(action: &str, output: &Output) -> Result<(), SchedulerError> {
    if !output.status.success() {
        return Err(SchedulerError(format!(
            "launchctl {action} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

type DiagnosticExec<'a> =
    dyn FnMut(&str, &[&str], Option<&[u8]>) -> Result<Output, SchedulerError> + 'a;

fn diagnostic_exec(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> Result<Output, SchedulerError> {
    let mut command = Command::new(program);
    command.env_clear().env("LC_ALL", "C").args(args);
    let output = if let Some(bytes) = input {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                let mut stdin = child.stdin.take().expect("piped stdin");
                std::thread::scope(|scope| {
                    // Drain output concurrently so a full diagnostic pipe cannot stall stdin.
                    let write = std::thread::Builder::new()
                        .spawn_scoped(scope, move || stdin.write_all(bytes));
                    let output = child.wait_with_output();
                    write?
                        .join()
                        .map_err(|_| io::Error::other("diagnostic stdin writer panicked"))??;
                    output
                })
            })
    } else {
        command.output()
    };
    output.map_err(|error| {
        SchedulerError(format!(
            "cannot run {program} {}: {error}",
            args.first().copied().unwrap_or("")
        ))
    })
}

/// launchd rejects a definition it cannot attribute ownership to with only an
/// opaque exit 5. Name the real cause before any bootstrap attempt: a volume
/// mounted with "Owners Disabled", or a definition owned by another user.
fn ownership_defect(
    path: &Path,
    euid: u32,
    owner: u32,
    mount_flags: u32,
) -> Option<SchedulerError> {
    let defect = if mount_flags as c_int & libc::MNT_IGNORE_OWNERSHIP != 0 {
        "the volume holding it ignores ownership (statfs flags include MNT_IGNORE_OWNERSHIP: Owners Disabled)".to_owned()
    } else if owner != euid {
        format!("it is owned by uid {owner}, not the invoking uid {euid}")
    } else {
        return None;
    };
    Some(SchedulerError(format!(
        "launchd cannot register the receipt's definition at {}: {defect}; next step: use a HOME \
         on an ownership-enabled volume and fix the verified owner, then repeat the install; \
         sudo is not a fix",
        path.display()
    )))
}

fn mount_flags(path: &Path) -> Result<u32, SchedulerError> {
    let path_text = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| SchedulerError("launchd definition path contains NUL".into()))?;
    let mut facts = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path_text.as_ptr(), facts.as_mut_ptr()) } != 0 {
        return Err(SchedulerError(format!(
            "cannot inspect the volume holding {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(unsafe { facts.assume_init() }.f_flags)
}

/// Read-only preflight: never opens, rewrites, or removes the definition.
fn check_definition_ownership(path: &Path) -> Result<(), SchedulerError> {
    let euid = unsafe { libc::geteuid() };
    let owner = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.uid(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SchedulerError(format!(
                "cannot inspect launchd definition ownership: {error}"
            )));
        }
    };
    // statfs needs an existing path; the definition or its nearest ancestor
    // (the LaunchAgents directory) identifies the same volume.
    let mut probe = path;
    loop {
        match fs::symlink_metadata(probe) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => match probe.parent() {
                Some(parent) => probe = parent,
                None => return Ok(()),
            },
            Err(error) => {
                return Err(SchedulerError(format!(
                    "cannot inspect the launchd definition volume: {error}"
                )));
            }
        }
    }
    ownership_defect(path, euid, owner, mount_flags(probe)?).map_or(Ok(()), Err)
}

fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_ancestor(dir: &File, uid: u32) -> io::Result<fs::Metadata> {
    let metadata = dir.metadata()?;
    let root_sticky = metadata.uid() == 0 && metadata.mode() & libc::S_ISVTX as u32 != 0;
    if !metadata.is_dir()
        || (metadata.uid() != 0 && metadata.uid() != uid)
        || (metadata.mode() & 0o022 != 0 && !root_sticky)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ancestor is not a trusted directory",
        ));
    }

    // Mode bits alone do not account for macOS extended ACL grants.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, id: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }
    let acl = unsafe { acl_get_fd_np(dir.as_raw_fd(), 0x100) }; // ACL_TYPE_EXTENDED
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(metadata)
        } else {
            Err(error)
        };
    }
    let mut id = 0; // ACL_FIRST_ENTRY
    let result = loop {
        let mut entry = std::ptr::null_mut();
        if unsafe { acl_get_entry(acl, id, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            break if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(metadata)
            } else {
                Err(error)
            };
        }
        let mut tag = 0;
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != 2 {
            // Only ACL_EXTENDED_DENY entries are safe.
            break Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "extended ACL may grant another user access",
            ));
        }
        id = -1; // ACL_NEXT_ENTRY
    };
    unsafe { acl_free(acl) };
    result
}

/// Opt-in, best-effort evidence for an actual launchd bootstrap.
///
/// The directory is deliberately an explicit environment variable rather than
/// a CLI flag: the hosted runner can point it at private scratch without
/// changing the product invocation or its rollback path. Evidence writes never
/// become a bootstrap decision; they only describe what the product observed.
#[derive(Debug)]
pub(super) struct Diagnostics {
    dir: PathBuf,
    root: File,
}

impl Diagnostics {
    pub(super) fn from_environment(
        environment: &InstallEnvironment,
    ) -> Result<Option<Self>, SchedulerError> {
        environment
            .get(DIAGNOSTICS_ENV)
            .map(|value| Self::new(PathBuf::from(value)))
            .transpose()
    }

    fn new(dir: PathBuf) -> Result<Self, SchedulerError> {
        if !dir.is_absolute()
            || dir.to_str().is_none_or(|text| {
                text.contains('\0')
                    || (text.len() > 1 && (text.ends_with('/') || text.contains("//")))
            })
            || dir
                .components()
                .any(|component| component == Component::ParentDir)
        {
            return Err(SchedulerError(format!(
                "{DIAGNOSTICS_ENV} must be an absolute normalized path"
            )));
        }
        let untrusted = |error| {
            SchedulerError(format!(
                "{DIAGNOSTICS_ENV} cannot open trusted directory {} without symbolic links: {error}",
                dir.display()
            ))
        };
        let uid = unsafe { libc::geteuid() };
        let mut root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")
            .map_err(untrusted)?;
        // Validate and descend through the same descriptors, never by reopening a path.
        let mut metadata = check_ancestor(&root, uid).map_err(untrusted)?;
        for component in dir.components().skip(1) {
            let Component::Normal(name) = component else {
                unreachable!("only absolute paths without parent components are accepted");
            };
            let name = CString::new(name.as_encoded_bytes()).expect("path contains no NUL");
            root = open_directory_at(&root, &name).map_err(untrusted)?;
            metadata = check_ancestor(&root, uid).map_err(untrusted)?;
        }
        if metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(SchedulerError(format!(
                "{DIAGNOSTICS_ENV} must be a preexisting owner-only private directory"
            )));
        }
        Ok(Self { dir, root })
    }

    fn before(
        &self,
        job: &Job<'_>,
        definition_path: &Path,
        bytes: &[u8],
        exec: &mut DiagnosticExec<'_>,
    ) -> Option<(File, BeforeFacts)> {
        let attempt_name = format!("attempt-{}", job.file.launchd_nonce());
        let attempt = self.create_attempt(&attempt_name).ok()?;
        let attempt_path = self.dir.join(&attempt_name);
        let definition_artifact = self
            .write_at(&attempt, DIAGNOSTICS_DEFINITION, bytes)
            .err()
            .map(|error| error.to_string());
        let lint_args = ["-lint", "-"];
        // Do not reopen the evidence artifact by name: it could have been replaced.
        let lint_result = if definition_artifact.is_none() {
            exec(PLUTIL, &lint_args, Some(bytes))
        } else {
            Err(SchedulerError(
                "skipped: definition artifact was not written exclusively".to_owned(),
            ))
        };
        let lint = CommandFacts::from_result(PLUTIL, &lint_args, &lint_result);
        let domain = CommandFacts::run(exec, LAUNCHCTL, &["print", job.domain]);
        let label = CommandFacts::run(exec, LAUNCHCTL, &["print", &job.target]);
        let label_identity_matches = label.is_success()
            && label.stderr.trim().is_empty()
            && job.matches(&label.stdout, definition_path);
        let mut facts = BeforeFacts {
            attempt_name,
            attempt_path,
            domain: job.domain.to_owned(),
            target: job.target.clone(),
            definition_path: definition_path.to_path_buf(),
            definition_sha256: job.file.sha256.clone(),
            lint_written: definition_artifact.is_none(),
            definition_artifact,
            before_artifact: None,
            lint,
            domain_print: domain,
            label_print: label,
            label_identity_matches,
            definition: PermissionFacts::inspect(definition_path),
            definition_parent: definition_path
                .parent()
                .map(PermissionFacts::inspect)
                .unwrap_or_else(|| PermissionFacts::missing("<no parent>")),
            stdout_log: job
                .file
                .launchd_evidence()
                .and_then(|evidence| evidence.stdout_path.as_deref())
                .map(PermissionFacts::inspect)
                .unwrap_or_else(|| PermissionFacts::missing("<not recorded>")),
            stderr_log: job
                .file
                .launchd_evidence()
                .and_then(|evidence| evidence.stderr_path.as_deref())
                .map(PermissionFacts::inspect)
                .unwrap_or_else(|| PermissionFacts::missing("<not recorded>")),
        };
        let before = facts.render_before();
        facts.before_artifact = self
            .write_at(&attempt, DIAGNOSTICS_BEFORE, before.as_bytes())
            .err()
            .map(|error| error.to_string());
        Some((attempt, facts))
    }

    fn after(
        &self,
        attempt: &File,
        facts: &BeforeFacts,
        bootstrap: &Result<Output, SchedulerError>,
    ) {
        let definition_path = facts.definition_path.to_string_lossy();
        let bootstrap_args = ["bootstrap", facts.domain.as_str(), definition_path.as_ref()];
        let bootstrap = CommandFacts::from_result(LAUNCHCTL, &bootstrap_args, bootstrap);
        let (outcome, classification, source) = if bootstrap.is_success() {
            ("success", "none", "bootstrap")
        } else {
            let (classification, source) = facts.classify();
            ("failure", classification, source)
        };
        let result = serde_json::json!({
            "schema": "ferun.launchd.bootstrap-result/v1",
            "outcome": outcome,
            "classification": classification,
            "classification_source": source,
            "attempt_name": &facts.attempt_name,
            "attempt_path": &facts.attempt_path,
            "domain": &facts.domain,
            "service_target": &facts.target,
            "definition_path": &facts.definition_path,
            "definition_sha256": &facts.definition_sha256,
            "definition_artifact": &facts.definition_artifact,
            "before_artifact": &facts.before_artifact,
            "plist_lint": facts.lint.json(),
            "domain_print": facts.domain_print.json(),
            "label_print": facts.label_print.json(),
            "label_identity_matches_receipt": facts.label_identity_matches,
            "definition": facts.definition.json(),
            "definition_parent": facts.definition_parent.json(),
            "stdout_log": facts.stdout_log.json(),
            "stderr_log": facts.stderr_log.json(),
            "bootstrap": bootstrap.json(),
        });
        let bytes = serde_json::to_vec_pretty(&result).unwrap_or_default();
        let _ = self.write_at(attempt, DIAGNOSTICS_RESULT, &bytes);
    }

    fn create_attempt(&self, name: &str) -> io::Result<File> {
        let name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid diagnostic name"))?;
        let created = unsafe { libc::mkdirat(self.root.as_raw_fd(), name.as_ptr(), 0o700) };
        if created != 0 {
            return Err(io::Error::last_os_error());
        }
        let attempt = open_directory_at(&self.root, &name)?;
        let metadata = attempt.metadata()?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "diagnostic attempt directory is not private",
            ));
        }
        Ok(attempt)
    }

    fn write_at(&self, dir: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
        let name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid diagnostic name"))?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes)?;
        file.sync_all()?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "diagnostic artifact is not a private regular file",
            ));
        }
        Ok(())
    }
}

struct CommandFacts {
    program: String,
    args: Vec<String>,
    status: Option<i32>,
    stdout: String,
    stderr: String,
    error: Option<String>,
}

impl CommandFacts {
    fn run(exec: &mut DiagnosticExec<'_>, program: &str, args: &[&str]) -> Self {
        let result = exec(program, args, None);
        Self::from_result(program, args, &result)
    }

    fn from_result(program: &str, args: &[&str], result: &Result<Output, SchedulerError>) -> Self {
        let mut facts = Self {
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            status: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
        };
        match result {
            Ok(output) => {
                facts.status = output.status.code();
                facts.stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                facts.stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            }
            Err(error) => facts.error = Some(error.0.clone()),
        }
        facts
    }

    fn is_success(&self) -> bool {
        self.error.is_none() && self.status == Some(0)
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "program": self.program,
            "args": self.args,
            "status": self.status,
            "success": self.is_success(),
            "stdout_bytes": self.stdout.len(),
            "stdout_sha256": crate::install::sha256::digest_hex(self.stdout.as_bytes()),
            "stderr": self.stderr,
            "error": self.error,
        })
    }

    fn render(&self, out: &mut String, prefix: &str) {
        use std::fmt::Write as _;
        let _ = writeln!(out, "{prefix}.program={}", self.program);
        let _ = writeln!(out, "{prefix}.args={:?}", self.args);
        let _ = writeln!(out, "{prefix}.status={:?}", self.status);
        let _ = writeln!(out, "{prefix}.success={}", self.is_success());
        let _ = writeln!(out, "{prefix}.stdout_bytes={}", self.stdout.len());
        let _ = writeln!(out, "{prefix}.stdout<<\n{}\n>>", self.stdout);
        let _ = writeln!(out, "{prefix}.stderr<<\n{}\n>>", self.stderr);
        let _ = writeln!(out, "{prefix}.error={:?}", self.error);
    }
}

struct PermissionFacts {
    path: String,
    kind: String,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
    nlink: Option<u64>,
    len: Option<u64>,
    error: Option<String>,
}

impl PermissionFacts {
    fn inspect(path: &Path) -> Self {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Self {
                path: path.display().to_string(),
                kind: if metadata.file_type().is_symlink() {
                    "symlink"
                } else if metadata.is_dir() {
                    "directory"
                } else if metadata.is_file() {
                    "file"
                } else {
                    "other"
                }
                .to_owned(),
                uid: Some(metadata.uid()),
                gid: Some(metadata.gid()),
                mode: Some(metadata.mode()),
                nlink: Some(metadata.nlink()),
                len: Some(metadata.len()),
                error: None,
            },
            Err(error) => Self::missing(path).with_error(error.to_string()),
        }
    }

    fn missing(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().display().to_string(),
            kind: "missing".to_owned(),
            uid: None,
            gid: None,
            mode: None,
            nlink: None,
            len: None,
            error: None,
        }
    }

    fn with_error(mut self, error: String) -> Self {
        self.error = Some(error);
        self
    }

    fn insecure_definition(&self) -> bool {
        self.error.is_none()
            && (self.kind != "file"
                || self.nlink != Some(1)
                || self.uid != Some(unsafe { libc::geteuid() })
                || self.mode.is_some_and(|mode| mode & 0o022 != 0))
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.path,
            "kind": self.kind,
            "uid": self.uid,
            "gid": self.gid,
            "mode": self.mode,
            "nlink": self.nlink,
            "len": self.len,
            "error": self.error,
        })
    }

    fn render(&self, out: &mut String, prefix: &str) {
        use std::fmt::Write as _;
        let _ = writeln!(out, "{prefix}.path={}", self.path);
        let _ = writeln!(out, "{prefix}.kind={}", self.kind);
        let _ = writeln!(out, "{prefix}.uid={:?}", self.uid);
        let _ = writeln!(out, "{prefix}.gid={:?}", self.gid);
        let _ = writeln!(out, "{prefix}.mode={:?}", self.mode);
        let _ = writeln!(out, "{prefix}.nlink={:?}", self.nlink);
        let _ = writeln!(out, "{prefix}.len={:?}", self.len);
        let _ = writeln!(out, "{prefix}.error={:?}", self.error);
    }
}

struct BeforeFacts {
    attempt_name: String,
    attempt_path: PathBuf,
    domain: String,
    target: String,
    definition_path: PathBuf,
    definition_sha256: String,
    lint_written: bool,
    definition_artifact: Option<String>,
    before_artifact: Option<String>,
    lint: CommandFacts,
    domain_print: CommandFacts,
    label_print: CommandFacts,
    label_identity_matches: bool,
    definition: PermissionFacts,
    definition_parent: PermissionFacts,
    stdout_log: PermissionFacts,
    stderr_log: PermissionFacts,
}

impl BeforeFacts {
    fn lint_proves_invalid(&self) -> bool {
        if !self.lint_written
            || self.lint.error.is_some()
            || !self.lint.status.is_some_and(|status| status != 0)
        {
            return false;
        }
        // Only parser diagnostics for the controlled stdin input are proof.
        // In particular, nonzero status and file-open/read errors are not.
        let text = match (self.lint.stdout.trim_end(), self.lint.stderr.trim_end()) {
            ("", text) | (text, "") => text,
            _ => return false,
        };
        let Some(body) = text
            .strip_prefix("<stdin>: (")
            .and_then(|body| body.strip_suffix(')'))
        else {
            return false;
        };
        ![
            "No such file or directory",
            "Permission denied",
            "Operation not permitted",
            "Is a directory",
            "Input/output error",
        ]
        .iter()
        .any(|marker| body.contains(marker))
            && [
                "Property List error",
                "Unexpected character",
                "Encountered unknown tag",
                "Malformed",
            ]
            .iter()
            .any(|marker| body.starts_with(marker))
    }

    fn classify(&self) -> (&'static str, &'static str) {
        if self.lint_proves_invalid() {
            ("plist_invalid", "plutil -lint")
        } else if self.definition.insecure_definition() {
            ("insecure", "definition metadata")
        } else if !self.domain_print.is_success()
            && self.domain_print.error.is_none()
            && self.domain_print.status.is_some_and(|status| status != 0)
            && self
                .domain_print
                .stderr
                .contains("Could not find domain for user gui:")
        {
            ("domain_unavailable", "launchctl print gui/<uid>")
        } else if self.label_print.is_success() {
            // Only the exact receipt-bound service may be called "already
            // registered". A foreign service under the same label is never a
            // safe no-op and must remain an unknown conflict.
            if self.label_identity_matches {
                ("already_registered", "launchctl print <target>")
            } else {
                ("unknown", "launchctl print <target>")
            }
        } else {
            ("unknown", "bootstrap")
        }
    }

    fn render_before(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "schema=ferun.launchd.bootstrap-before/v1");
        let _ = writeln!(out, "attempt_name={}", self.attempt_name);
        let _ = writeln!(out, "attempt_path={}", self.attempt_path.display());
        let _ = writeln!(out, "domain={}", self.domain);
        let _ = writeln!(out, "service_target={}", self.target);
        let _ = writeln!(out, "definition_path={}", self.definition_path.display());
        let _ = writeln!(out, "definition_sha256={}", self.definition_sha256);
        let _ = writeln!(out, "definition_artifact={:?}", self.definition_artifact);
        let _ = writeln!(out, "plist_lint_written={}", self.lint_written);
        let _ = writeln!(
            out,
            "label_identity_matches_receipt={}",
            self.label_identity_matches
        );
        self.lint.render(&mut out, "plist_lint");
        self.domain_print.render(&mut out, "domain_print");
        self.label_print.render(&mut out, "label_print");
        self.definition.render(&mut out, "definition");
        self.definition_parent.render(&mut out, "definition_parent");
        self.stdout_log.render(&mut out, "stdout_log");
        self.stderr_log.render(&mut out, "stderr_log");
        out
    }
}

pub(super) fn register(
    files: &[SchedulerFile],
    diagnostics: Option<&Diagnostics>,
) -> Result<(), SchedulerError> {
    let domain = user_domain()?;
    let mut enter = diagnostic_exec;
    let exec: &mut DiagnosticExec<'_> = &mut enter;
    register_with_diagnostics(&mut run, exec, &domain, files, diagnostics)
}

pub(super) fn unregister(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    unregister_with(&mut run, &user_domain()?, files)
}

pub(super) fn verify_live(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    verify_live_with(&mut run, &user_domain()?, files)
}

fn verify_live_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    job.require_enabled(run)?;
    if job.owned_if_present(run)? {
        Ok(())
    } else {
        Err(SchedulerError(
            "the receipt's launchd registration is absent".into(),
        ))
    }
}

pub(super) fn verify_absent(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    verify_absent_with(&mut run, &user_domain()?, files)
}

fn verify_absent_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    if Job::new(domain, files)?.owned_if_present(run)? {
        return Err(SchedulerError(
            "launchd job reappeared during cleanup; refusing to remove its logs".into(),
        ));
    }
    Ok(())
}

type Run<'a> = dyn FnMut(&[&str]) -> Result<Output, SchedulerError> + 'a;

#[cfg(test)]
fn register_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let mut enter = diagnostic_exec;
    let exec: &mut DiagnosticExec<'_> = &mut enter;
    register_with_diagnostics(run, exec, domain, files, None)
}

fn register_with_diagnostics(
    run: &mut Run<'_>,
    exec: &mut DiagnosticExec<'_>,
    domain: &str,
    files: &[SchedulerFile],
    diagnostics: Option<&Diagnostics>,
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    if job.owned_if_present(run)? {
        return Err(SchedulerError(
            "the receipt's launchd registration is already loaded".into(),
        ));
    }
    // Name an unusable definition before bootstrapping: launchd would only
    // report an opaque exit 5. Diagnostics still run on the real attempt.
    check_definition_ownership(&job.file.path)?;
    job.require_enabled(run)?;
    let (path, bytes) = job.definition()?;
    let path_text = path
        .to_str()
        .ok_or_else(|| SchedulerError("non-UTF-8 launchd definition path".into()))?;
    // Evidence is collected before the one real bootstrap invocation. It never
    // alters the argv, the attempt, or the caller's rollback decision.
    let before = diagnostics.and_then(|diagnostics| diagnostics.before(&job, &path, &bytes, exec));
    let bootstrap = run(&["bootstrap", domain, path_text]);
    if let (Some(diagnostics), Some((attempt, before))) = (diagnostics, before.as_ref()) {
        diagnostics.after(attempt, before, &bootstrap);
    }
    checked("bootstrap", &bootstrap?)?;
    // Installer rollback uses unregister, which independently attests identity or absence.
    job.require_enabled(run)?;
    if !job.owned_if_present(run)? {
        return Err(SchedulerError(
            "launchctl bootstrap exited successfully but the registration is absent".into(),
        ));
    }
    Ok(())
}

fn unregister_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    if job.owned_if_present(run)? {
        job.require_enabled(run)?;
        checked("bootout", &run(&["bootout", &job.target])?)?;
        if job.owned_if_present(run)? {
            return Err(SchedulerError(
                "launchd registration is still present after bootout; retry uninstall".into(),
            ));
        }
    }
    Ok(())
}

struct Job<'a> {
    domain: &'a str,
    target: String,
    label: String,
    file: &'a SchedulerFile,
}

impl<'a> Job<'a> {
    fn new(domain: &'a str, files: &'a [SchedulerFile]) -> Result<Self, SchedulerError> {
        let [file] = files else {
            return Err(SchedulerError(
                "expected one owned launchd definition".into(),
            ));
        };
        let parent = file
            .path
            .parent()
            .ok_or_else(|| SchedulerError("missing launchd definition directory".into()))?;
        let evidence = file.launchd_evidence();
        if render_definitions(
            Platform::Launchd,
            &file.launchd_argv,
            parent,
            &file.launchd_nonce,
            evidence,
        )? != files
        {
            return Err(SchedulerError(
                "launchd definition does not exactly match the receipt".into(),
            ));
        }
        let label = format!("{LAUNCHD_LABEL}.{}", file.launchd_nonce);
        let target = format!("{domain}/{label}");
        if let Some(evidence) = evidence
            && evidence.service_target != target
        {
            return Err(SchedulerError(
                "receipt launchd service target differs from this GUI domain".into(),
            ));
        }
        Ok(Self {
            domain,
            target,
            label,
            file,
        })
    }

    fn definition(&self) -> Result<(PathBuf, Vec<u8>), SchedulerError> {
        let (path, bytes) = crate::install::inputs::read_owned_file(
            &self.file.path,
            self.file.contents.len() as u64,
        )
        .map_err(|error| SchedulerError(format!("cannot attest launchd definition: {error}")))?;
        if bytes != self.file.contents {
            return Err(SchedulerError(
                "launchd definition bytes differ from the receipt".into(),
            ));
        }
        Ok((path, bytes))
    }

    fn owned_if_present(&self, run: &mut Run<'_>) -> Result<bool, SchedulerError> {
        let output = run(&["print", &self.target])?;
        let uid = self.domain.strip_prefix("gui/").unwrap();
        if output.status.code() == Some(113)
            && output.stdout.is_empty()
            && std::str::from_utf8(&output.stderr).is_ok_and(|text| {
                text.trim()
                    == format!(
                        "Bad request.\nCould not find service \"{}\" in domain for user gui: {uid}",
                        self.label
                    )
            })
        {
            return Ok(false);
        }
        checked("print", &output)?;
        let (path, _) = self.definition()?;
        if !output.stderr.is_empty()
            || !std::str::from_utf8(&output.stdout).is_ok_and(|text| self.matches(text, &path))
        {
            return Err(SchedulerError("launchd live identity differs from the receipt or cannot be verified; refusing to touch it".into()));
        }
        Ok(true)
    }

    fn require_enabled(&self, run: &mut Run<'_>) -> Result<(), SchedulerError> {
        let output = run(&["print-disabled", self.domain])?;
        checked("print-disabled", &output)?;
        let unambiguous = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(disabled_services)
            .is_some_and(|rows| rows.iter().all(|(label, _)| *label != self.label));
        if !output.stderr.is_empty() || !unambiguous {
            return Err(SchedulerError(
                "launchd override exists or its absence cannot be verified".into(),
            ));
        }
        Ok(())
    }

    // launchctl print is diagnostic, not a stable API. Only accept a recognized
    // shape; a new/ambiguous execution setting is never permission to boot out.
    fn matches(&self, text: &str, path: &Path) -> bool {
        let Some(body) = text
            .trim()
            .strip_prefix(&format!("{} = {{\n", self.target))
            .and_then(|text| text.strip_suffix("\n}"))
        else {
            return false;
        };
        let Some(fields) = fields(body) else {
            return false;
        };
        let evidence = self.file.launchd_evidence();
        let scalar = |key| {
            fields.get(key).and_then(|values| match values.as_slice() {
                [value] => Some(*value),
                _ => None,
            })
        };
        let has_stdout =
            fields.contains_key("stdout path") || fields.contains_key("standard out path");
        let has_stderr =
            fields.contains_key("stderr path") || fields.contains_key("standard error path");
        scalar("path") == path.to_str()
            && scalar("type") == Some("LaunchAgent")
            && scalar("program") == self.file.launchd_argv.first().map(String::as_str)
            && fields
                .get("arguments")
                .is_some_and(|args| *args == self.file.launchd_argv)
            && scalar("run interval") == Some("3600 seconds")
            && scalar("domain").is_some_and(|value| {
                value == self.domain
                    || value
                        .strip_prefix(self.domain)
                        .and_then(|v| v.strip_prefix(" ["))
                        .and_then(|v| v.strip_suffix(']'))
                        .is_some_and(|v| v.parse::<u64>().is_ok())
            })
            && match evidence {
                Some(_) => has_stdout && has_stderr && fields.contains_key("environment"),
                // Legacy receipts predate stream evidence; they must not acquire it.
                None => !has_stdout && !has_stderr,
            }
            && fields.iter().all(|(key, values)| match *key {
                "path" | "type" | "program" | "arguments" | "run interval" | "domain" => true,
                "properties" => scalar("properties").is_some_and(|value| {
                    value.split(" | ").all(|p| {
                        matches!(
                            p,
                            "(none)" | "inferred program" | "managed LWCR" | "has LWCR"
                        )
                    })
                }),
                "environment" => match evidence {
                    Some(evidence) => {
                        environment_matches(values, &evidence.environment, &self.label)
                    }
                    None => values.as_slice() == [format!("XPC_SERVICE_NAME => {}", self.label)],
                },
                "stdout path" | "standard out path" => {
                    scalar(*key)
                        == evidence
                            .and_then(|evidence| evidence.stdout_path.as_deref())
                            .and_then(Path::to_str)
                }
                "stderr path" | "standard error path" => {
                    scalar(*key)
                        == evidence
                            .and_then(|evidence| evidence.stderr_path.as_deref())
                            .and_then(Path::to_str)
                }
                "default environment" => environment_rows(values).is_some_and(|rows| {
                    rows.into_iter().all(|(key, value)| {
                        (key == "PATH" && value == "/usr/bin:/bin:/usr/sbin:/sbin")
                            || session_metadata(key)
                    })
                }),
                "inherited environment" => environment_rows(values).is_some_and(|rows| {
                    rows.into_iter().all(|(key, value)| {
                        session_metadata(key)
                            || evidence.is_some_and(|evidence| {
                                evidence
                                    .environment
                                    .iter()
                                    .any(|var| var.name == key && var.value == value)
                            })
                    })
                }),
                "event triggers"
                | "event channels"
                | "endpoints"
                | "dynamic endpoints"
                | "pid-local endpoints"
                | "instance-specific endpoints"
                | "sockets"
                | "instances" => values.is_empty(),
                "active count"
                | "copy count"
                | "state"
                | "runs"
                | "last exit code"
                | "last terminating signal"
                | "pid"
                | "immediate reason"
                | "forks"
                | "execs"
                | "initialized"
                | "trampolined"
                | "started suspended"
                | "proxy started suspended"
                | "successive crashes"
                | "job state"
                | "asid" => scalar(*key).is_some(),
                "probabilistic guard malloc policy" => match values.as_slice() {
                    [activation, sample] => {
                        guard_malloc_rate(activation, "activation rate = ")
                            && guard_malloc_rate(sample, "sample rate = ")
                    }
                    _ => false,
                },
                "spawn type" => scalar(*key).is_some_and(valid_spawn_type),
                "spawn role" => scalar(*key) == Some("(null)"),
                "minimum runtime" => scalar(*key) == Some("10"),
                "exit timeout" => scalar(*key) == Some("5"),
                "jetsam priority"
                | "jetsam memory limit (active)"
                | "jetsam memory limit (inactive)"
                | "jetsamproperties category"
                | "jetsam thread limit"
                | "cpumon" => scalar(*key).is_some(),
                _ => false,
            })
    }
}

fn guard_malloc_rate(row: &str, field: &str) -> bool {
    row.strip_prefix(field)
        .and_then(|rate| rate.split_once('/'))
        .is_some_and(|(numerator, denominator)| {
            [numerator, denominator]
                .into_iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn session_metadata(key: &str) -> bool {
    matches!(
        key,
        "SSH_AUTH_SOCK" | "__CF_USER_TEXT_ENCODING" | "LOGNAME" | "USER"
    )
}

fn valid_spawn_type(value: &str) -> bool {
    value == "daemon"
        || value
            .strip_prefix("daemon (")
            .and_then(|value| value.strip_suffix(')'))
            .is_some_and(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
}

fn environment_rows<'a>(values: &[&'a str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut rows = BTreeMap::new();
    for row in values {
        let (key, value) = row.split_once(" => ")?;
        if rows.insert(key, value).is_some() {
            return None;
        }
    }
    Some(rows)
}

fn environment_matches(values: &[&str], expected: &[LaunchdEnvVar], label: &str) -> bool {
    let Some(rows) = environment_rows(values) else {
        return false;
    };
    // System-added metadata is recognized explicitly; every other extra key is
    // either an unbound Cargo override or arbitrary environment and is refused.
    for (key, value) in &rows {
        if expected.iter().any(|var| var.name.as_str() == *key) {
            continue;
        }
        if *key == "XPC_SERVICE_NAME" {
            if *value != label {
                return false;
            }
        } else if *key != "__CF_USER_TEXT_ENCODING" {
            return false;
        }
    }
    expected
        .iter()
        .all(|var| rows.get(var.name.as_str()) == Some(&var.value.as_str()))
}

/// Parse only the `disabled services` block; newer launchctl output may append
/// `login item associations` and other sections.
fn disabled_services(text: &str) -> Option<Vec<(&str, &str)>> {
    let mut rows = Vec::new();
    let mut found = false;
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed == "disabled services = {}" {
                found = true;
                continue;
            }
            if trimmed == "disabled services = {" {
                found = true;
                in_block = true;
            }
            continue;
        }
        if trimmed == "}" {
            in_block = false;
            break;
        }
        if trimmed.is_empty() {
            continue;
        }
        let (label, state) = trimmed.split_once(" => ")?;
        let label = label.strip_prefix('"')?.strip_suffix('"')?;
        if label.contains('"') || !matches!(state, "enabled" | "disabled" | "true" | "false") {
            return None;
        }
        if rows.iter().any(|(previous, _)| *previous == label) {
            return None;
        }
        rows.push((label, state));
    }
    if !found || in_block {
        return None;
    }
    Some(rows)
}

fn fields(body: &str) -> Option<BTreeMap<&str, Vec<&str>>> {
    let mut result = BTreeMap::new();
    let mut lines = body.lines();
    while let Some(line) = lines.next() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.strip_prefix('\t')?.split_once(" = ")?;
        let values = if value == "{" {
            let mut values = Vec::new();
            loop {
                let row = lines.next()?;
                if row == "\t}" {
                    break;
                }
                values.push(row.strip_prefix("\t\t")?);
            }
            values
        } else {
            vec![value]
        };
        if result.insert(key, values).is_some() {
            return None;
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::rc::Rc;

    const DOMAIN: &str = "gui/501";
    const NONCE: &str = "12345678123456781234567812345678";
    const LABEL: &str = "io.github.ferun.maintenance.12345678123456781234567812345678";

    fn fixture() -> (tempfile::TempDir, Vec<SchedulerFile>, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        let evidence = LaunchdEvidence {
            service_target: format!("{DOMAIN}/{LABEL}"),
            environment: vec![
                LaunchdEnvVar {
                    name: "CARGO_HOME".to_owned(),
                    value: "/home/me/.cargo".to_owned(),
                },
                LaunchdEnvVar {
                    name: "HOME".to_owned(),
                    value: "/home/me".to_owned(),
                },
                LaunchdEnvVar {
                    name: "TMPDIR".to_owned(),
                    value: "/tmp/".to_owned(),
                },
            ],
            stdout_path: Some(path.join("job.stdout.log")),
            stderr_path: Some(path.join("job.stderr.log")),
            stdout_log: None,
            stderr_log: None,
        };
        let files = render_definitions(
            Platform::Launchd,
            &[
                "/path with spaces/ferun".to_owned(),
                "maintain".to_owned(),
                "--inputs".to_owned(),
                "/tmp/input & data".to_owned(),
            ],
            &path,
            "12345678123456781234567812345678",
            Some(&evidence),
        )
        .unwrap();
        std::fs::write(&files[0].path, &files[0].contents).unwrap();
        let live = format!(
            "{DOMAIN}/{LABEL} = {{
	active count = 0
	path = {}
	type = LaunchAgent
	state = not running

	program = /path with spaces/ferun
	arguments = {{
		/path with spaces/ferun
		maintain
		--inputs
		/tmp/input & data
	}}

	stdout path = {}
	stderr path = {}
	inherited environment = {{
		SSH_AUTH_SOCK => /private/tmp/com.apple.launchd.fixture/Listeners
	}}

	default environment = {{
		PATH => /usr/bin:/bin:/usr/sbin:/sbin
	}}

	environment = {{
		CARGO_HOME => /home/me/.cargo
		HOME => /home/me
		TMPDIR => /tmp/
		XPC_SERVICE_NAME => {LABEL}
	}}

	domain = {DOMAIN} [100003]
	asid = 100003
	minimum runtime = 10
	exit timeout = 5
	runs = 0
	last exit code = (never exited)
	spawn type = daemon (3)
	jetsam priority = 40
	jetsam memory limit (active) = (unlimited)
	jetsam memory limit (inactive) = (unlimited)
	jetsamproperties category = daemon
	jetsam thread limit = 32
	cpumon = default
	probabilistic guard malloc policy = {{
		activation rate = 1/1000
		sample rate = 1/0
	}}

	properties = inferred program
	run interval = 3600 seconds
}}
",
            files[0].path.display(),
            evidence.stdout_path.as_ref().unwrap().display(),
            evidence.stderr_path.as_ref().unwrap().display(),
        );
        (dir, files, live)
    }

    fn status(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_owned(),
            stderr: stderr.as_bytes().to_owned(),
        }
    }

    fn absent() -> Output {
        status(
            113,
            "",
            &format!(
                "Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: 501\n"
            ),
        )
    }

    fn no_override() -> Output {
        status(0, "disabled services = {\n}\n", "")
    }

    fn no_override_with_login_items() -> Output {
        status(
            0,
            "disabled services = {\n}\nlogin item associations = {\n\t\"com.example.login\" => {\n\t\t\"id\" => \"fixture\"\n\t}\n}\n",
            "",
        )
    }

    #[test]
    fn bootstrap_nonzero_or_success_without_live_registration_is_not_success() {
        let (_dir, files, live) = fixture();
        let drift = live.replace("/tmp/input & data", "/tmp/foreign-input");
        for (outputs, want_ok) in [
            (
                vec![absent(), no_override(), status(5, "", "bootstrap denied")],
                false,
            ),
            (
                vec![
                    absent(),
                    no_override(),
                    status(0, "", ""),
                    no_override(),
                    absent(),
                ],
                false,
            ),
            (
                vec![
                    absent(),
                    no_override(),
                    status(0, "", ""),
                    no_override(),
                    status(0, &drift, ""),
                ],
                false,
            ),
            (
                vec![
                    absent(),
                    no_override_with_login_items(),
                    status(0, "", ""),
                    no_override_with_login_items(),
                    status(0, &live, ""),
                ],
                true,
            ),
        ] {
            let mut outputs = VecDeque::from(outputs);
            assert_eq!(
                register_with(&mut |_| Ok(outputs.pop_front().unwrap()), DOMAIN, &files).is_ok(),
                want_ok
            );
            assert!(outputs.is_empty());
        }
    }

    #[test]
    fn a_matching_path_cannot_authorize_removal_when_live_identity_drifts() {
        let (_dir, files, live) = fixture();
        for text in [
            format!("path = {}\n", files[0].path.display()),
            live.replace("/tmp/input & data", "/tmp/other-input"),
            live.replace("3600 seconds", "30 seconds"),
            live.replace("inferred program", "runatload | inferred program"),
            live.replace("\tproperties", "\tworking directory = /tmp\n\tproperties"),
            live.replace(LABEL, "other-label"),
            live.replace("CARGO_HOME => /home/me/.cargo", "CARGO_HOME => /tmp/other"),
            live.replace(
                "XPC_SERVICE_NAME =>",
                "SECRET_TOKEN => x\n\t\tXPC_SERVICE_NAME =>",
            ),
            live.replace("job.stdout.log", "foreign.stdout.log"),
            live.replace("job.stderr.log", "foreign.stderr.log"),
        ] {
            assert!(
                unregister_with(
                    &mut |args| {
                        assert_eq!(args[0], "print");
                        Ok(status(0, &text, ""))
                    },
                    DOMAIN,
                    &files
                )
                .is_err()
            );
        }
        std::fs::write(&files[0].path, b"modified").unwrap();
        assert!(unregister_with(&mut |_| Ok(status(0, &live, "")), DOMAIN, &files).is_err());
    }

    #[test]
    fn actual_print_variants_match_but_conflict_and_missing_streams_do_not() {
        let (_dir, files, live) = fixture();
        let job = Job::new(DOMAIN, &files).unwrap();
        let path = files[0].path.clone();
        let with_cf = live.replace(
            "XPC_SERVICE_NAME =>",
            "__CF_USER_TEXT_ENCODING => 0x1F5:0:0\n\t\tXPC_SERVICE_NAME =>",
        );
        let with_rustflags = live.replace(
            "XPC_SERVICE_NAME =>",
            "RUSTFLAGS => -C target-cpu=native\n\t\tXPC_SERVICE_NAME =>",
        );
        let missing_stdout = live
            .lines()
            .filter(|line| !line.contains("stdout path ="))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(job.matches(&live, &path));
        assert!(job.matches(&with_cf, &path));
        assert!(!job.matches(&with_rustflags, &path));
        assert!(!job.matches(&missing_stdout, &path));
        assert!(!job.matches(&live.replace("daemon (3)", "runner (3)"), &path));
        assert!(!job.matches(
            &live.replace("sample rate = 1/0", "unexpected = 1/0"),
            &path
        ));
    }

    #[test]
    fn declared_environment_is_required_and_inherited_build_overrides_refuse() {
        let (_dir, files, live) = fixture();
        let job = Job::new(DOMAIN, &files).unwrap();
        let without_job_env = live.replace(
            &format!("\tenvironment = {{\n\t\tCARGO_HOME => /home/me/.cargo\n\t\tHOME => /home/me\n\t\tTMPDIR => /tmp/\n\t\tXPC_SERVICE_NAME => {LABEL}\n\t}}\n"),
            "",
        );
        // Without PGM this also exercises systems that don't emit that block.
        let check = |text: &str| {
            job.matches(
                &text.replace("\tprobabilistic guard malloc policy = {\n\t\tactivation rate = 1/1000\n\t\tsample rate = 1/0\n\t}\n", ""),
                &files[0].path,
            )
        };
        assert!(!check(&without_job_env));
        for (key, value) in [
            ("RUSTFLAGS", "-D warnings"),
            ("CC", "/tmp/wrapper"),
            ("CARGO_BUILD_TARGET", "custom"),
        ] {
            assert!(!check(&live.replace(
                "SSH_AUTH_SOCK =>",
                &format!("{key} => {value}\n\t\tSSH_AUTH_SOCK =>")
            )));
        }
    }

    #[test]
    fn legacy_receipt_without_evidence_still_attests_its_exact_old_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        let files = render_definitions(
            Platform::Launchd,
            &[
                "/path with spaces/ferun".to_owned(),
                "maintain".to_owned(),
                "--inputs".to_owned(),
                "/tmp/input & data".to_owned(),
            ],
            &path,
            "12345678123456781234567812345678",
            None,
        )
        .unwrap();
        std::fs::write(&files[0].path, &files[0].contents).unwrap();
        let legacy = format!(
            "{DOMAIN}/{LABEL} = {{\n\tpath = {}\n\ttype = LaunchAgent\n\tprogram = /path with spaces/ferun\n\targuments = {{\n\t\t/path with spaces/ferun\n\t\tmaintain\n\t\t--inputs\n\t\t/tmp/input & data\n\t}}\n\tdomain = {DOMAIN} [100003]\n\trun interval = 3600 seconds\n\tenvironment = {{\n\t\tXPC_SERVICE_NAME => {LABEL}\n\t}}\n\tproperties = inferred program\n}}\n",
            files[0].path.display()
        );
        let job = Job::new(DOMAIN, &files).unwrap();
        assert!(files[0].launchd_evidence().is_none());
        assert!(job.matches(&legacy, &files[0].path));
        assert!(!job.matches(
            &legacy.replace("properties", "stdout path = /tmp/x\n\tproperties"),
            &files[0].path
        ));
    }

    #[test]
    fn print_disabled_extra_sections_are_ignored_but_our_override_is_not() {
        let (_dir, files, _live) = fixture();
        let job = Job::new(DOMAIN, &files).unwrap();
        assert!(
            job.require_enabled(&mut |_| Ok(no_override_with_login_items()))
                .is_ok()
        );
        assert!(
            job.require_enabled(&mut |_| {
                Ok(status(
                    0,
                    &format!(
                        "disabled services = {{\n\t\"{LABEL}\" => enabled\n}}\nlogin item associations = {{\n}}\n"
                    ),
                    "",
                ))
            })
            .is_err()
        );
    }

    #[test]
    fn bootout_needs_known_identity_zero_exit_and_confirmed_absence() {
        let (_dir, files, live) = fixture();
        for (outputs, want_ok) in [
            (vec![status(125, "", "Could not find domain")], false),
            (vec![absent()], true),
            (
                vec![
                    status(0, &live, ""),
                    status(
                        0,
                        &format!("disabled services = {{\n\t\"{LABEL}\" => disabled\n}}"),
                        "",
                    ),
                ],
                false,
            ),
            (
                vec![
                    status(0, &live, ""),
                    no_override(),
                    status(113, "", "Could not find service"),
                ],
                false,
            ),
            (
                vec![
                    status(0, &live, ""),
                    no_override(),
                    status(0, "", ""),
                    status(0, &live, ""),
                ],
                false,
            ),
            (
                vec![
                    status(0, &live, ""),
                    no_override(),
                    status(0, "", ""),
                    absent(),
                ],
                true,
            ),
        ] {
            let mut outputs = VecDeque::from(outputs);
            assert_eq!(
                unregister_with(&mut |_| Ok(outputs.pop_front().unwrap()), DOMAIN, &files).is_ok(),
                want_ok
            );
            assert!(outputs.is_empty());
        }
    }

    #[test]
    fn cleanup_retry_confirms_absence_without_bootout() {
        let (_dir, files, live) = fixture();
        for (output, is_absent) in [
            (absent(), true),
            (status(0, &live, ""), false),
            (status(113, "", "ambiguous absence"), false),
        ] {
            let mut output = Some(output);
            let result = verify_absent_with(
                &mut |args| {
                    assert_eq!(args, ["print", &format!("{DOMAIN}/{LABEL}")]);
                    Ok(output.take().unwrap())
                },
                DOMAIN,
                &files,
            );
            assert_eq!(result.is_ok(), is_absent);
        }
    }

    fn private_diagnostics(root: &Path) -> Diagnostics {
        let dir = root.join("diagnostics");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Diagnostics::new(dir).unwrap()
    }

    fn diagnostic_script(
        outputs: Vec<Output>,
        seen: Rc<RefCell<Vec<String>>>,
    ) -> impl FnMut(&str, &[&str], Option<&[u8]>) -> Result<Output, SchedulerError> {
        let mut outputs = VecDeque::from(outputs);
        move |program, args, _input| {
            seen.borrow_mut()
                .push(format!("{program} {}", args.join(" ")));
            Ok(outputs.pop_front().expect("diagnostic script exhausted"))
        }
    }

    fn launchctl_script(
        outputs: Vec<Output>,
        seen: Rc<RefCell<Vec<String>>>,
    ) -> impl FnMut(&[&str]) -> Result<Output, SchedulerError> {
        let mut outputs = VecDeque::from(outputs);
        move |args| {
            seen.borrow_mut().push(args.join(" "));
            Ok(outputs.pop_front().expect("launchctl script exhausted"))
        }
    }

    fn bootstrap_five() -> Output {
        status(5, "", "Input/output error\n")
    }

    fn command_facts(status: Option<i32>, stderr: &str) -> CommandFacts {
        CommandFacts {
            program: "fixture".to_owned(),
            args: Vec::new(),
            status,
            stdout: String::new(),
            stderr: stderr.to_owned(),
            error: None,
        }
    }

    fn before_facts() -> BeforeFacts {
        let euid = unsafe { libc::geteuid() };
        BeforeFacts {
            attempt_name: format!("attempt-{NONCE}"),
            attempt_path: PathBuf::from(format!("/attempt-{NONCE}")),
            domain: DOMAIN.to_owned(),
            target: format!("{DOMAIN}/{LABEL}"),
            definition_path: PathBuf::from("/definition.plist"),
            definition_sha256: "0".repeat(64),
            lint_written: true,
            definition_artifact: None,
            before_artifact: None,
            lint: command_facts(Some(0), ""),
            domain_print: command_facts(Some(0), ""),
            label_print: command_facts(Some(113), "Could not find service"),
            label_identity_matches: false,
            definition: PermissionFacts {
                path: "/definition.plist".to_owned(),
                kind: "file".to_owned(),
                uid: Some(euid),
                gid: Some(20),
                mode: Some(0o100644),
                nlink: Some(1),
                len: Some(1),
                error: None,
            },
            definition_parent: PermissionFacts::missing("/missing"),
            stdout_log: PermissionFacts::missing("/missing"),
            stderr_log: PermissionFacts::missing("/missing"),
        }
    }

    #[test]
    fn bootstrap_exit_five_without_proof_is_unknown_and_evidence_is_private() {
        let (dir, files, _) = fixture();
        let diagnostics = private_diagnostics(&dir.path().canonicalize().unwrap());
        let attempt = diagnostics.dir.join(format!("attempt-{NONCE}"));
        let diag_seen = Rc::new(RefCell::new(Vec::new()));
        let mut script = diagnostic_script(
            vec![
                status(0, "<stdin>: OK\n", ""),
                status(0, "gui/501 = {\n}\n", ""),
                absent(),
            ],
            diag_seen.clone(),
        );
        let run_seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(
            vec![absent(), no_override(), bootstrap_five()],
            run_seen.clone(),
        );
        let mut exec = |program: &str, args: &[&str], input: Option<&[u8]>| {
            assert_eq!(
                input,
                (program == PLUTIL).then_some(files[0].contents.as_slice())
            );
            script(program, args, input)
        };

        let error =
            register_with_diagnostics(&mut run, &mut exec, DOMAIN, &files, Some(&diagnostics))
                .unwrap_err();
        assert!(
            error.to_string().contains("launchctl bootstrap failed"),
            "{error}"
        );
        assert_eq!(
            &*run_seen.borrow(),
            &[
                format!("print {DOMAIN}/{LABEL}"),
                format!("print-disabled {DOMAIN}"),
                format!("bootstrap {DOMAIN} {}", files[0].path.display()),
            ],
            "diagnostics must not change the launchctl invocation sequence"
        );

        let scratch = attempt.join(DIAGNOSTICS_DEFINITION);
        assert_eq!(
            &*diag_seen.borrow(),
            &[
                format!("{PLUTIL} -lint -"),
                format!("{LAUNCHCTL} print {DOMAIN}"),
                format!("{LAUNCHCTL} print {DOMAIN}/{LABEL}"),
            ],
            "both domain and label prints must happen before bootstrap"
        );
        assert_eq!(fs::read(&scratch).unwrap(), files[0].contents);
        assert_eq!(
            fs::metadata(&scratch).unwrap().mode() & 0o777,
            0o600,
            "the exact attested plist stays in private scratch"
        );
        assert_eq!(
            fs::metadata(&attempt).unwrap().mode() & 0o777,
            0o700,
            "the per-attempt directory is private"
        );

        let before = fs::read_to_string(attempt.join(DIAGNOSTICS_BEFORE)).unwrap();
        assert!(before.contains("schema=ferun.launchd.bootstrap-before/v1"));
        assert!(before.contains(&format!("attempt_name=attempt-{NONCE}")));
        assert!(before.contains("plist_lint.status=Some(0)"));
        assert!(before.contains("label_print.status=Some(113)"));
        assert!(before.contains("definition.mode=Some("));

        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(attempt.join(DIAGNOSTICS_RESULT)).unwrap()).unwrap();
        assert_eq!(result["attempt_name"], format!("attempt-{NONCE}"));
        assert_eq!(result["attempt_path"], attempt.to_string_lossy().as_ref());
        assert_eq!(result["outcome"], "failure");
        assert_eq!(result["classification"], "unknown");
        assert_eq!(result["classification_source"], "bootstrap");
        assert_eq!(result["bootstrap"]["status"], 5);
        assert_eq!(result["bootstrap"]["stderr"], "Input/output error\n");
        assert_eq!(result["plist_lint"]["status"], 0);
        assert_eq!(result["domain_print"]["status"], 0);
        assert_eq!(result["label_print"]["status"], 113);
        assert_eq!(result["label_identity_matches_receipt"], false);
    }

    #[test]
    fn classification_uses_only_proven_evidence() {
        assert_eq!(before_facts().classify(), ("unknown", "bootstrap"));

        let mut invalid = before_facts();
        invalid.lint = command_facts(Some(1), "<stdin>: (Unexpected character n at line 1)");
        assert_eq!(invalid.classify(), ("plist_invalid", "plutil -lint"));

        for diagnostic in [
            "<stdin>: (Unable to read file from standard input)",
            "<stdin>: (The file couldn’t be opened.)",
            "<stdin>: (Property List error: Input/output error)",
            "/scratch/Malformed/definition.plist.bytes: (The file couldn’t be opened.)",
        ] {
            let mut io_error = before_facts();
            io_error.lint = command_facts(Some(1), diagnostic);
            assert_eq!(
                io_error.classify(),
                ("unknown", "bootstrap"),
                "{diagnostic}"
            );
        }

        let mut bare_nonzero = before_facts();
        bare_nonzero.lint = command_facts(Some(1), "");
        assert_eq!(
            bare_nonzero.classify(),
            ("unknown", "bootstrap"),
            "nonzero lint status alone is not parser proof"
        );

        let mut insecure = before_facts();
        insecure.definition.mode = Some(0o100666);
        assert_eq!(insecure.classify(), ("insecure", "definition metadata"));

        let mut domain = before_facts();
        domain.domain_print = command_facts(
            Some(113),
            "Bad request.\nCould not find domain for user gui: 501\n",
        );
        assert_eq!(
            domain.classify(),
            ("domain_unavailable", "launchctl print gui/<uid>")
        );

        let mut registered = before_facts();
        registered.label_print = command_facts(Some(0), "");
        assert_eq!(
            registered.classify(),
            ("unknown", "launchctl print <target>"),
            "a foreign service under the same label is never a safe no-op"
        );
        registered.label_identity_matches = true;
        assert_eq!(
            registered.classify(),
            ("already_registered", "launchctl print <target>")
        );

        let mut skipped = before_facts();
        skipped.lint = CommandFacts {
            error: Some("skipped".to_owned()),
            ..command_facts(None, "")
        };
        assert_eq!(skipped.classify(), ("unknown", "bootstrap"));
    }

    #[test]
    fn diagnostics_require_absolute_private_preexisting_non_symlink_directory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        assert!(Diagnostics::new(PathBuf::from("relative")).is_err());
        assert!(Diagnostics::new(root.join("missing")).is_err());

        let writable = root.join("writable");
        fs::create_dir(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o755)).unwrap();
        let error = Diagnostics::new(writable.clone()).unwrap_err();
        assert!(error.to_string().contains("owner-only"), "{error}");
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Diagnostics::new(writable.clone()).is_ok());

        let link = root.join("link");
        std::os::unix::fs::symlink(&writable, &link).unwrap();
        let error = Diagnostics::new(link.clone()).unwrap_err();
        assert!(error.to_string().contains("symbolic links"), "{error}");
        let nested = writable.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Diagnostics::new(link.join("nested")).is_err());

        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Diagnostics::new(nested).is_err());
    }

    #[test]
    fn scratch_is_preopened_and_attempt_writes_keep_the_held_directory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let ancestor = root.join("ancestor");
        fs::create_dir(&ancestor).unwrap();
        let scratch = ancestor.join("diagnostics");
        let environment = InstallEnvironment::from_vars([(
            DIAGNOSTICS_ENV.into(),
            scratch.clone().into_os_string(),
        )]);
        let mut scheduler = SystemScheduler::default();
        assert!(
            scheduler
                .prepare_registration(Platform::Launchd, &environment)
                .is_err()
        );
        fs::create_dir(&scratch).unwrap();
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        scheduler
            .prepare_registration(Platform::Launchd, &environment)
            .unwrap();
        let diagnostics = scheduler.launchd_diagnostics.take().unwrap();

        let moved = root.join("moved");
        fs::rename(&ancestor, &moved).unwrap();
        fs::create_dir(&ancestor).unwrap();
        fs::create_dir(&scratch).unwrap();
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        diagnostics.create_attempt("attempt-held").unwrap();
        assert!(moved.join("diagnostics/attempt-held").is_dir());
        assert!(!scratch.join("attempt-held").exists());
    }

    #[test]
    fn diagnostic_artifacts_use_exclusive_private_names() {
        let (dir, _files, _) = fixture();
        let diagnostics = private_diagnostics(&dir.path().canonicalize().unwrap());
        let attempt = diagnostics.create_attempt("attempt-fixture").unwrap();
        let path = diagnostics
            .dir
            .join("attempt-fixture")
            .join(DIAGNOSTICS_DEFINITION);
        diagnostics
            .write_at(&attempt, DIAGNOSTICS_DEFINITION, b"first")
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert!(
            diagnostics
                .write_at(&attempt, DIAGNOSTICS_DEFINITION, b"second")
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"first");
        // attempt directory is created exclusively
        assert!(diagnostics.create_attempt("attempt-fixture").is_err());
    }

    #[test]
    fn a_stale_attempt_child_is_never_reused_as_fresh_evidence() {
        let (dir, files, _) = fixture();
        let diagnostics = private_diagnostics(&dir.path().canonicalize().unwrap());
        let name = format!("attempt-{NONCE}");
        diagnostics.create_attempt(&name).unwrap();
        let job = Job::new(DOMAIN, &files).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut exec = diagnostic_script(Vec::new(), seen.clone());
        assert!(
            diagnostics
                .before(&job, &files[0].path, &files[0].contents, &mut exec)
                .is_none()
        );
        assert!(seen.borrow().is_empty(), "no stale lint or print reuse");
        assert!(
            !diagnostics
                .dir
                .join(&name)
                .join(DIAGNOSTICS_BEFORE)
                .exists()
        );
    }

    #[test]
    fn exact_live_registration_is_never_booted_out_or_rebootstrapped() {
        let (_dir, files, live) = fixture();
        let mut calls = Vec::new();
        let error = register_with(
            &mut |args| {
                calls.push(args.join(" "));
                Ok(status(0, &live, ""))
            },
            DOMAIN,
            &files,
        )
        .unwrap_err();
        assert!(error.to_string().contains("already loaded"), "{error}");
        assert_eq!(calls, [format!("print {DOMAIN}/{LABEL}")]);
    }

    #[test]
    fn live_receipt_verification_uses_only_the_exact_bound_target() {
        let (_dir, files, live) = fixture();
        let mut calls = Vec::new();
        verify_live_with(
            &mut |args: &[&str]| {
                calls.push(args.join(" "));
                Ok(if args[0] == "print-disabled" {
                    no_override()
                } else {
                    status(0, &live, "")
                })
            },
            DOMAIN,
            &files,
        )
        .unwrap();
        assert_eq!(
            calls,
            [
                format!("print-disabled {DOMAIN}"),
                format!("print {DOMAIN}/{LABEL}")
            ],
            "verification never registers, reboots, or boots out"
        );

        let mut calls = Vec::new();
        let error = verify_live_with(
            &mut |args: &[&str]| {
                calls.push(args.join(" "));
                Ok(if args[0] == "print-disabled" {
                    no_override()
                } else {
                    absent()
                })
            },
            DOMAIN,
            &files,
        )
        .unwrap_err();
        assert!(error.to_string().contains("absent"), "{error}");
        assert_eq!(
            calls,
            [
                format!("print-disabled {DOMAIN}"),
                format!("print {DOMAIN}/{LABEL}")
            ],
            "absence is reported without bootout or re-registering"
        );
    }

    #[test]
    fn owners_disabled_volume_and_foreign_plist_owner_are_distinct_actionable_errors() {
        let euid = unsafe { libc::geteuid() };
        let path = Path::new("/Users/me/Library/LaunchAgents/io.example.plist");
        let disabled = ownership_defect(path, euid, euid, libc::MNT_IGNORE_OWNERSHIP as u32)
            .unwrap()
            .to_string();
        assert!(disabled.contains("Owners Disabled"), "{disabled}");
        assert!(disabled.contains("ownership-enabled volume"), "{disabled}");
        assert!(disabled.contains("fix the verified owner"), "{disabled}");
        assert!(disabled.contains("sudo is not a fix"), "{disabled}");
        assert!(!disabled.contains("exit status: 5"), "{disabled}");
        assert!(
            !disabled.contains("launchctl bootstrap failed"),
            "{disabled}"
        );

        let foreign = ownership_defect(path, euid, euid + 1, 0)
            .unwrap()
            .to_string();
        assert!(
            foreign.contains(&format!("owned by uid {}", euid + 1)),
            "{foreign}"
        );
        assert!(
            foreign.contains(&format!("invoking uid {euid}")),
            "{foreign}"
        );
        assert!(foreign.contains("ownership-enabled volume"), "{foreign}");
        assert!(foreign.contains("sudo is not a fix"), "{foreign}");
        assert!(
            ownership_defect(path, euid, euid, 0).is_none(),
            "an owner-matched definition on an ownership-enforcing volume passes"
        );
    }
}
