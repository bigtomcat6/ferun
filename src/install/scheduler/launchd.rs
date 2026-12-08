use super::*;
use crate::install::InstallEnvironment;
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
const MAX_DEFINITION_BYTES: u64 = 64 * 1024;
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
        // Diagnostics preserve manager output as evidence only. Identity is
        // never derived from arbitrary print fields.
        let definition_attestation = match attest_disk_definition(definition_path, job.file) {
            Ok(DiskDefinitionState::Present(_)) => None,
            Ok(DiskDefinitionState::Missing) => Some("missing".to_owned()),
            Err(error) => Some(error.0),
        };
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
            definition_attestation,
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
            "definition_attestation": facts.definition_attestation,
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
    definition_attestation: Option<String>,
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
            // A zero exit only says the exact target is present. Its stdout is
            // diagnostic output, never identity evidence.
            ("target_present", "launchctl print <target>")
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
            "definition_attestation={:?}",
            self.definition_attestation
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
) -> (RegistrationState, Result<(), SchedulerError>) {
    let domain = match user_domain() {
        Ok(domain) => domain,
        Err(error) => return (RegistrationState::NotOwned, Err(error)),
    };
    let mut enter = diagnostic_exec;
    let exec: &mut DiagnosticExec<'_> = &mut enter;
    register_with_diagnostics(&mut run, exec, &domain, files, diagnostics)
}

pub(super) fn unregister(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    unregister_with(&mut run, &user_domain()?, files)
}

/// Read-only check used before uninstall mutates anything. A present leaf must
/// be the exact receipt-owned plist; a missing leaf is accepted so a crashed
/// install can still remove its own logs and receipt without recreating it.
pub(super) fn preflight_unregistration(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    let domain = user_domain()?;
    let job = Job::new(&domain, files)?;
    job.definition_state()
        .map(|_| ())
        .map_err(|error| job.manual_drift_error(error))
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
    // Attest the exact owned definition before the manager probe so drift
    // reports the failing field and actual hash instead of a generic mismatch.
    job.require_definition()?;
    let output = run(&["print", &job.target])?;
    match job.target_state(&output)? {
        TargetState::Present => Ok(()),
        TargetState::Absent => Err(expected_actual(
            format!("launchd registration {}", job.target),
            "present",
            "absent",
        )),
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
    let job = Job::new(domain, files)?;
    job.require_domain(run)?;
    let output = run(&["print", &job.target])?;
    job.require_numeric_absence("after cleanup", &output)?;
    match job.definition_state()? {
        DiskDefinitionState::Missing => Ok(()),
        DiskDefinitionState::Present(_) => Err(expected_actual(
            format!("launchd plist {}", job.file.path.display()),
            "absent",
            "present",
        )),
    }
}

pub(super) fn verify_launchd_absent(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    verify_launchd_absent_with(&mut run, &user_domain()?, files)
}

fn verify_launchd_absent_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    job.require_domain(run)?;
    let output = run(&["print", &job.target])?;
    job.require_numeric_absence("during cleanup retry", &output)
}

pub(super) fn inspect_launchd_orphans(home: &Path) -> Result<Vec<LaunchdOrphan>, SchedulerError> {
    inspect_launchd_orphans_with(&mut run, &user_domain()?, home)
}

fn inspect_launchd_orphans_with(
    run: &mut Run<'_>,
    domain: &str,
    home: &Path,
) -> Result<Vec<LaunchdOrphan>, SchedulerError> {
    let directory = definition_dir(Platform::Launchd, home);
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(SchedulerError(format!(
                "cannot inspect launchd directory {}: {error}",
                directory.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(expected_actual(
            format!("launchd directory {}", directory.display()),
            "real directory",
            "symlink or non-directory",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(expected_actual(
            format!("launchd directory {}", directory.display()),
            format!("owner uid {}", unsafe { libc::geteuid() }),
            format!("owner uid {}", metadata.uid()),
        ));
    }
    let mut orphans = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|error| {
        SchedulerError(format!(
            "cannot inspect launchd directory {}: {error}",
            directory.display()
        ))
    })? {
        let entry = entry.map_err(|error| {
            SchedulerError(format!(
                "cannot inspect launchd directory {}: {error}",
                directory.display()
            ))
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(label) = launchd_candidate_label(name) else {
            continue;
        };
        let disk = match fs::symlink_metadata(&path) {
            Ok(metadata) => format!(
                "{} owner={} mode={:o} nlink={}",
                if metadata.file_type().is_symlink() {
                    "symlink"
                } else if metadata.is_dir() {
                    "directory"
                } else if metadata.is_file() {
                    "file"
                } else {
                    "other"
                },
                metadata.uid(),
                metadata.mode() & 0o777,
                metadata.nlink()
            ),
            Err(error) => format!("unavailable ({error})"),
        };
        let target = format!("{domain}/{label}");
        let manager = match run(&["print", &target]) {
            Ok(output) => format!("launchctl print exited {:?}", output.status.code()),
            Err(error) => format!("launchctl print failed: {}", error.0),
        };
        orphans.push(LaunchdOrphan {
            path,
            target,
            status: format!("{disk}; {manager}"),
        });
    }
    orphans.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(orphans)
}

type Run<'a> = dyn FnMut(&[&str]) -> Result<Output, SchedulerError> + 'a;

#[cfg(test)]
fn register_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> (RegistrationState, Result<(), SchedulerError>) {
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
) -> (RegistrationState, Result<(), SchedulerError>) {
    let job = match Job::new(domain, files) {
        Ok(job) => job,
        Err(error) => return (RegistrationState::NotOwned, Err(error)),
    };
    // Name an unusable definition before bootstrapping: launchd would only
    // report an opaque exit 5. The same exact attestation is repeated after
    // bootstrap as the install confirmation.
    if let Err(error) = check_definition_ownership(&job.file.path) {
        return (RegistrationState::NotOwned, Err(error));
    }
    if let Err(error) = job.require_definition() {
        return (RegistrationState::NotOwned, Err(error));
    }
    let precheck = run(&["print", &job.target]);
    let precheck_state = match &precheck {
        Ok(output) => job.target_state(output),
        Err(error) => Err(SchedulerError(error.0.clone())),
    };
    match precheck_state {
        Ok(TargetState::Absent) => {}
        Ok(TargetState::Present) => {
            return (
                RegistrationState::NotOwned,
                Err(SchedulerError(format!(
                    "{}: expected absent, actual present; refusing to bootstrap over a colliding launchd service",
                    job.target
                ))),
            );
        }
        Err(error) => return (RegistrationState::Ambiguous, Err(error)),
    }
    let path_text = job
        .file
        .path
        .to_str()
        .ok_or_else(|| SchedulerError("non-UTF-8 launchd definition path".into()));
    let path_text = match path_text {
        Ok(path_text) => path_text,
        Err(error) => return (RegistrationState::NotOwned, Err(error)),
    };
    // Evidence is collected before the one real bootstrap invocation. It never
    // alters the argv, the attempt, or the caller's rollback decision.
    let before = diagnostics
        .and_then(|diagnostics| diagnostics.before(&job, &job.file.path, &job.file.contents, exec));
    // From this point on this process may own a live registration, even if the
    // manager call itself reports failure.
    let bootstrap = run(&["bootstrap", domain, path_text]);
    if let (Some(diagnostics), Some((attempt, before))) = (diagnostics, before.as_ref()) {
        diagnostics.after(attempt, before, &bootstrap);
    }
    let bootstrap = match bootstrap {
        Ok(output) => output,
        Err(error) => return (RegistrationState::Attempted, Err(error)),
    };
    if let Err(error) = checked("bootstrap", &bootstrap) {
        return (RegistrationState::Attempted, Err(error));
    }
    if let Err(error) = job.require_definition() {
        return (RegistrationState::Attempted, Err(error));
    }
    let confirmation = match run(&["print", &job.target]) {
        Ok(output) => output,
        Err(error) => return (RegistrationState::Attempted, Err(error)),
    };
    match job.target_state(&confirmation) {
        Ok(TargetState::Present) => (RegistrationState::Attempted, Ok(())),
        Ok(TargetState::Absent) => (
            RegistrationState::Attempted,
            Err(expected_actual(
                format!("launchd registration {}", job.target),
                "present after bootstrap",
                "absent",
            )),
        ),
        Err(error) => (RegistrationState::Attempted, Err(error)),
    }
}

fn unregister_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    // Attest exactly what is on disk before any manager call. A present leaf
    // that is a symlink, foreign-owned, writable, or hash-drifted is never
    // permission to boot out. A missing leaf still allows stopping the exact
    // recorded label, but it is never recreated.
    job.definition_state()
        .map_err(|error| job.manual_drift_error(error))?;
    job.require_domain(run)?;
    let before = run(&["print", &job.target])?;
    match job.target_state(&before)? {
        TargetState::Absent => Ok(()),
        TargetState::Present => {
            checked("bootout", &run(&["bootout", &job.target])?)?;
            job.require_domain(run)?;
            let after = run(&["print", &job.target])?;
            job.require_numeric_absence("after bootout", &after)?;
            Ok(())
        }
    }
}

struct Job<'a> {
    domain: &'a str,
    target: String,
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
            file,
        })
    }

    fn definition_state(&self) -> Result<DiskDefinitionState, SchedulerError> {
        attest_disk_definition(&self.file.path, self.file)
    }

    fn require_definition(&self) -> Result<DiskDefinition, SchedulerError> {
        match self.definition_state()? {
            DiskDefinitionState::Present(definition) => Ok(definition),
            DiskDefinitionState::Missing => Err(expected_actual(
                format!("launchd plist {}", self.file.path.display()),
                "present",
                "missing",
            )),
        }
    }

    fn manual_drift_error(&self, error: SchedulerError) -> SchedulerError {
        SchedulerError(format!(
            "{}; nothing was stopped or removed; manual: launchctl bootout {}; rm -f -- {}",
            error.0,
            shell_quote(Path::new(&self.target)),
            shell_quote(&self.file.path)
        ))
    }

    fn target_state(&self, output: &Output) -> Result<TargetState, SchedulerError> {
        match output.status.code() {
            Some(0) => Ok(TargetState::Present),
            Some(_) => Ok(TargetState::Absent),
            None => Err(expected_actual(
                format!("launchctl print {}", self.target),
                "numeric exit status",
                "terminated by signal",
            )),
        }
    }

    fn require_numeric_absence(&self, action: &str, output: &Output) -> Result<(), SchedulerError> {
        match output.status.code() {
            Some(0) => Err(expected_actual(
                format!("launchctl print {} {action}", self.target),
                "numeric nonzero",
                "exit 0 (still registered)",
            )),
            Some(_) => Ok(()),
            None => Err(expected_actual(
                format!("launchctl print {} {action}", self.target),
                "numeric nonzero",
                "terminated by signal",
            )),
        }
    }

    fn require_domain(&self, run: &mut Run<'_>) -> Result<(), SchedulerError> {
        let output = run(&["print", self.domain])?;
        if output.status.code() == Some(0) {
            return Ok(());
        }
        Err(expected_actual(
            format!("launchd domain {}", self.domain),
            "numeric exit 0",
            match output.status.code() {
                Some(code) => format!("exit {code}"),
                None => "terminated by signal".to_owned(),
            },
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetState {
    Absent,
    Present,
}

#[derive(Debug, Clone, Copy)]
struct DiskDefinition;

#[derive(Debug, Clone, Copy)]
enum DiskDefinitionState {
    Missing,
    Present(DiskDefinition),
}

fn attest_disk_definition(
    path: &Path,
    recorded: &SchedulerFile,
) -> Result<DiskDefinitionState, SchedulerError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(DiskDefinitionState::Missing);
        }
        Err(error) => {
            return Err(SchedulerError(format!(
                "cannot inspect launchd plist {}: {error}",
                path.display()
            )));
        }
    };
    let kind = if metadata.file_type().is_symlink() {
        "symlink"
    } else if metadata.is_dir() {
        "directory"
    } else if metadata.is_file() {
        "file"
    } else {
        "other"
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(expected_actual(
            format!("launchd plist {} kind", path.display()),
            "regular file",
            kind,
        ));
    }
    if metadata.nlink() != 1 {
        return Err(expected_actual(
            format!("launchd plist {} nlink", path.display()),
            1,
            metadata.nlink(),
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(expected_actual(
            format!("launchd plist {} owner", path.display()),
            euid,
            metadata.uid(),
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(expected_actual(
            format!("launchd plist {} mode", path.display()),
            "not writable by group or others",
            format!("{:o}", metadata.mode() & 0o777),
        ));
    }
    let (resolved, bytes) = crate::install::inputs::read_owned_file(path, MAX_DEFINITION_BYTES)
        .map_err(|error| {
            SchedulerError(format!(
                "cannot attest launchd plist {}: {error}",
                path.display()
            ))
        })?;
    if resolved != path {
        return Err(expected_actual(
            format!("launchd plist {} path", path.display()),
            path.display(),
            resolved.display(),
        ));
    }
    let sha256 = crate::install::sha256::digest_hex(&bytes);
    if sha256 != recorded.sha256 {
        return Err(expected_actual(
            format!("launchd plist {} sha256", path.display()),
            &recorded.sha256,
            &sha256,
        ));
    }
    if bytes != recorded.contents {
        return Err(expected_actual(
            format!("launchd plist {} bytes", path.display()),
            "the receipt-owned definition",
            "different bytes",
        ));
    }
    Ok(DiskDefinitionState::Present(DiskDefinition))
}

fn expected_actual(
    field: impl std::fmt::Display,
    expected: impl std::fmt::Display,
    actual: impl std::fmt::Display,
) -> SchedulerError {
    SchedulerError(format!("{field}: expected {expected}, actual {actual}"))
}

fn shell_quote(path: &Path) -> String {
    let text = path.to_string_lossy();
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Return the exact label only for a valid receipt-nonce plist name. The fixed
/// legacy name and every other file are deliberately excluded: they cannot
/// authorize or describe a launchd label without content adoption.
fn launchd_candidate_label(name: &str) -> Option<String> {
    let suffix = name.strip_prefix(LAUNCHD_LABEL)?.strip_prefix('.')?;
    let nonce = suffix.strip_suffix(".plist")?;
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    Some(format!("{LAUNCHD_LABEL}.{nonce}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::rc::Rc;

    const NONCE: &str = "12345678123456781234567812345678";
    const OTHER_NONCE: &str = "abcdefabcdefabcdefabcdefabcdefab";
    const LABEL: &str = "io.github.ferun.maintenance.12345678123456781234567812345678";

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn domain() -> String {
        format!("gui/{}", euid())
    }

    fn target() -> String {
        format!("{}/{LABEL}", domain())
    }

    fn argv() -> Vec<String> {
        vec![
            "/path with spaces/ferun".to_owned(),
            "maintain".to_owned(),
            "--inputs".to_owned(),
            "/tmp/input & data".to_owned(),
        ]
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
                "Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: {}\n",
                euid()
            ),
        )
    }

    fn present() -> Output {
        status(
            0,
            "arbitrary stdout must never become identity\nstate = running\n",
            "warning: diagnostic only\n",
        )
    }

    fn signaled(signal: i32) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(signal),
            stdout: b"arbitrary stdout\n".to_vec(),
            stderr: b"arbitrary stderr\n".to_vec(),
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

    fn create_private_file(path: &Path) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
    }

    fn log_identity(path: &Path) -> LaunchdLog {
        let metadata = fs::metadata(path).unwrap();
        LaunchdLog {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
        files: Vec<SchedulerFile>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let home = root.join("home");
            let launch_agents = home.join("Library/LaunchAgents");
            fs::create_dir_all(&launch_agents).unwrap();
            let state_dir = root.join("state");
            fs::create_dir(&state_dir).unwrap();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let evidence = LaunchdEvidence {
                service_target: target(),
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
                stdout_path: Some(state_dir.join("job.stdout.log")),
                stderr_path: Some(state_dir.join("job.stderr.log")),
                stdout_log: None,
                stderr_log: None,
            };
            let mut files = render_definitions(
                Platform::Launchd,
                &argv(),
                &launch_agents,
                NONCE,
                Some(&evidence),
            )
            .unwrap();
            create_private_file(evidence.stdout_path.as_ref().unwrap());
            create_private_file(evidence.stderr_path.as_ref().unwrap());
            files[0]
                .bind_launchd_logs(
                    log_identity(evidence.stdout_path.as_ref().unwrap()),
                    log_identity(evidence.stderr_path.as_ref().unwrap()),
                )
                .unwrap();
            fs::write(&files[0].path, &files[0].contents).unwrap();
            fs::set_permissions(&files[0].path, fs::Permissions::from_mode(0o644)).unwrap();
            Self {
                _dir: dir,
                root,
                home,
                files,
            }
        }

        fn plist(&self) -> PathBuf {
            self.files[0].path.clone()
        }
    }

    fn private_diagnostics(root: &Path) -> Diagnostics {
        let dir = root.join("diagnostics");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Diagnostics::new(dir).unwrap()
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
        BeforeFacts {
            attempt_name: format!("attempt-{NONCE}"),
            attempt_path: PathBuf::from(format!("/attempt-{NONCE}")),
            domain: domain(),
            target: target(),
            definition_path: PathBuf::from("/definition.plist"),
            definition_sha256: "0".repeat(64),
            lint_written: true,
            definition_artifact: None,
            before_artifact: None,
            lint: command_facts(Some(0), ""),
            domain_print: command_facts(Some(0), ""),
            label_print: command_facts(Some(113), "Could not find service"),
            definition_attestation: None,
            definition: PermissionFacts {
                path: "/definition.plist".to_owned(),
                kind: "file".to_owned(),
                uid: Some(euid()),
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
    fn registration_pass_is_only_zero_exit_plus_exact_owned_plist() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![present()], seen.clone());
        verify_live_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(&*seen.borrow(), &[format!("print {}", target())]);

        let error = verify_live_with(&mut |_| Ok(absent()), &domain(), &fixture.files).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expected present, actual absent"),
            "{error}"
        );

        fs::write(fixture.plist(), b"changed").unwrap();
        let mut called = false;
        let error = verify_live_with(
            &mut |_| {
                called = true;
                Ok(present())
            },
            &domain(),
            &fixture.files,
        )
        .unwrap_err();
        let actual = crate::install::sha256::digest_hex(b"changed");
        assert!(error.to_string().contains("sha256: expected"), "{error}");
        assert!(error.to_string().contains(&actual), "{error}");
        assert!(
            error
                .to_string()
                .contains(&fixture.plist().display().to_string())
        );
        assert!(!called, "drift is attested before the manager probe");
    }

    #[test]
    fn bootstrap_confirmation_requires_exact_plist_and_zero_exit() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![absent(), status(0, "", ""), present()], seen.clone());
        let (state, result) = register_with(&mut run, &domain(), &fixture.files);
        assert_eq!(state, RegistrationState::Attempted);
        result.unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[
                format!("print {}", target()),
                format!("bootstrap {} {}", domain(), fixture.plist().display()),
                format!("print {}", target()),
            ],
            "confirmation is exactly print, bootstrap, print"
        );

        let failing = Fixture::new();
        let failing_plist = failing.plist();
        let mut call = 0;
        let mut run = move |_: &[&str]| {
            call += 1;
            match call {
                1 => Ok(absent()),
                2 => {
                    fs::write(&failing_plist, b"changed after bootstrap").unwrap();
                    Ok(status(0, "", ""))
                }
                3 => Ok(present()),
                _ => panic!("unexpected launchctl call"),
            }
        };
        let (state, result) = register_with(&mut run, &domain(), &failing.files);
        assert_eq!(state, RegistrationState::Attempted);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("sha256: expected"), "{error}");
    }

    #[test]
    fn pre_bootstrap_drift_is_refused_before_any_manager_call() {
        let fixture = Fixture::new();
        fs::write(fixture.plist(), b"changed before bootstrap").unwrap();
        let mut called = false;
        let mut run = |_: &[&str]| {
            called = true;
            Ok(absent())
        };
        let (state, result) = register_with(&mut run, &domain(), &fixture.files);
        assert_eq!(state, RegistrationState::NotOwned);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("sha256: expected"), "{error}");
        assert!(!called, "no manager contact after a pre-bootstrap mismatch");
    }

    #[test]
    fn existing_exact_registration_is_never_rebootstrapped() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![present()], seen.clone());
        let (state, result) = register_with(&mut run, &domain(), &fixture.files);
        assert_eq!(state, RegistrationState::NotOwned);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("refusing to bootstrap over a colliding launchd service")
        );
        assert_eq!(&*seen.borrow(), &[format!("print {}", target())]);
    }

    #[test]
    fn case_a_bootout_uses_domain_success_exact_label_and_requires_nonzero() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(
            vec![
                status(0, "domain output is diagnostic\n", ""),
                present(),
                status(0, "", ""),
                status(0, "", ""),
                absent(),
            ],
            seen.clone(),
        );
        unregister_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[
                format!("print {}", domain()),
                format!("print {}", target()),
                format!("bootout {}", target()),
                format!("print {}", domain()),
                format!("print {}", target()),
            ],
            "the exact recorded label is stopped only after domain success"
        );

        let still_live = Fixture::new();
        let mut call = 0;
        let error = unregister_with(
            &mut |_| {
                call += 1;
                Ok(match call {
                    1 => status(0, "", ""),
                    2 => present(),
                    3 => status(0, "", ""),
                    4 => status(0, "", ""),
                    5 => present(),
                    _ => panic!("unexpected launchctl call"),
                })
            },
            &domain(),
            &still_live.files,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("expected numeric nonzero"),
            "{error}"
        );
    }

    #[test]
    fn case_b_missing_plist_stops_exact_live_label_without_recreating_it() {
        let fixture = Fixture::new();
        let plist = fixture.plist();
        fs::remove_file(&plist).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(
            vec![
                status(0, "", ""),
                present(),
                status(0, "", ""),
                status(0, "", ""),
                absent(),
            ],
            seen.clone(),
        );
        unregister_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(seen.borrow().len(), 5);
        assert!(!plist.exists(), "a missing plist is never recreated");

        let unloaded = Fixture::new();
        fs::remove_file(unloaded.plist()).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), absent()], seen.clone());
        unregister_with(&mut run, &domain(), &unloaded.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}", domain()), format!("print {}", target())],
            "an unloaded missing-plist receipt performs no bootout"
        );
    }

    #[test]
    fn uninstall_preflight_attests_present_leaf_and_accepts_absence() {
        let fixture = Fixture::new();
        preflight_unregistration(&fixture.files).unwrap();
        fs::write(fixture.plist(), b"changed").unwrap();
        let error = preflight_unregistration(&fixture.files).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("sha256: expected"), "{text}");
        assert!(text.contains("manual: launchctl bootout"), "{text}");
        assert!(text.contains("rm -f -- '"), "{text}");
        fs::remove_file(fixture.plist()).unwrap();
        preflight_unregistration(&fixture.files).unwrap();
    }

    #[test]
    fn intact_unloaded_plist_skips_bootout_and_leaves_the_leaf_for_secure_removal() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), absent()], seen.clone());
        unregister_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}", domain()), format!("print {}", target())],
            "an unloaded intact plist is never booted out"
        );
        assert!(fixture.plist().exists());
        for log in [
            fixture.files[0]
                .launchd_evidence()
                .unwrap()
                .stdout_log
                .as_ref()
                .unwrap(),
            fixture.files[0]
                .launchd_evidence()
                .unwrap()
                .stderr_log
                .as_ref()
                .unwrap(),
        ] {
            assert!(log.path.exists());
        }
    }

    #[test]
    fn case_c_present_drift_refuses_before_any_manager_call_with_manual_commands() {
        for mutation in ["hash", "symlink", "mode"] {
            let fixture = Fixture::new();
            let plist = fixture.plist();
            match mutation {
                "hash" => fs::write(&plist, b"changed").unwrap(),
                "symlink" => {
                    let foreign = fixture.root.join("foreign.plist");
                    fs::write(&foreign, &fixture.files[0].contents).unwrap();
                    fs::remove_file(&plist).unwrap();
                    std::os::unix::fs::symlink(&foreign, &plist).unwrap();
                }
                "mode" => fs::set_permissions(&plist, fs::Permissions::from_mode(0o666)).unwrap(),
                _ => unreachable!(),
            }
            let mut called = false;
            let mut run = |_: &[&str]| {
                called = true;
                Ok(absent())
            };
            let error = unregister_with(&mut run, &domain(), &fixture.files).unwrap_err();
            let text = error.to_string();
            assert!(!called, "{mutation}: no manager call after drift");
            assert!(text.contains("expected"), "{mutation}: {text}");
            assert!(
                text.contains("nothing was stopped or removed"),
                "{mutation}: {text}"
            );
            assert!(
                text.contains("manual: launchctl bootout"),
                "{mutation}: {text}"
            );
            assert!(text.contains("rm -f -- '"), "{mutation}: {text}");
            assert!(
                text.contains(&plist.display().to_string()),
                "{mutation}: {text}"
            );
        }
    }

    #[test]
    fn case_d_orphan_scan_reports_only_valid_nonce_names_without_reading_contents() {
        let fixture = Fixture::new();
        let launch_agents = fixture.home.join("Library/LaunchAgents");
        let other = launch_agents.join(format!("{LAUNCHD_LABEL}.{OTHER_NONCE}.plist"));
        fs::write(&other, b"untrusted contents are never parsed").unwrap();
        fs::write(launch_agents.join("com.example.unrelated.plist"), b"x").unwrap();
        fs::write(
            launch_agents.join(format!("{LAUNCHD_LABEL}.UNKNOWN.plist")),
            b"x",
        )
        .unwrap();

        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![present()], seen.clone());
        let orphans = inspect_launchd_orphans_with(&mut run, &domain(), &fixture.home).unwrap();
        let paths = orphans
            .iter()
            .map(|orphan| orphan.path.clone())
            .collect::<Vec<_>>();
        assert!(!paths.contains(&fixture.plist()), "{paths:?}");
        assert_eq!(paths, vec![other]);
        assert_eq!(orphans.len(), 1, "{orphans:?}");
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}/{LAUNCHD_LABEL}.{OTHER_NONCE}", domain())],
            "only a valid nonce-named candidate is inspected; fixed/unrelated names are excluded"
        );
        assert!(
            orphans
                .iter()
                .all(|orphan| orphan.status.contains("file owner="))
        );
        assert!(
            orphans
                .iter()
                .all(|orphan| !orphan.status.contains("untrusted contents")),
            "contents are never parsed into status"
        );
    }

    #[test]
    fn completion_requires_domain_zero_label_nonzero_and_plist_absent() {
        let fixture = Fixture::new();
        let error = verify_absent_with(
            &mut |_| Ok(status(1, "", "domain unavailable")),
            &domain(),
            &fixture.files,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("launchd domain")
                && error.to_string().contains("expected numeric exit 0"),
            "{error}"
        );

        let error = verify_absent_with(&mut |_| Ok(status(0, "", "")), &domain(), &fixture.files)
            .unwrap_err();
        assert!(
            error.to_string().contains("expected numeric nonzero"),
            "{error}"
        );

        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), absent()], seen.clone());
        let error = verify_absent_with(&mut run, &domain(), &fixture.files).unwrap_err();
        assert!(
            error.to_string().contains("launchd plist")
                && error.to_string().contains("actual present"),
            "{error}"
        );

        fs::remove_file(fixture.plist()).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), absent()], seen.clone());
        verify_absent_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}", domain()), format!("print {}", target())]
        );
    }

    #[test]
    fn killed_or_unknown_probe_cannot_authorize_or_complete_absence() {
        let fixture = Fixture::new();

        let error = unregister_with(
            &mut |args| {
                Ok(if args[0] == "print" && args[1] == domain() {
                    status(0, "", "")
                } else if args[0] == "print" {
                    signaled(9)
                } else {
                    panic!("bootout must not be attempted after a killed probe")
                })
            },
            &domain(),
            &fixture.files,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("terminated by signal"),
            "{error}"
        );

        for result in [
            verify_absent_with(
                &mut |args| {
                    Ok(if args[0] == "print" && args[1] == domain() {
                        status(0, "", "")
                    } else {
                        signaled(9)
                    })
                },
                &domain(),
                &fixture.files,
            ),
            verify_launchd_absent_with(
                &mut |args| {
                    Ok(if args[0] == "print" && args[1] == domain() {
                        status(0, "", "")
                    } else {
                        signaled(9)
                    })
                },
                &domain(),
                &fixture.files,
            ),
        ] {
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("terminated by signal"),
                "{error}"
            );
        }

        let error = verify_absent_with(
            &mut |args| {
                Ok(if args[0] == "print" && args[1] == domain() {
                    signaled(9)
                } else {
                    status(0, "", "")
                })
            },
            &domain(),
            &fixture.files,
        )
        .unwrap_err();
        assert!(error.to_string().contains("launchd domain"), "{error}");
        assert!(
            error.to_string().contains("terminated by signal"),
            "{error}"
        );
    }

    #[test]
    fn absence_is_numeric_only_and_never_parses_stdout_or_stderr() {
        let fixture = Fixture::new();
        let noisy_absent = status(
            1,
            "Could not find service looks like text identity",
            "Bad request.\nCould not find service",
        );
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), noisy_absent], seen.clone());
        unregister_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}", domain()), format!("print {}", target())],
            "numeric nonzero is absence; no bootout and no text parsing"
        );
        assert!(fixture.plist().exists());
    }

    #[test]
    fn cleanup_retry_verifies_domain_and_label_without_bootout() {
        let fixture = Fixture::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(vec![status(0, "", ""), absent()], seen.clone());
        verify_launchd_absent_with(&mut run, &domain(), &fixture.files).unwrap();
        assert_eq!(
            &*seen.borrow(),
            &[format!("print {}", domain()), format!("print {}", target())]
        );

        let error = verify_launchd_absent_with(
            &mut |_| Ok(status(1, "", "domain unavailable")),
            &domain(),
            &fixture.files,
        )
        .unwrap_err();
        assert!(error.to_string().contains("launchd domain"), "{error}");

        let error =
            verify_launchd_absent_with(&mut |_| Ok(status(0, "", "")), &domain(), &fixture.files)
                .unwrap_err();
        assert!(
            error.to_string().contains("expected numeric nonzero"),
            "{error}"
        );
    }

    #[test]
    fn diagnostics_classify_print_output_as_presence_never_as_identity() {
        assert_eq!(before_facts().classify(), ("unknown", "bootstrap"));

        let mut present = before_facts();
        present.label_print = command_facts(Some(0), "");
        assert_eq!(
            present.classify(),
            ("target_present", "launchctl print <target>")
        );

        let mut insecure = before_facts();
        insecure.definition.mode = Some(0o100666);
        assert_eq!(insecure.classify(), ("insecure", "definition metadata"));

        let mut invalid = before_facts();
        invalid.lint = command_facts(Some(1), "<stdin>: (Unexpected character n at line 1)");
        assert_eq!(invalid.classify(), ("plist_invalid", "plutil -lint"));

        let mut domain = before_facts();
        domain.domain_print = command_facts(
            Some(113),
            "Bad request.\nCould not find domain for user gui: 501\n",
        );
        assert_eq!(
            domain.classify(),
            ("domain_unavailable", "launchctl print gui/<uid>")
        );
    }

    #[test]
    fn bootstrap_exit_five_without_proof_is_unknown_and_evidence_is_private() {
        let fixture = Fixture::new();
        let diagnostics = private_diagnostics(&fixture.root);
        let attempt = diagnostics.dir.join(format!("attempt-{NONCE}"));
        let diag_seen = Rc::new(RefCell::new(Vec::new()));
        let mut script = diagnostic_script(
            vec![
                status(0, "<stdin>: OK\n", ""),
                status(0, "gui fixture\n", ""),
                absent(),
            ],
            diag_seen.clone(),
        );
        let run_seen = Rc::new(RefCell::new(Vec::new()));
        let mut run = launchctl_script(
            vec![absent(), status(5, "", "Input/output error\n")],
            run_seen.clone(),
        );
        let mut exec = |program: &str, args: &[&str], input: Option<&[u8]>| {
            assert_eq!(
                input,
                (program == PLUTIL).then_some(fixture.files[0].contents.as_slice())
            );
            script(program, args, input)
        };

        let (_, result) = register_with_diagnostics(
            &mut run,
            &mut exec,
            &domain(),
            &fixture.files,
            Some(&diagnostics),
        );
        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("launchctl bootstrap failed"),
            "{error}"
        );
        assert_eq!(
            &*run_seen.borrow(),
            &[
                format!("print {}", target()),
                format!("bootstrap {} {}", domain(), fixture.plist().display()),
            ],
            "diagnostics do not change the launchctl invocation sequence"
        );
        assert_eq!(
            &*diag_seen.borrow(),
            &[
                format!("{PLUTIL} -lint -"),
                format!("{LAUNCHCTL} print {}", domain()),
                format!("{LAUNCHCTL} print {}", target()),
            ]
        );

        let scratch = attempt.join(DIAGNOSTICS_DEFINITION);
        assert_eq!(fs::read(&scratch).unwrap(), fixture.files[0].contents);
        assert_eq!(fs::metadata(&scratch).unwrap().mode() & 0o777, 0o600);

        let before = fs::read_to_string(attempt.join(DIAGNOSTICS_BEFORE)).unwrap();
        assert!(before.contains("schema=ferun.launchd.bootstrap-before/v1"));
        assert!(before.contains("definition_attestation=None"));

        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(attempt.join(DIAGNOSTICS_RESULT)).unwrap()).unwrap();
        assert_eq!(result["outcome"], "failure");
        assert_eq!(result["classification"], "unknown");
        assert_eq!(result["bootstrap"]["status"], 5);
        assert_eq!(result["label_print"]["status"], 113);
        assert!(result.get("label_identity_matches_receipt").is_none());
    }

    #[test]
    fn diagnostics_record_expected_actual_definition_drift_without_using_stdout() {
        let fixture = Fixture::new();
        fs::write(fixture.plist(), b"drifted").unwrap();
        let diagnostics = private_diagnostics(&fixture.root);
        let domain = domain();
        let job = Job::new(&domain, &fixture.files).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut exec = diagnostic_script(
            vec![
                status(0, "<stdin>: OK\n", ""),
                status(0, "arbitrary domain stdout\n", ""),
                status(0, "arbitrary label stdout\n", ""),
            ],
            seen.clone(),
        );
        let (_attempt, facts) = diagnostics
            .before(
                &job,
                &fixture.plist(),
                &fixture.files[0].contents,
                &mut exec,
            )
            .unwrap();
        let attestation = facts.definition_attestation.as_deref().unwrap();
        assert!(attestation.contains("sha256: expected"), "{attestation}");
        assert!(
            facts.label_print.is_success(),
            "stdout is only recorded as controlled evidence"
        );
        assert_eq!(seen.borrow().len(), 3);
        let before = fs::read_to_string(
            diagnostics
                .dir
                .join(format!("attempt-{NONCE}"))
                .join(DIAGNOSTICS_BEFORE),
        )
        .unwrap();
        assert!(before.contains("definition_attestation=Some("), "{before}");
        assert!(before.contains("sha256: expected"), "{before}");
        assert!(before.contains("arbitrary label stdout"), "{before}");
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
        let fixture = Fixture::new();
        let diagnostics = private_diagnostics(&fixture.root);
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
        assert!(diagnostics.create_attempt("attempt-fixture").is_err());
    }

    #[test]
    fn a_stale_attempt_child_is_never_reused_as_fresh_evidence() {
        let fixture = Fixture::new();
        let diagnostics = private_diagnostics(&fixture.root);
        let name = format!("attempt-{NONCE}");
        diagnostics.create_attempt(&name).unwrap();
        let domain = domain();
        let job = Job::new(&domain, &fixture.files).unwrap();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut exec = diagnostic_script(Vec::new(), seen.clone());
        assert!(
            diagnostics
                .before(
                    &job,
                    &fixture.plist(),
                    &fixture.files[0].contents,
                    &mut exec
                )
                .is_none()
        );
        assert!(seen.borrow().is_empty(), "no stale lint or print reuse");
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
        assert!(ownership_defect(path, euid, euid, 0).is_none());
    }
}
