use super::*;
use std::collections::BTreeMap;
use std::process::{Command, Output};

const LAUNCHCTL: &str = "/bin/launchctl";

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

pub(super) fn register(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    register_with(&mut run, &user_domain()?, files)
}

pub(super) fn unregister(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    unregister_with(&mut run, &user_domain()?, files)
}

pub(super) fn verify_live(files: &[SchedulerFile]) -> Result<(), SchedulerError> {
    let domain = user_domain()?;
    let job = Job::new(&domain, files)?;
    job.require_enabled(&mut run)?;
    if job.owned_if_present(&mut run)? {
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

fn register_with(
    run: &mut Run<'_>,
    domain: &str,
    files: &[SchedulerFile],
) -> Result<(), SchedulerError> {
    let job = Job::new(domain, files)?;
    if job.owned_if_present(run)? {
        return Err(SchedulerError(
            "the receipt's launchd registration is already loaded".into(),
        ));
    }
    job.require_enabled(run)?;
    let (path, _) = job.definition()?;
    let path = path
        .to_str()
        .ok_or_else(|| SchedulerError("non-UTF-8 launchd definition path".into()))?;
    checked("bootstrap", &run(&["bootstrap", domain, path])?)?;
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
    use std::collections::VecDeque;
    use std::os::unix::process::ExitStatusExt;

    const DOMAIN: &str = "gui/501";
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
}
