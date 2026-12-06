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
        if render_definitions(
            Platform::Launchd,
            &file.launchd_argv,
            parent,
            &file.launchd_nonce,
        )? != files
        {
            return Err(SchedulerError(
                "launchd definition does not exactly match the receipt".into(),
            ));
        }
        let label = format!("{LAUNCHD_LABEL}.{}", file.launchd_nonce);
        Ok(Self {
            domain,
            target: format!("{domain}/{label}"),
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
        let unambiguous = std::str::from_utf8(&output.stdout).is_ok_and(|text| {
            text.trim()
                .strip_prefix("disabled services = {")
                .and_then(|text| text.strip_suffix('}'))
                .is_some_and(|rows| {
                    rows.lines()
                        .filter(|row| !row.trim().is_empty())
                        .all(|row| {
                            row.trim().split_once(" => ").is_some_and(|(label, state)| {
                                label
                                    .strip_prefix('"')
                                    .and_then(|label| label.strip_suffix('"'))
                                    .is_some_and(|label| {
                                        label != self.label && !label.contains('"')
                                    })
                                    && matches!(state, "enabled" | "disabled" | "true" | "false")
                            })
                        })
                })
        });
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
        let scalar = |key| {
            fields.get(key).and_then(|values| match values.as_slice() {
                [value] => Some(*value),
                _ => None,
            })
        };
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
                "environment" => {
                    values.as_slice() == [format!("XPC_SERVICE_NAME => {}", self.label)]
                }
                "default environment" => {
                    values.as_slice() == ["PATH => /usr/bin:/bin:/usr/sbin:/sbin"]
                }
                // launchd supplies the GUI domain's inherited environment independently of the job.
                "inherited environment" => true,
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
                | "successive crashes" => scalar(*key).is_some(),
                "spawn type" => scalar(*key) == Some("daemon"),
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
        )
        .unwrap();
        std::fs::write(&files[0].path, &files[0].contents).unwrap();
        let live = format!(
            "{DOMAIN}/{LABEL} = {{\n\tpath = {}\n\ttype = LaunchAgent\n\tprogram = /path with spaces/ferun\n\targuments = {{\n\t\t/path with spaces/ferun\n\t\tmaintain\n\t\t--inputs\n\t\t/tmp/input & data\n\t}}\n\tdomain = {DOMAIN} [100003]\n\trun interval = 3600 seconds\n\tproperties = inferred program\n}}\n",
            files[0].path.display()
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

    #[test]
    fn bootstrap_nonzero_or_success_without_live_registration_is_not_success() {
        let (_dir, files, live) = fixture();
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
}
