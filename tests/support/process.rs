//! Process and handshake helpers.
//!
//! The two concurrency tests use file handshakes rather than "sleep and hope":
//! a build script announces that Cargo is inside its build phase, and a
//! watcher observes a real temporary path before killing the dedupe process.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use super::json::{self, Json};

pub fn wait_for_file(path: &Path, timeout: Duration) -> Result<Duration, String> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.is_file() {
            return Ok(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err(format!(
        "timed out after {:?} waiting for handshake file {}",
        timeout,
        path.display()
    ))
}

#[cfg(target_os = "macos")]
pub fn send_signal(pid: u32, signal: &str) -> Result<(), String> {
    let status = Command::new("/bin/kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .map_err(|error| format!("run /bin/kill -{signal} {pid}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("/bin/kill -{signal} {pid} exited with {status}"))
    }
}

pub fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(format!("wait for child {}: {error}", child.id())),
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "child {} did not exit within {:?}; killed",
                child.id(),
                timeout
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub fn spawn_with_log(
    program: &Path,
    args: &[&str],
    cwd: &Path,
    env: &[(String, String)],
    stdout_path: &Path,
    stderr_path: &Path,
) -> std::io::Result<Child> {
    let stdout = fs::File::create(stdout_path)?;
    let stderr = fs::File::create(stderr_path)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .stdout(stdout)
        .stderr(stderr);
    // Never let the invoking shell redirect a spawned Ferun/Cargo process at a
    // real target directory or build directory. The caller's fixture env is
    // applied afterwards.
    for key in super::fixture::UNTRUSTED_CARGO_ENV {
        command.env_remove(key);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    command.spawn()
}

#[derive(Debug, Clone)]
pub struct CargoArtifact {
    pub package_id: String,
    pub target_name: String,
    pub fresh: bool,
    pub filenames: Vec<PathBuf>,
}

pub fn parse_cargo_artifacts(stdout: &str) -> Vec<CargoArtifact> {
    let mut artifacts = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let value = match json::parse(line) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if value.get("reason").and_then(Json::as_str) != Some("compiler-artifact") {
            continue;
        }
        let package_id = value
            .get("package_id")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned();
        let target_name = value
            .get("target")
            .and_then(|target| target.get("name"))
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned();
        let fresh = value.get("fresh").and_then(Json::as_bool).unwrap_or(false);
        let filenames = value
            .get("filenames")
            .and_then(Json::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Json::as_str)
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        artifacts.push(CargoArtifact {
            package_id,
            target_name,
            fresh,
            filenames,
        });
    }
    artifacts
}
