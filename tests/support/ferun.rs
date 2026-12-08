//! CLI wrapper for the provisional Ferun command surface:
//!
//! `ferun {du,gc,dedupe} [PATH ...] [--json] [--config FILE]`
//! mutation flags `--apply --audit FILE`.
//!
//! The wrapper deliberately does not assume a final JSON schema. Tests query
//! semantic keys and, where the schema is still in flux, also verify the
//! filesystem outcome directly.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use super::fixture::Fixture;
use super::json::{self, Json};

pub struct Ferun {
    pub program: PathBuf,
}

impl Ferun {
    pub fn new() -> Self {
        Self {
            program: PathBuf::from(env!("CARGO_BIN_EXE_ferun")),
        }
    }

    pub fn run(
        &self,
        fixture: &Fixture,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(String, String)],
    ) -> std::io::Result<Output> {
        let mut command = Command::new(&self.program);
        command.args(args).current_dir(cwd);
        // Clear inherited Cargo directory overrides before applying the
        // fixture's isolated environment: a product command must never be
        // redirected at a real project through the invoking shell.
        fixture.sanitize_cargo_env(&mut command);
        for (key, value) in fixture.base_env() {
            command.env(key, value);
        }
        command.env("RUST_BACKTRACE", "1");
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command.output()
    }

    pub fn run_json(
        &self,
        fixture: &Fixture,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(String, String)],
    ) -> Json {
        let output = self
            .run(fixture, cwd, args, extra_env)
            .unwrap_or_else(|error| panic!("spawn ferun {}: {error}", args.join(" ")));
        assert_success(&output, args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        json::extract(&stdout).unwrap_or_else(|error| {
            panic!(
                "ferun {} did not emit parseable JSON: {error}\nstdout:\n{}\nstderr:\n{}",
                args.join(" "),
                stdout,
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    pub fn du(&self, fixture: &Fixture, roots: &[PathBuf], config: Option<&Path>) -> Json {
        let mut args = vec!["du".to_owned(), "--json".to_owned()];
        if let Some(config) = config {
            args.push("--config".to_owned());
            args.push(config.display().to_string());
        }
        args.extend(roots.iter().map(|root| root.display().to_string()));
        let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
        self.run_json(fixture, &fixture.main, &borrowed, &[])
    }

    pub fn dedupe(
        &self,
        fixture: &Fixture,
        roots: &[PathBuf],
        apply: bool,
        audit: Option<&Path>,
        config: Option<&Path>,
    ) -> Json {
        require_apply_audit(apply, audit);
        let output = self.dedupe_output(fixture, roots, apply, audit, config);
        assert_success(&output, &["dedupe"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        json::extract(&stdout).unwrap_or_else(|error| {
            panic!(
                "ferun dedupe did not emit parseable JSON: {error}\nstdout:\n{}\nstderr:\n{}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    /// Like [`Self::dedupe`], but accepts a nonzero exit when the JSON report
    /// explicitly says the run was incomplete/refused. Used by interruption
    /// recovery tests where a safe partial result is not a test failure.
    #[cfg(target_os = "macos")]
    pub fn dedupe_allow_incomplete(
        &self,
        fixture: &Fixture,
        roots: &[PathBuf],
        apply: bool,
        audit: Option<&Path>,
        config: Option<&Path>,
    ) -> Json {
        require_apply_audit(apply, audit);
        let output = self.dedupe_output(fixture, roots, apply, audit, config);
        let stdout = String::from_utf8_lossy(&output.stdout);
        json::extract(&stdout).unwrap_or_else(|error| {
            panic!(
                "ferun dedupe did not emit parseable JSON: {error}\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                stdout,
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn dedupe_output(
        &self,
        fixture: &Fixture,
        roots: &[PathBuf],
        apply: bool,
        audit: Option<&Path>,
        config: Option<&Path>,
    ) -> Output {
        let mut args = vec!["dedupe".to_owned(), "--json".to_owned()];
        if apply {
            args.push("--apply".to_owned());
        }
        if let Some(audit) = audit {
            args.push("--audit".to_owned());
            args.push(audit.display().to_string());
        }
        if let Some(config) = config {
            args.push("--config".to_owned());
            args.push(config.display().to_string());
        }
        args.extend(roots.iter().map(|root| root.display().to_string()));
        let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
        self.run(fixture, &fixture.main, &borrowed, &[])
            .unwrap_or_else(|error| panic!("spawn ferun dedupe: {error}"))
    }

    /// Like [`Self::gc`], but accepts a nonzero exit when the JSON report
    /// explicitly says the run was refused/incomplete. A refusal over a
    /// co-location-unproven profile is a truthful safety outcome, never a
    /// successful no-op; callers still assert the structured refusal fields.
    #[cfg(target_os = "macos")]
    pub fn gc_allow_incomplete(
        &self,
        fixture: &Fixture,
        roots: &[PathBuf],
        apply: bool,
        audit: Option<&Path>,
        config: Option<&Path>,
        extra_env: &[(String, String)],
    ) -> Json {
        require_apply_audit(apply, audit);
        let mut args = vec!["gc".to_owned(), "--json".to_owned()];
        if apply {
            args.push("--apply".to_owned());
        }
        if let Some(audit) = audit {
            args.push("--audit".to_owned());
            args.push(audit.display().to_string());
        }
        if let Some(config) = config {
            args.push("--config".to_owned());
            args.push(config.display().to_string());
        }
        args.extend(roots.iter().map(|root| root.display().to_string()));
        let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
        let output = self
            .run(fixture, &fixture.main, &borrowed, extra_env)
            .unwrap_or_else(|error| panic!("spawn ferun gc: {error}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        json::extract(&stdout).unwrap_or_else(|error| {
            panic!(
                "ferun gc did not emit parseable JSON: {error}\nstatus: {}\nstdout:\n{stdout}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    pub fn gc(
        &self,
        fixture: &Fixture,
        roots: &[PathBuf],
        apply: bool,
        audit: Option<&Path>,
        config: Option<&Path>,
        extra_env: &[(String, String)],
    ) -> Json {
        require_apply_audit(apply, audit);
        let mut args = vec!["gc".to_owned(), "--json".to_owned()];
        if apply {
            args.push("--apply".to_owned());
        }
        if let Some(audit) = audit {
            args.push("--audit".to_owned());
            args.push(audit.display().to_string());
        }
        if let Some(config) = config {
            args.push("--config".to_owned());
            args.push(config.display().to_string());
        }
        args.extend(roots.iter().map(|root| root.display().to_string()));
        let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
        self.run_json(fixture, &fixture.main, &borrowed, extra_env)
    }
}

pub fn assert_success(output: &Output, args: &[&str]) {
    if output.status.success() {
        return;
    }
    panic!(
        "ferun {} exited with {}\nstdout:\n{}\nstderr:\n{}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Integration tests must never exercise the product's account-derived default
/// audit destination: that path is outside any disposable fixture and would
/// write into the real user's home. Every test apply therefore passes an
/// explicit `--audit` outside the target roots; default insertion is covered by
/// unit tests with an injected state root instead.
pub fn require_apply_audit(apply: bool, audit: Option<&Path>) {
    if apply && audit.is_none() {
        panic!(
            "test bug: every apply invocation must pass an explicit --audit outside target roots"
        );
    }
}
