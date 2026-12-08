"""Self-contained local smoke experiment.

The smoke fixture is generated under a temporary directory.  It contains a
five-commit Cargo workspace with a real build.rs and a real proc-macro crate,
plus a clearly marked Ferun stub that emits the provisional report/audit
contracts.  The stub allows the harness to exercise kill-injection and audit
attribution without touching any user project or the real Ferun binary.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict

from .arms import prepare_experiment, run_all
from .report import write_reports
from .util import write_json


STUB = r'''#!/usr/bin/env python3
"""Test-only stand-in for the provisional Ferun CLI. Not the real implementation."""
import json, os, sys, time
from pathlib import Path

def report(command, apply, audit=None):
    now = int(time.time() * 1000)
    return {
        "schema": "ferun.report/v1",
        "schema_version": 1,
        "command": command,
        "mode": "apply" if apply else "dry-run",
        "status": "applied" if apply else "dry-run",
        "complete": True,
        "roots": [],
        "excludes": [],
        "generated_at_unix_ms": now,
        "audit_path": str(audit) if (apply and audit is not None) else None,
        "config": {"idle_days": 0, "stale_days": 0, "min_file_size": 16384},
        "layouts": [],
        "totals": {
            "known": {"items": 0, "bytes": 0},
            "unresolved": {"items": 0, "bytes": 0},
            "planned": {"items": 1 if apply else 0, "bytes": 0},
            "evicted": {"items": 0, "bytes": 0},
            "reclaimed": {"items": 0, "bytes": 0},
            "skipped": {"items": 0, "bytes": 0},
            "failed": {"items": 0, "bytes": 0},
        },
        "items": [],
    }

args = sys.argv[1:]
if not args or args[0] in ("--help", "-h"):
    print("ferun stub: du gc dedupe [PATH ...] [--json] [--config FILE] [--apply --audit FILE]")
    sys.exit(0)
if args[0] == "--version":
    print("ferun-stub 0.0.0")
    sys.exit(0)
command = args[0]
apply = "--apply" in args
audit = None
if "--audit" in args:
    audit = Path(args[args.index("--audit") + 1])
roots = [Path(a) for a in args[1:] if not a.startswith("--") and not a.endswith(".toml")]
state = Path(os.environ.get("FERUN_STUB_STATE", Path(__file__).resolve().parent / "state"))
state.mkdir(parents=True, exist_ok=True)
now = int(time.time() * 1000)
if command == "du":
    print(json.dumps(report("du", False), sort_keys=True))
    sys.exit(0)
stamp = str(now)
applied = apply and audit is not None
if command == "dedupe":
    sleep = float(os.environ.get("FERUN_STUB_DEDUPE_SLEEP", "0.6"))
    if applied and sleep > 0:
        print("ferun stub dedupe started", file=sys.stderr, flush=True)
        time.sleep(sleep)
if applied:
    audit.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": "ferun.audit/v1",
        "ts_unix_ms": int(time.time() * 1000),
        "command": command,
        "action": "dedupe-clone" if command == "dedupe" else "evict-unit",
        "status": "ok",
        "path": "",
        "bytes": 0,
        "reason": "stub experiment record",
    }
    if command == "dedupe":
        src = state / f"dedupe-src-{stamp}"
        dst = state / f"dedupe-dst-{stamp}"
        src.write_bytes(b"ferun-stub-dedupe\n")
        dst.write_bytes(src.read_bytes())
        record["path"] = str(dst)
        record["source"] = str(src)
    else:
        record["path"] = str(state / f"gc-evicted-{stamp}")
        record.pop("source", None)
    with audit.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    # Keep working after the audited operation, as a real multi-candidate
    # clone pass does.  This gives kill injection a verifiable checkpoint
    # (the audit append) while the process is still alive.
    tail = float(os.environ.get("FERUN_STUB_TAIL_S", "0.9"))
    if tail > 0:
        time.sleep(tail)
    rep = report(command, True, audit)
    rep["items"] = [{
        "path": record["path"],
        "action": "dedupe-clone" if command == "dedupe" else "evict-unit",
        "status": "evicted" if command == "gc" else "applied",
        "bytes": 0,
        "reclaimable_bytes": 0,
        "reclaim_basis": "logical",
    }]
    print(json.dumps(rep, sort_keys=True))
else:
    print(json.dumps(report(command, False, audit), sort_keys=True))
sys.exit(0)


'''

STUB = STUB.replace(
    "if commit_stub_kill():\n    pass\n",
    "",
)
# Remove the accidental unreachable helper by rewriting the tail cleanly.
STUB = STUB.split("\ndef commit_stub_kill():")[0]


def _run(argv, cwd, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env or os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=600,
    )


def _git(cwd: Path, *args: str) -> None:
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env.update(
        {
            "GIT_AUTHOR_NAME": "Ferun Experiment",
            "GIT_AUTHOR_EMAIL": "experiment@ferun.invalid",
            "GIT_COMMITTER_NAME": "Ferun Experiment",
            "GIT_COMMITTER_EMAIL": "experiment@ferun.invalid",
        }
    )
    completed = subprocess.run(
        ["git", *args], cwd=str(cwd), env=env, capture_output=True, text=True
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed in {cwd}: {completed.stderr}"
        )


def _make_repo(root: Path) -> Dict[str, Any]:
    repo = root / "sample-repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["app", "macros"]\n',
        encoding="utf-8",
    )
    (repo / "app" / "src").mkdir(parents=True)
    (repo / "macros" / "src").mkdir(parents=True)
    (repo / "app" / "Cargo.toml").write_text(
        "[package]\n"
        'name = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
        "[dependencies]\n"
        'macros = { path = "../macros" }\n',
        encoding="utf-8",
    )
    (repo / "app" / "build.rs").write_text(
        'fn main() {\n'
        '    println!("cargo:rerun-if-changed=build.rs");\n'
        '    println!("cargo:rustc-env=FERUN_SMOKE_BUILD=1");\n'
        '}\n',
        encoding="utf-8",
    )
    (repo / "macros" / "Cargo.toml").write_text(
        "[package]\n"
        'name = "macros"\nversion = "0.1.0"\nedition = "2021"\n\n'
        "[lib]\nproc-macro = true\n",
        encoding="utf-8",
    )
    (repo / "macros" / "src" / "lib.rs").write_text(
        "use proc_macro::TokenStream;\n\n"
        "#[proc_macro]\n"
        "pub fn answer(_input: TokenStream) -> TokenStream {\n"
        '    "42u32".parse().unwrap()\n'
        "}\n",
        encoding="utf-8",
    )
    (repo / "app" / "src" / "lib.rs").write_text(
        "pub mod big;\n\n"
        "pub fn value() -> u32 { macros::answer!() }\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn value_is_stable() { assert_eq!(super::value(), 42); }\n"
        "}\n"
        "// smoke revision 0\n",
        encoding="utf-8",
    )
    # Give the build kill a real window: this module keeps rustc busy after
    # the first artifact appears, so a checkpoint-triggered kill can land on
    # both arms at the same candidate.  Rustc's dep-info (.d) appears first;
    # the rlib follows after codegen, so the larger body extends the window.
    big = ["pub fn item_0() -> u64 { 0 }"]
    body = " ".join(
        f"v = v.wrapping_add({k}).rotate_left(7);" for k in range(1, 12)
    )
    for index in range(1, 500):
        big.append(
            f"pub fn item_{index}(x: u64) -> u64 {{ "
            f"let mut v = x.wrapping_mul({index}); "
            f"{body} v }}"
        )
    (repo / "app" / "src" / "big.rs").write_text("\n".join(big) + "\n", encoding="utf-8")
    lock_env = os.environ.copy()
    lock_home = root / "lock-cargo-home"
    lock_env["CARGO_HOME"] = str(lock_home)
    completed = subprocess.run(
        ["cargo", "generate-lockfile"],
        cwd=str(repo),
        env=lock_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"generate Cargo.lock failed: {completed.stderr}")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "smoke initial workspace")
    _git(repo, "tag", "v0.0.0")
    for index in range(1, 5):
        (repo / "app" / "src" / "lib.rs").write_text(
            "pub mod big;\n\n"
            "pub fn value() -> u32 { macros::answer!() }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn value_is_stable() { assert_eq!(super::value(), 42); }\n"
            "}\n"
            f"// smoke revision {index}\n",
            encoding="utf-8",
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", f"smoke revision {index}")
        _git(repo, "tag", f"v0.0.{index}")
    commits = []
    for index in range(5):
        head = subprocess.run(
            ["git", "rev-parse", f"v0.0.{index}"],
            cwd=str(repo),
            capture_output=True,
            text=True,
        ).stdout.strip()
        commits.append({"tag": f"v0.0.{index}", "sha": head})
    return {"repo": repo, "commits": commits}


def _make_stub(root: Path) -> Path:
    stub = root / "stub-ferun.py"
    stub.write_text(STUB, encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return stub


def _make_cargo_wrapper(root: Path, cargo: str = "cargo") -> Path:
    if os.name == "nt":
        wrapper = root / "cargo-wrapper.cmd"
        wrapper.write_text(
            "@echo off\r\n"
            "timeout /t 1 /nobreak >nul\r\n"
            f'"{cargo}" %*\r\n',
            encoding="utf-8",
        )
        return wrapper
    wrapper = root / "cargo-wrapper.sh"
    wrapper.write_text(
        "#!/bin/sh\n"
        "printf 'ferun smoke cargo wrapper\\n' >&2\n"
        "sleep 0.7\n"
        f'exec "{cargo}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


def _pins(root: Path, repo: Path, commits: list, cargo_wrapper: Path) -> Dict[str, Any]:
    # The pin manifest is deliberately generated with the same schema as the
    # hosted fixture; only the URL points at the generated local repository.
    cargo = {
        "build": ["build", "-p", "app", "--locked"],
        "check": ["check", "-p", "app", "--locked"],
        "test_no_run": ["test", "-p", "app", "--no-run", "--locked"],
        "test": ["test", "-p", "app", "--locked"],
        "clippy": ["clippy", "-p", "app", "--lib", "--locked"],
        "release": ["build", "--release", "-p", "app", "--locked"],
        "clean_p": ["clean", "-p", "app"],
        "clean_package": "app",
        "packages": ["app"],
    }
    return {
        "schema": "ferun.experiment.pins/v1",
        "repo": {
            "name": "generated-smoke",
            "url": repo.resolve().as_uri(),
            "why": "Generated temporary workspace with build.rs and a proc-macro crate.",
            "commits": [
                {
                    "tag": c["tag"],
                    "sha": c["sha"],
                    "build_rs": ["app/build.rs"],
                    "proc_macro_manifest": ["macros/Cargo.toml"],
                }
                for c in commits
            ],
            "worktrees": 5,
            "cargo": cargo,
            "update": {"package": None, "strategy": "none"},
            "edit_files": ["app/src/lib.rs", "app/build.rs", "macros/src/lib.rs"],
            "history_source": "pinned_commits",
        },
    }


def smoke(work_dir: os.PathLike, *, keep: bool = True, seed: int = 7) -> Dict[str, Any]:
    root = Path(work_dir).resolve()
    if root.exists() and any(root.iterdir()):
        raise RuntimeError(f"smoke work directory is not empty: {root}")
    root.mkdir(parents=True, exist_ok=True)
    repo_info = _make_repo(root)
    stub = _make_stub(root)
    wrapper = _make_cargo_wrapper(root)
    pins_value = _pins(root, repo_info["repo"], repo_info["commits"], wrapper)
    pins_path = root / "generated-pins.json"
    write_json(pins_path, pins_value)
    context = prepare_experiment(
        root / "experiment",
        pins_path,
        seed=seed,
        iterations=20,
        repeats=1,
        cargo_bin=str(wrapper),
        jobs=4,
        require_updates=False,
    )
    result = run_all(
        context["root"],
        ferun_bin=str(stub),
        allow_apply=True,
        repeats_override=1,
    )
    summary = write_reports(context, result["arms"], result["dedupe_only"], artifact=True)
    if summary.get("status") != "ok":
        raise RuntimeError(
            f"smoke experiment status is {summary.get('status')}; see {context['root']}/summary.json"
        )
    return {
        "status": summary.get("status"),
        "root": context["root"],
        "summary": str(Path(context["root"]) / "summary.json"),
        "artifact": str(Path(context["root"]) / "artifact"),
        "keep": keep,
    }
