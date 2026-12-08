"""Pinned public repository fixtures.

The fixture set is intentionally data-driven.  A sample is a fixed public
middle-weight repository plus five pinned historical commits.  Every commit
must contain a real ``build.rs`` and a first-party proc-macro crate; the
checks happen again during preparation so a typo cannot silently turn into a
different experiment.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .util import read_json, sha256_file, write_json

PIN_SCHEMA = "ferun.experiment.pins/v1"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class PinError(RuntimeError):
    pass


@dataclass(frozen=True)
class PinCommit:
    tag: str
    sha: str
    build_rs: Tuple[str, ...]
    proc_macro_manifest: Tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "tag": self.tag,
            "sha": self.sha,
            "build_rs": list(self.build_rs),
            "proc_macro_manifest": list(self.proc_macro_manifest),
        }


@dataclass(frozen=True)
class PinSet:
    name: str
    url: str
    why: str
    commits: Tuple[PinCommit, ...]
    worktrees: int
    cargo: Dict[str, Any]
    update: Dict[str, Any]
    edit_files: Tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "schema": PIN_SCHEMA,
            "repo": {
                "name": self.name,
                "url": self.url,
                "why": self.why,
                "worktrees": self.worktrees,
                "commits": [c.as_dict() for c in self.commits],
                "cargo": self.cargo,
                "update": self.update,
                "edit_files": list(self.edit_files),
            },
        }


def load_pins(path: os.PathLike) -> PinSet:
    value = read_json(path)
    if not value:
        raise PinError(f"missing pin manifest: {path}")
    if value.get("schema") != PIN_SCHEMA:
        raise PinError(f"unsupported pin schema {value.get('schema')!r}")
    repo = value.get("repo") or {}
    name = str(repo.get("name") or "")
    url = str(repo.get("url") or "")
    if not name or not url.startswith(("https://", "http://", "file://")):
        raise PinError("pin manifest needs repo.name and an http(s)/file repo.url")
    commits_raw = repo.get("commits") or []
    if len(commits_raw) != 5:
        raise PinError(f"expected exactly 5 pinned commits, found {len(commits_raw)}")
    seen_tags: set = set()
    seen_shas: set = set()
    commits: List[PinCommit] = []
    for item in commits_raw:
        tag = str(item.get("tag") or "")
        sha = str(item.get("sha") or "").lower()
        if not tag or not SHA_RE.match(sha):
            raise PinError(f"invalid pin entry {item!r}")
        if tag in seen_tags or sha in seen_shas:
            raise PinError(f"duplicate pin {tag} / {sha}")
        seen_tags.add(tag)
        seen_shas.add(sha)
        build_rs = tuple(str(p) for p in item.get("build_rs") or [])
        proc_macro = tuple(str(p) for p in item.get("proc_macro_manifest") or [])
        if not build_rs:
            raise PinError(f"{tag}: at least one build.rs path is required")
        if not proc_macro:
            raise PinError(f"{tag}: at least one proc-macro manifest path is required")
        commits.append(PinCommit(tag, sha, build_rs, proc_macro))
    cargo = dict(repo.get("cargo") or {})
    required_commands = ("build", "check", "test_no_run", "test", "clippy", "release", "clean_p")
    for command in required_commands:
        if not isinstance(cargo.get(command), list) or not cargo[command]:
            raise PinError(f"cargo.{command} must be a non-empty argv list")
    if not cargo.get("clean_package"):
        raise PinError("cargo.clean_package is required")
    worktrees = int(repo.get("worktrees") or 5)
    if worktrees != 5:
        raise PinError("this harness requires five pinned worktrees per sample")
    edit_files = tuple(str(p) for p in repo.get("edit_files") or [])
    if not edit_files:
        raise PinError("at least one edit_files entry is required")
    update = dict(repo.get("update") or {})
    return PinSet(
        name=name,
        url=url,
        why=str(repo.get("why") or ""),
        commits=tuple(commits),
        worktrees=worktrees,
        cargo=cargo,
        update=update,
        edit_files=edit_files,
    )


def _git_env(root: Path) -> Dict[str, str]:
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = "NUL" if os.name == "nt" else os.devnull
    return env


def git(
    argv: Sequence[str],
    cwd: Path,
    *,
    timeout: int = 900,
    log_path: Optional[Path] = None,
) -> Dict[str, Any]:
    env = _git_env(cwd)
    completed = subprocess.run(
        ["git", *argv],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    result = {
        "argv": ["git", *argv],
        "cwd": str(cwd),
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            "argv: " + " ".join(result["argv"]) + "\n"
            + "exit: " + str(result["exit_code"]) + "\n"
            + "stdout:\n" + result["stdout"] + "\n"
            + "stderr:\n" + result["stderr"] + "\n",
            encoding="utf-8",
        )
    return result


def _require_ok(result: Dict[str, Any], context: str) -> None:
    if result["exit_code"] != 0:
        raise PinError(
            f"{context} failed with exit {result['exit_code']}:\n"
            f"{result.get('stdout', '')}\n{result.get('stderr', '')}"
        )


def clone_and_worktrees(
    pins: PinSet,
    run_root: Path,
    log_dir: Path,
) -> Dict[str, Any]:
    """Clone the pinned repo and create one detached worktree per pin."""
    repo = run_root / "repo"
    worktrees = run_root / "worktrees"
    run_root.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    if repo.exists():
        raise PinError(f"repository path already exists: {repo}")
    clone = git(
        ["clone", "--quiet", "--no-hardlinks", pins.url, str(repo)],
        run_root,
        timeout=1800,
        log_path=log_dir / "git-clone.log",
    )
    _require_ok(clone, f"git clone {pins.url}")
    # Fetch every pinned tag explicitly; the clone may be shallow/filtered by
    # a user's ambient git configuration even though a public URL is fixed.
    refspecs = [f"+refs/tags/{c.tag}:refs/tags/{c.tag}" for c in pins.commits]
    fetch = git(
        ["fetch", "--quiet", "--tags", "origin", *refspecs],
        repo,
        timeout=1800,
        log_path=log_dir / "git-fetch.log",
    )
    _require_ok(fetch, "git fetch pinned tags")
    entries: List[Dict[str, Any]] = []
    for index, commit in enumerate(pins.commits):
        resolved = git(
            ["rev-parse", f"{commit.sha}^{{commit}}"],
            repo,
            log_path=log_dir / f"git-resolve-{index}.log",
        )
        _require_ok(resolved, f"resolve {commit.sha}")
        actual = resolved["stdout"].strip()
        if actual != commit.sha:
            raise PinError(f"{commit.tag}: expected {commit.sha}, got {actual}")
        wt = worktrees / f"wt-{index:02d}"
        add = git(
            ["worktree", "add", "--detach", str(wt), commit.sha],
            repo,
            timeout=1800,
            log_path=log_dir / f"git-worktree-{index}.log",
        )
        _require_ok(add, f"create worktree at {commit.sha}")
        head = git(["rev-parse", "HEAD"], wt)
        _require_ok(head, "worktree HEAD")
        if head["stdout"].strip() != commit.sha:
            raise PinError(f"worktree {wt} checked out {head['stdout'].strip()}, expected {commit.sha}")
        status = git(["status", "--porcelain"], wt)
        _require_ok(status, "worktree status")
        if status["stdout"].strip():
            raise PinError(f"worktree {wt} is dirty after creation:\n{status['stdout']}")
        _verify_commit_features(wt, commit)
        entries.append(
            {
                "index": index,
                "tag": commit.tag,
                "sha": commit.sha,
                "worktree": str(wt),
                "head": head["stdout"].strip(),
                "build_rs": list(commit.build_rs),
                "proc_macro_manifest": list(commit.proc_macro_manifest),
            }
        )
    return {"repo": str(repo), "worktrees": entries}


def _verify_commit_features(worktree: Path, commit: PinCommit) -> None:
    for rel in commit.build_rs:
        result = git(["cat-file", "-e", f"HEAD:{rel}"], worktree)
        _require_ok(result, f"{commit.tag}: missing build.rs {rel}")
    for rel in commit.proc_macro_manifest:
        result = git(["show", f"HEAD:{rel}"], worktree)
        _require_ok(result, f"{commit.tag}: missing proc-macro manifest {rel}")
        body = result["stdout"]
        if "proc-macro = true" not in body:
            raise PinError(f"{commit.tag}: {rel} does not declare proc-macro = true")


def _parse_lock(path: Path) -> Dict[str, List[str]]:
    import tomllib

    with path.open("rb") as handle:
        value = tomllib.load(handle)
    result: Dict[str, List[str]] = {}
    for package in value.get("package", []):
        name = package.get("name")
        version = package.get("version")
        if name and version:
            result.setdefault(str(name), []).append(str(version))
    for versions in result.values():
        versions.sort()
    return result


def _diff_lock(before: Dict[str, List[str]], after: Dict[str, List[str]]) -> List[dict]:
    changes: List[dict] = []
    for name in sorted(set(before) | set(after)):
        if before.get(name) != after.get(name):
            changes.append(
                {
                    "package": name,
                    "before": before.get(name, []),
                    "after": after.get(name, []),
                }
            )
    return changes


def _decrement_patch(version: str, steps: int) -> List[str]:
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)(.*)$", version)
    if not match:
        return []
    major, minor, patch, suffix = match.groups()
    if suffix:
        return []
    targets = []
    for amount in range(1, steps + 1):
        value = int(patch) - amount
        if value < 0:
            break
        targets.append(f"{major}.{minor}.{value}")
    return targets


def resolve_update_plan(
    pins: PinSet,
    worktree: Path,
    cargo_bin: str,
    env: Dict[str, str],
    log_dir: Path,
) -> Dict[str, Any]:
    """Choose one deterministic ``cargo update -p`` pin for a worktree.

    Resolution happens during preparation, while network access is available.
    The eventual schedule always replays the exact ``--precise`` version, so
    both arms and every repeat see the same dependency change.  The lockfile is
    restored before the initial snapshot; only the registry cache is warmed.
    """
    lock_path = worktree / "Cargo.lock"
    update_cfg = pins.update or {}
    package = update_cfg.get("package")
    if not package:
        return {"available": False, "reason": "fixture does not declare an update candidate"}
    if not lock_path.exists():
        return {"available": False, "reason": "Cargo.lock is missing"}
    before = _parse_lock(lock_path)
    candidates = [package] + [
        name
        for name in ("libc", "proc-macro2", "quote", "serde", "syn")
        if name != package
    ]
    lock_before_sha = sha256_file(lock_path)
    attempts: List[Dict[str, Any]] = []
    for name in candidates:
        versions = before.get(name) or []
        if len(versions) != 1:
            attempts.append({"package": name, "reason": f"{len(versions)} locked versions"})
            continue
        current = versions[0]
        for target in _decrement_patch(current, int(update_cfg.get("max_patch_steps") or 8)):
            spec = f"{name}@{current}" if len(versions) == 1 else name
            dry = _cargo(
                cargo_bin,
                ["update", "-p", spec, "--precise", target, "--dry-run"],
                worktree,
                env,
                log_dir / f"update-dry-{name}-{target}.log",
            )
            attempts.append(
                {
                    "package": name,
                    "current": current,
                    "target": target,
                    "dry_run_exit": dry["exit_code"],
                    "stderr_tail": dry["stderr"][-500:],
                }
            )
            if dry["exit_code"] != 0:
                continue
            actual = _cargo(
                cargo_bin,
                ["update", "-p", spec, "--precise", target],
                worktree,
                env,
                log_dir / f"update-apply-{name}-{target}.log",
            )
            if actual["exit_code"] != 0:
                attempts[-1]["apply_exit"] = actual["exit_code"]
                attempts[-1]["apply_stderr_tail"] = actual["stderr"][-500:]
                _restore_lock(worktree)
                continue
            after = _parse_lock(lock_path)
            changes = _diff_lock(before, after)
            if not changes:
                attempts[-1]["apply_exit"] = 0
                attempts[-1]["result"] = "no lock change"
                _restore_lock(worktree)
                continue
            fetch = _cargo(
                cargo_bin,
                ["fetch"],
                worktree,
                env,
                log_dir / f"update-fetch-{name}-{target}.log",
            )
            lock_after_sha = sha256_file(lock_path)
            _restore_lock(worktree)
            if fetch["exit_code"] != 0:
                attempts[-1]["fetch_exit"] = fetch["exit_code"]
                continue
            offline_check = _cargo(
                cargo_bin,
                ["update", "-p", spec, "--precise", target, "--offline"],
                worktree,
                env,
                log_dir / f"update-offline-{name}-{target}.log",
            )
            offline_ok = offline_check["exit_code"] == 0
            _restore_lock(worktree)
            if not offline_ok:
                attempts[-1]["offline_exit"] = offline_check["exit_code"]
                attempts[-1]["offline_stderr_tail"] = offline_check["stderr"][-500:]
                continue
            return {
                "available": True,
                "package": name,
                "current": current,
                "precise": target,
                "spec": spec,
                "command": ["cargo", "update", "-p", spec, "--precise", target, "--offline"],
                "lock_sha256_before": lock_before_sha,
                "lock_sha256_after": lock_after_sha,
                "changes": changes,
                "attempts": attempts,
            }
    return {
        "available": False,
        "reason": "no deterministic patch candidate resolved",
        "attempts": attempts,
    }


def _cargo(
    cargo_bin: str,
    args: Sequence[str],
    cwd: Path,
    env: Dict[str, str],
    log_path: Path,
) -> Dict[str, Any]:
    completed = subprocess.run(
        [cargo_bin, *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "argv: " + " ".join([cargo_bin, *args]) + "\n"
        + "exit: " + str(completed.returncode) + "\n"
        + "stdout:\n" + completed.stdout + "\n"
        + "stderr:\n" + completed.stderr + "\n",
        encoding="utf-8",
    )
    return {
        "argv": [cargo_bin, *args],
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _restore_lock(worktree: Path) -> None:
    result = git(["restore", "--", "Cargo.lock"], worktree)
    if result["exit_code"] != 0:
        # A fixture without a tracked lockfile is invalid for this harness.
        raise PinError(f"could not restore Cargo.lock: {result['stderr']}")


def copy_pin_manifest(pins: PinSet, destination: Path) -> Path:
    write_json(destination, pins.as_dict())
    return destination
