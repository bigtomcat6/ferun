"""Disposable, real-Cargo poisoning cases for a ``seed <dest>`` candidate.

This module is a strict *evidence oracle*, not a seeder.  It generates small
Git worktrees with real Cargo packages under a caller-supplied disposable root,
builds a donor worktree, invokes the candidate as::

    <candidate...> seed <destination-worktree>

and then requires actual Cargo JSON evidence that every unsafe unit in the
destination was rebuilt.  Candidate stdout is recorded but never trusted and
never used to decide a pass.

The four poisoning cases are:

``sibling_changed_source``
    Two sibling Git worktrees.  The destination's own source marker differs
    from the donor; the destination member must rebuild and its test must see
    the destination marker.

``manifest_dir_data``
    The package embeds ``CARGO_MANIFEST_DIR`` and the test reads a distinct
    ``data.txt`` through that compiled path.  A stale donor test binary reads
    the donor data and fails, while a rebuilt test reads the destination data.

``build_script_output``
    The destination's ``build.rs`` emits a different ``cargo:rustc-env`` value.
    The oracle requires both the ``custom-build`` unit and the library unit to
    be ``fresh: false``; observing only the library unit is not enough.

``backdated_sources``
    The destination source files are backdated so they are older than the
    copied/new build artifacts.  This is the Cargo mtime trap: a naive copy can
    be considered fresh even though the source content changed.

A case is ``ok`` only when all of the following are proven:

* inherited Git routing, injected config, and hook overrides (``GIT_DIR``,
  ``GIT_WORK_TREE``, ``GIT_COMMON_DIR``, ``GIT_INDEX_FILE``, config-count/key/
  value injections, template/hook paths) are scrubbed for fixture setup and the
  seed child, so stage/commit cannot land in an external repository;
* the destination is the same fixture-owned worktree before and after the
  candidate: canonical plain directory, same native identity, and unchanged
  ``.git`` pointer, linked-worktree admin directory, and repository references;
* Cargo config discovery is checked before Cargo runs, and both effective build
  and target directories must be the exact worktree's ordinary ``target``;
* the destination target did not exist before the candidate, and after exit is
  the expected ordinary ``<destination>/target`` directory with no symlink,
  reparse, hardlinked file, or special entry anywhere in the tree Cargo consumes;
* bytes, exact mtimes, and native identities of every non-target destination
  input are unchanged between just before seed and after process exit;
* at least one donor artifact is present at the destination as an ordinary
  regular file with the same size and SHA-256 but a different native file
  identity from the donor; symlink and hardlink destinations are rejected
  (candidate output alone is never evidence);
* the checked Cargo process exited zero, emitted valid JSON, ended with
  ``build-finished.success == true``, and every required unsafe unit has a real
  boolean ``fresh`` value of ``false``;
* the checked test run passed and printed the destination-specific marker;
* a second warm run reports the same required units as ``fresh: true`` and the
  tests still pass, so the ``fresh: false`` requirement is not vacuous.

Any routing/binding/input violation is rejected **before** evidence inspection
and before Cargo runs, so no follow-up Cargo write can land in a redirected
tree.

Raw logs and the summary use exclusive, no-follow writes relative to directory
descriptors acquired before child execution. This protects harness writes, not
the candidate's own I/O or concurrent changes by its descendants. Run candidates
only in disposable, isolated environments.

Missing candidates, refusal (non-zero candidate exit), timeouts, unparseable
Cargo output, a success report without observable seeded artifacts, and unknown
evidence all map to non-``ok`` statuses.

Public interface for later wiring::

    run_seed_cases(candidate, work_root=..., cases=..., timeout_s=...)

``candidate`` is a binary path or an injected argv prefix.  The only CLI
contract used here is ``seed <dest-worktree>``; other arguments are deliberately
left unsettled.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .util import now_unix_ms, sha256_bytes, sha256_file, utc_now_iso

SEED_CASES_SCHEMA = "ferun.experiment.seed-cases/v1"
DEFAULT_TIMEOUT_S = 600.0
MANIFEST = "Cargo.toml"
BACKDATE_NS = 10 * 365 * 24 * 3600 * 1_000_000_000

CASE_NAMES: Tuple[str, ...] = (
    "sibling_changed_source",
    "manifest_dir_data",
    "build_script_output",
    "backdated_sources",
)

TEST_RESULT_RE = re.compile(
    r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored"
)
MARKER_RE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")
SCRUB_ENV = (
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_TARGET_DIR",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "SCCACHE_DIR",
    "SCCACHE_SERVER_PORT",
    "SCCACHE_IDLE_TIMEOUT",
    "SCCACHE_LOG",
)
# Caller Git routing/config/hooks must never decide which repository fixture
# setup or the seed child reads, stages, or commits into.
GIT_ROUTING_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TEMPLATE_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_PREFIX",
)

_CASE_SPECS: Dict[str, Dict[str, Any]] = {
    "sibling_changed_source": {
        "description": "sibling worktree with changed own source",
        "package": "seed_changed",
        "expected_marker": "DEST_CHANGED",
        "requires_build_script": False,
        "backdated": False,
        "source_file": Path("src") / "lib.rs",
    },
    "manifest_dir_data": {
        "description": "build/test embeds CARGO_MANIFEST_DIR and reads distinct data",
        "package": "seed_manifest",
        "expected_marker": "DATA_DST",
        "requires_build_script": False,
        "backdated": False,
        "source_file": Path("src") / "lib.rs",
    },
    "build_script_output": {
        "description": "build.rs output is regenerated",
        "package": "seed_buildrs",
        "expected_marker": "BUILD_DST",
        "requires_build_script": True,
        "backdated": False,
        "source_file": Path("build.rs"),
    },
    "backdated_sources": {
        "description": "checkout backdated sources vs copied/new artifact time",
        "package": "seed_backdated",
        "expected_marker": "DEST_BACKDATED",
        "requires_build_script": False,
        "backdated": True,
        "source_file": Path("src") / "lib.rs",
    },
}


class SeedCasesError(RuntimeError):
    """A fixture or oracle setup error that must not be a silent pass."""


# --------------------------------------------------------------------------
# Generated Cargo/Git fixtures
# --------------------------------------------------------------------------


SUPPORT_PACKAGE = "seed_support"

# Every generated fixture carries one path dependency.  Cargo 1.100 keeps a
# package's own test executable below ``target/debug/build/<package>`` and a
# correct seed clears that package-local build directory when it forces the
# member to rebuild.  The dependency's artifacts are the independent donor
# copies the oracle can observe across every supported Cargo layout.
SUPPORT_FILES: Dict[str, str] = {
    f"{SUPPORT_PACKAGE}/Cargo.toml": (
        "[package]\n"
        f'name = "{SUPPORT_PACKAGE}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
    ),
    f"{SUPPORT_PACKAGE}/src/lib.rs": "pub fn marker() -> u32 {\n    1\n}\n",
}


def _manifest(package: str, *, build_script: bool = False) -> str:
    extra = '\nbuild = "build.rs"\n' if build_script else ""
    return (
        "[package]\n"
        f'name = "{package}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
        f"{extra}"
        "\n[dependencies]\n"
        f'{SUPPORT_PACKAGE} = {{ path = "{SUPPORT_PACKAGE}" }}\n'
    )


def _marker_lib(marker: str) -> str:
    return f'''pub const MARKER: &str = "{marker}";

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn poison_case() {{
        let expected = std::fs::read_to_string(
            std::env::current_dir().unwrap().join("expect.txt"),
        )
        .unwrap();
        println!("CASE={{}}", MARKER);
        println!("EXPECTED={{}}", expected.trim());
        assert_eq!(MARKER, expected.trim());
    }}
}}
'''


MANIFEST_LIB = '''pub fn data_path() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poison_case() {
        let embedded = env!("CARGO_MANIFEST_DIR");
        let cwd = std::env::current_dir().unwrap();
        let compiled = std::fs::read_to_string(data_path()).unwrap();
        let runtime = std::fs::read_to_string(cwd.join("data.txt")).unwrap();
        println!("MANIFEST={}", embedded);
        println!("CWD={}", cwd.display());
        println!("DATA={}", compiled.trim());
        println!("EXPECTED={}", runtime.trim());
        assert_eq!(embedded, cwd.to_str().unwrap());
        assert_eq!(compiled, runtime);
    }
}
'''

BUILD_LIB = '''pub const BUILD_VALUE: &str = env!("POISON_BUILD");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poison_case() {
        let expected = std::fs::read_to_string(
            std::env::current_dir().unwrap().join("expect.txt"),
        )
        .unwrap();
        println!("BUILD={}", BUILD_VALUE);
        println!("EXPECTED={}", expected.trim());
        assert_eq!(BUILD_VALUE, expected.trim());
    }
}
'''


def _build_rs(value: str) -> str:
    return (
        "fn main() {\n"
        '    println!("cargo:rerun-if-changed=build.rs");\n'
        f'    println!("cargo:rustc-env=POISON_BUILD={value}");\n'
        "}\n"
    )


def _case_files(name: str, variant: str) -> Dict[str, str]:
    """Return the files for the base (donor) or destination variant."""
    base = variant == "base"
    if name == "sibling_changed_source":
        marker = "SOURCE_CHANGED" if base else "DEST_CHANGED"
        return {
            MANIFEST: _manifest("seed_changed"),
            "src/lib.rs": _marker_lib(marker),
            "expect.txt": marker + "\n",
        }
    if name == "manifest_dir_data":
        data = "DATA_SRC" if base else "DATA_DST"
        return {
            MANIFEST: _manifest("seed_manifest"),
            "src/lib.rs": MANIFEST_LIB,
            "data.txt": data + "\n",
        }
    if name == "build_script_output":
        value = "BUILD_SRC" if base else "BUILD_DST"
        return {
            MANIFEST: _manifest("seed_buildrs", build_script=True),
            "build.rs": _build_rs(value),
            "src/lib.rs": BUILD_LIB,
            "expect.txt": value + "\n",
        }
    if name == "backdated_sources":
        marker = "SOURCE_BACKDATED" if base else "DEST_BACKDATED"
        return {
            MANIFEST: _manifest("seed_backdated"),
            "src/lib.rs": _marker_lib(marker),
            "expect.txt": marker + "\n",
        }
    raise SeedCasesError(f"unknown seed case {name!r}")


def _write_files(root: Path, files: Dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _scrub_git_env(env: Dict[str, str]) -> Dict[str, str]:
    """Remove inherited repository routing, injected config, and hook paths."""
    for key in GIT_ROUTING_ENV:
        env.pop(key, None)
    for key in list(env):
        if key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            env.pop(key, None)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def _git_env() -> Dict[str, str]:
    env = _scrub_git_env(os.environ.copy())
    env.update(
        {
            "GIT_AUTHOR_NAME": "Ferun Seed Cases",
            "GIT_AUTHOR_EMAIL": "seed-cases@ferun.invalid",
            "GIT_COMMITTER_NAME": "Ferun Seed Cases",
            "GIT_COMMITTER_EMAIL": "seed-cases@ferun.invalid",
        }
    )
    return env


def _git(cwd: Path, *args: str) -> None:
    completed = subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=str(cwd),
        env=_git_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if completed.returncode != 0:
        raise SeedCasesError(
            f"git {' '.join(args)} failed in {cwd}: "
            f"{(completed.stderr or completed.stdout).strip()[:1000]}"
        )


def _cargo_env(cargo_home: Path) -> Dict[str, str]:
    env = _scrub_git_env(os.environ.copy())
    for key in SCRUB_ENV:
        env.pop(key, None)
    cargo_home.mkdir(parents=True, exist_ok=True)
    env.update(
        {
            "CARGO_HOME": str(cargo_home),
            "CARGO_NET_OFFLINE": "true",
            "CARGO_INCREMENTAL": "0",
            "CARGO_TERM_COLOR": "never",
            "CARGO_TERM_PROGRESS_WHEN": "never",
            "CARGO_NET_RETRY": "0",
            "NO_COLOR": "1",
            "RUST_BACKTRACE": "1",
            "RUSTUP_AUTO_INSTALL": "0",
        }
    )
    return env


def _backdate_tree(root: Path) -> int:
    old_ns = time.time_ns() - BACKDATE_NS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in (".git", "target")]
        for name in filenames:
            if name == ".git":
                continue
            os.utime(Path(dirpath) / name, ns=(old_ns, old_ns))
    return old_ns


def _is_reparse_point(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(flag and attributes & flag)


def _plain_directory_state(path: Path, label: str, root: Path) -> Dict[str, int]:
    """Require an ordinary, non-linked directory contained by ``root``."""
    try:
        info = os.lstat(path)
    except OSError as err:
        raise SeedCasesError(f"{label} is unreadable: {err}") from err
    if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
        raise SeedCasesError(f"{label} is a symlink or reparse point: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise SeedCasesError(f"{label} is not an ordinary directory: {path}")
    try:
        resolved = path.resolve(strict=True)
    except OSError as err:
        raise SeedCasesError(f"{label} does not resolve: {err}") from err
    if resolved != path:
        raise SeedCasesError(f"{label} is not a canonical path: {path}")
    if not resolved.is_relative_to(root):
        raise SeedCasesError(f"{label} escapes fixture root {root}: {resolved}")
    return {"dev": int(info.st_dev), "ino": int(info.st_ino)}


class _FixtureDirectory:
    """An existing fixture directory whose native identity stays open."""

    def __init__(self, path: Path, fd: int):
        self.path = path
        self.fd = fd

    def check(self) -> None:
        info = os.fstat(self.fd)
        if _plain_directory_state(self.path, "fixture directory", self.path) != {
            "dev": info.st_dev,
            "ino": info.st_ino,
        }:
            raise SeedCasesError(f"fixture directory was replaced: {self.path}")

    def write(self, name: str, text: str) -> None:
        self.check()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=self.fd)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            entry = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if (
                not stat.S_ISREG(info.st_mode)
                or _is_reparse_point(info)
                or info.st_nlink != 1
                or entry.st_nlink != 1
                or not os.path.samestat(info, entry)
            ):
                raise SeedCasesError(f"unsafe fixture output: {self.path / name}")
            handle.write(text)


@contextmanager
def _open_fixture_directory(path: Path) -> Iterator[_FixtureDirectory]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = _FixtureDirectory(path, fd)
        directory.check()
        yield directory
    finally:
        os.close(fd)


def _exact_child(directory: Path, name: str, label: str) -> Path:
    """Return the exact-case child entry; reject spelling aliases."""
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name == name:
                return Path(entry.path)
    raise SeedCasesError(f"{label} is missing its exact '{name}' entry")


def _git_link_state(
    parent: Path, name: str, expected: Path, prefix: bytes = b""
) -> Dict[str, Any]:
    label = f"worktree .git binding ({parent / name})"
    path = _exact_child(parent, name, label)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or _is_reparse_point(info) or info.st_nlink != 1:
                raise SeedCasesError(f"{label} is not an independent regular file")
            payload = handle.read(4097)
    except OSError as err:
        raise SeedCasesError(f"{label} is unreadable: {err}") from err
    target = payload[len(prefix) :].rstrip(b"\r\n")
    if len(payload) > 4096 or not payload.startswith(prefix) or not target:
        raise SeedCasesError(f"{label} has an unexpected format")
    link = parent / os.fsdecode(target)
    if link.resolve(strict=True) != expected:
        raise SeedCasesError(f"{label} does not point to {expected}")
    return {
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "sha256": sha256_bytes(payload),
    }


def _git_binding_state(destination: Path, repo: Path, case_root: Path) -> Dict[str, Any]:
    common = repo / ".git"
    worktrees = common / "worktrees"
    admin = worktrees / destination.name
    return {
        "common": _plain_directory_state(common, "worktree .git common directory", case_root),
        "worktrees": _plain_directory_state(worktrees, "worktree .git worktrees directory", case_root),
        "admin": _plain_directory_state(admin, "worktree .git admin directory", case_root),
        "gitdir": str(admin),
        "pointer": _git_link_state(destination, ".git", admin, b"gitdir: "),
        "back_reference": _git_link_state(admin, "gitdir", destination / ".git"),
        "common_reference": _git_link_state(admin, "commondir", common),
    }


def _worktree_state(fixture: Dict[str, Any]) -> Dict[str, Any]:
    destination = fixture["destination"]
    repo = fixture["repo"]
    case_root = fixture["case_root"]
    return {
        "destination": _plain_directory_state(
            destination, "destination worktree", case_root
        ),
        "git": _git_binding_state(destination, repo, case_root),
    }


def _target_tree_state(destination: Path) -> Dict[str, Any]:
    target = destination / "target"
    if not target.exists() and not target.is_symlink():
        return {"exists": False}
    target = _exact_child(destination, "target", "destination worktree")
    if target.name != "target" or target.parent != destination:
        raise SeedCasesError(f"target is not the expected direct child: {target}")
    info = os.lstat(target)
    if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
        raise SeedCasesError("destination target is a symlink or reparse point")
    if not stat.S_ISDIR(info.st_mode):
        raise SeedCasesError("destination target is not an ordinary directory")
    try:
        resolved = target.resolve(strict=True)
    except OSError as err:
        raise SeedCasesError(f"destination target does not resolve: {err}") from err
    if resolved != target or not resolved.is_relative_to(destination):
        raise SeedCasesError("destination target is redirected outside the worktree")
    return {
        "exists": True,
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "files": _scan_independent_files(target, "destination target"),
    }


def _scan_independent_files(root: Path, label: str) -> int:
    def unreadable(err: OSError) -> None:
        raise SeedCasesError(f"{label} is unreadable: {err}") from err

    files = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):
        current = Path(dirpath)
        for name in list(dirnames):
            child = current / name
            child_info = os.lstat(child)
            if (
                stat.S_ISLNK(child_info.st_mode)
                or _is_reparse_point(child_info)
                or not stat.S_ISDIR(child_info.st_mode)
            ):
                raise SeedCasesError(
                    f"{label} contains a linked or special directory: {child}"
                )
        for name in filenames:
            child = current / name
            child_info = os.lstat(child)
            if (
                stat.S_ISLNK(child_info.st_mode)
                or _is_reparse_point(child_info)
                or not stat.S_ISREG(child_info.st_mode)
            ):
                raise SeedCasesError(
                    f"{label} contains a linked or special file: {child}"
                )
            if child_info.st_nlink != 1:
                raise SeedCasesError(f"{label} contains a hardlinked file: {child}")
            files += 1
    return files


def _snapshot_destination_inputs(destination: Path) -> Dict[str, Any]:
    """Snapshot bytes, exact mtimes, and identities of non-target inputs."""
    files: Dict[str, dict] = {}
    directories: List[str] = []
    git_binding = destination / ".git"
    for dirpath, dirnames, filenames in os.walk(
        destination, topdown=True, followlinks=False
    ):
        current = Path(dirpath)
        relative = current.relative_to(destination)
        kept: List[str] = []
        for name in dirnames:
            if relative == Path(".") and name in (".git", "target"):
                continue
            child = current / name
            info = os.lstat(child)
            if (
                stat.S_ISLNK(info.st_mode)
                or _is_reparse_point(info)
                or not stat.S_ISDIR(info.st_mode)
            ):
                raise SeedCasesError(
                    f"destination input contains a linked or special directory: {child}"
                )
            directories.append(str(relative / name))
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            child = current / name
            if child == git_binding:
                continue
            info = os.lstat(child)
            if (
                stat.S_ISLNK(info.st_mode)
                or _is_reparse_point(info)
                or not stat.S_ISREG(info.st_mode)
            ):
                raise SeedCasesError(
                    f"destination input contains a linked or special file: {child}"
                )
            files[str(relative / name)] = {
                "sha256": sha256_file(child),
                "size": int(info.st_size),
                "mtime_ns": int(info.st_mtime_ns),
                "dev": int(info.st_dev),
                "ino": int(info.st_ino),
            }
    return {"files": files, "directories": sorted(directories)}


def _compare_destination_inputs(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    issues: List[str] = []
    if before["directories"] != after["directories"]:
        issues.append(
            "destination input directory set changed: "
            f"{before['directories']} -> {after['directories']}"
        )
    before_files = before["files"]
    after_files = after["files"]
    changed: List[str] = []
    for relative in sorted(set(before_files) | set(after_files)):
        if relative not in before_files:
            changed.append(f"{relative} (added)")
        elif relative not in after_files:
            changed.append(f"{relative} (removed)")
        elif before_files[relative] != after_files[relative]:
            changed.append(relative)
    if changed:
        issues.append("destination input bytes/mtimes/identity changed: " + ", ".join(changed))
    return issues


class _Cargo:
    def __init__(self, command: str, home: _FixtureDirectory, env: Dict[str, str], timeout_s: float):
        self.command = command
        self.home = home
        self.env = env
        self.timeout_s = timeout_s

    def check_config(self, worktree: Path) -> None:
        self.home.check()
        # Deliberately refuse config files entirely for generated fixtures;
        # cherry-picking routing keys could miss includes, [env], or wrappers.
        directories = [*(path / ".cargo" for path in (worktree, *worktree.parents)), self.home.path]
        for directory in directories:
            for name in ("config", "config.toml"):
                path = directory / name
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise SeedCasesError(f"Cargo config is not allowed in a seed fixture: {path}")
        _scan_independent_files(self.home.path, "fixture Cargo home")

    def build_env(self, worktree: Path) -> Dict[str, str]:
        self.check_config(worktree)
        target = worktree / "target"
        if target.exists() or target.is_symlink():
            _plain_directory_state(target, "Cargo target/build directory", worktree)
        # Pin both routes for even the metadata probe. The candidate still gets
        # ordinary default routing; these values equal the unconfigured defaults.
        env = dict(self.env, CARGO_TARGET_DIR=str(target), CARGO_BUILD_BUILD_DIR=str(target))
        completed = subprocess.run(
            [self.command, "metadata", "--no-deps", "--format-version=1"],
            cwd=worktree,
            env=env,
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
        )
        if completed.returncode != 0:
            raise SeedCasesError(f"Cargo output route probe failed: {completed.stderr.strip()[:1000]}")
        metadata = json.loads(completed.stdout)
        for key, expected in (
            ("workspace_root", worktree),
            ("target_directory", target),
            ("build_directory", target),
        ):
            if metadata.get(key) != str(expected):
                raise SeedCasesError(f"Cargo {key} is {metadata.get(key)!r}, expected {expected}")
        return env


def _make_fixture(case_root: Path, name: str, cargo: _Cargo) -> Dict[str, Any]:
    """Create a package repository with two sibling Git worktrees."""
    spec = _CASE_SPECS[name]
    repo = case_root / "repo"
    repo.mkdir(parents=True)
    _write_files(repo, _case_files(name, "base"))
    _write_files(repo, SUPPORT_FILES)

    completed = subprocess.run(
        [cargo.command, "generate-lockfile"],
        cwd=str(repo),
        env=cargo.build_env(repo),
        capture_output=True,
        text=True,
        timeout=cargo.timeout_s,
    )
    if completed.returncode != 0:
        raise SeedCasesError(
            "cargo generate-lockfile failed: "
            f"{(completed.stderr or completed.stdout).strip()[:1000]}"
        )

    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "feat(seed-cases): disposable base")
    source = case_root / "src"
    destination = case_root / "dst"
    _git(repo, "worktree", "add", "-q", str(source), "-b", "seed-source")
    _git(repo, "worktree", "add", "-q", str(destination), "-b", "seed-destination")

    _write_files(destination, _case_files(name, "dest"))
    _write_files(destination, SUPPORT_FILES)
    backdated_ns = _backdate_tree(destination) if spec["backdated"] else None
    _plain_directory_state(repo, "fixture repository", case_root)
    _plain_directory_state(source, "source worktree", case_root)
    _plain_directory_state(destination, "destination worktree", case_root)
    source_file = destination / spec["source_file"]
    try:
        destination_source_mtime_ns: Optional[int] = source_file.stat().st_mtime_ns
    except OSError:
        destination_source_mtime_ns = None
    return {
        "repo": repo,
        "source": source,
        "destination": destination,
        "case_root": case_root,
        "source_target": source / "target",
        "destination_target": destination / "target",
        "backdated_ns": backdated_ns,
        "summary": {
            "package": spec["package"],
            "description": spec["description"],
            "source_worktree": "src",
            "destination_worktree": "dst",
            "expected_marker": spec["expected_marker"],
            "backdated": spec["backdated"],
            "destination_source_mtime_ns": destination_source_mtime_ns,
        },
    }


# --------------------------------------------------------------------------
# Process execution and strict Cargo JSON parsing
# --------------------------------------------------------------------------


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _run_process(
    argv: Sequence[str],
    cwd: Path,
    env: Dict[str, str],
    logs: _FixtureDirectory,
    stdout_path: Path,
    stderr_path: Path,
    *,
    timeout_s: float,
) -> Dict[str, Any]:
    logs.check()
    timed_out = False
    error: Optional[str] = None
    try:
        completed = subprocess.run(
            [str(part) for part in argv],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        exit_code: Optional[int] = completed.returncode
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
    except subprocess.TimeoutExpired as err:
        timed_out = True
        exit_code = None
        stdout = _text(err.stdout)
        stderr = _text(err.stderr) + f"\ntimed out after {timeout_s}s"
        error = f"process timed out after {timeout_s}s"
    except OSError as err:
        timed_out = False
        exit_code = None
        stdout = ""
        stderr = str(err)
        error = f"cannot execute {argv[0]!r}: {err}"
    logs.write(stdout_path.name, stdout)
    logs.write(stderr_path.name, stderr)
    return {
        "argv": [str(part) for part in argv],
        "cwd": str(cwd),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "error": error,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "stdout": stdout,
        "stderr": stderr,
    }


def _parse_cargo_stream(stdout: str) -> Dict[str, Any]:
    """Parse strict Cargo JSON, then keep the post-build test harness text."""
    messages: List[dict] = []
    trailing: List[str] = []
    json_errors: List[str] = []
    finished: Optional[dict] = None
    seen_finished = False
    for index, line in enumerate(stdout.splitlines()):
        if seen_finished:
            trailing.append(line)
            continue
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as err:
            json_errors.append(f"stdout line {index + 1} is not JSON: {err}")
            continue
        if not isinstance(message, dict):
            json_errors.append(f"stdout line {index + 1} is not a JSON object")
            continue
        messages.append(message)
        if message.get("reason") == "build-finished":
            finished = message
            seen_finished = True

    units: List[dict] = []
    build_scripts: List[dict] = []
    errors: List[str] = []
    for message in messages:
        reason = message.get("reason")
        if reason == "compiler-artifact":
            target = message.get("target") or {}
            units.append(
                {
                    "package_id": message.get("package_id"),
                    "manifest_path": message.get("manifest_path"),
                    "name": target.get("name"),
                    "kind": target.get("kind"),
                    "crate_types": target.get("crate_types"),
                    "profile_test": (message.get("profile") or {}).get("test"),
                    "fresh": message.get("fresh"),
                    "filenames": message.get("filenames") or [],
                    "executable": message.get("executable"),
                }
            )
        elif reason == "build-script-executed":
            build_scripts.append(
                {
                    "package_id": message.get("package_id"),
                    "out_dir": message.get("out_dir"),
                }
            )
        elif reason == "compiler-message":
            level = (message.get("message") or {}).get("level")
            if level == "error":
                rendered = (message.get("message") or {}).get("rendered")
                errors.append(str(rendered or message.get("message")))

    return {
        "units": units,
        "build_scripts": build_scripts,
        "errors": errors,
        "json_errors": json_errors,
        "finished": finished,
        "trailing": trailing,
    }


def _parse_test_output(trailing: Sequence[str]) -> Dict[str, Any]:
    text = "\n".join(trailing)
    passed = failed = ignored = 0
    suites = 0
    failed_suites = 0
    for match in TEST_RESULT_RE.finditer(text):
        suites += 1
        passed += int(match.group(2))
        failed += int(match.group(3))
        ignored += int(match.group(4))
        if match.group(1) != "ok":
            failed_suites += 1
    markers: Dict[str, str] = {}
    for line in trailing:
        match = MARKER_RE.match(line.strip())
        if match:
            markers[match.group(1)] = match.group(2)
    return {
        "suites": suites,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "failed_suites": failed_suites,
        "markers": markers,
        "ok": suites > 0
        and failed_suites == 0
        and failed == 0
        and passed >= 1
        and "FAILED" not in text
        and "panicked at" not in text,
        "output_tail": text[-4000:],
    }


def _cargo_test(
    worktree: Path,
    cargo: _Cargo,
    logs: _FixtureDirectory,
    phase: str,
) -> Dict[str, Any]:
    argv = [cargo.command, "test", "--lib", "--message-format=json", "--", "--nocapture"]
    raw = _run_process(
        argv,
        worktree,
        cargo.build_env(worktree),
        logs,
        logs.path / f"{phase}.jsonl",
        logs.path / f"{phase}.stderr",
        timeout_s=cargo.timeout_s,
    )
    parsed = _parse_cargo_stream(raw["stdout"])
    parsed.update(
        {
            "argv": raw["argv"],
            "cwd": raw["cwd"],
            "exit_code": raw["exit_code"],
            "timed_out": raw["timed_out"],
            "error": raw["error"],
            "stdout_path": raw["stdout_path"],
            "stderr_path": raw["stderr_path"],
            "stderr_tail": raw["stderr"][-4000:],
            "test": _parse_test_output(parsed["trailing"]),
        }
    )
    return parsed


def _evidence(run: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "argv": run.get("argv"),
        "cwd": run.get("cwd"),
        "exit_code": run.get("exit_code"),
        "timed_out": run.get("timed_out"),
        "error": run.get("error"),
        "stdout_path": run.get("stdout_path"),
        "stderr_path": run.get("stderr_path"),
        "stderr_tail": run.get("stderr_tail"),
        "units": run.get("units") or [],
        "build_scripts": run.get("build_scripts") or [],
        "errors": run.get("errors") or [],
        "json_errors": run.get("json_errors") or [],
        "finished": run.get("finished"),
        "test": run.get("test") or {},
        "required_units": run.get("required_units") or [],
    }


# --------------------------------------------------------------------------
# Candidate invocation, seed evidence, and oracle checks
# --------------------------------------------------------------------------


def _candidate_part(value: Union[str, os.PathLike]) -> str:
    text = os.fspath(value)
    path = Path(text)
    looks_like_path = path.exists() or os.sep in text or (
        os.altsep is not None and os.altsep in text
    )
    if looks_like_path:
        try:
            return str(path.resolve())
        except OSError:
            return text
    return text


def _normalize_candidate(candidate: Union[str, os.PathLike, Sequence[str]]) -> List[str]:
    if isinstance(candidate, (str, os.PathLike)):
        argv = [candidate]
    elif isinstance(candidate, Sequence):
        argv = list(candidate)
    else:
        raise TypeError("candidate must be a path or an injected argv sequence")
    if not argv or not os.fspath(argv[0]):
        raise ValueError("candidate command is empty")
    return [_candidate_part(part) for part in argv]


def _candidate_problem(argv: Sequence[str]) -> Optional[str]:
    first = argv[0]
    path = Path(first)
    looks_like_path = path.exists() or os.sep in first or (os.altsep and os.altsep in first)
    if looks_like_path:
        if not path.exists():
            return f"candidate does not exist: {first}"
        if not path.is_file():
            return f"candidate is not a file: {first}"
        if not os.access(path, os.X_OK):
            return f"candidate is not executable: {first}"
        return None
    if shutil.which(first) is None:
        return f"candidate does not exist on PATH: {first}"
    return None


def _invoke_candidate(
    candidate: Sequence[str],
    destination: Path,
    case_root: Path,
    env: Dict[str, str],
    logs: _FixtureDirectory,
    timeout_s: float,
) -> Dict[str, Any]:
    argv = [*candidate, "seed", str(destination)]
    raw = _run_process(
        argv,
        case_root,
        env,
        logs,
        logs.path / "seed.stdout",
        logs.path / "seed.stderr",
        timeout_s=timeout_s,
    )
    return {
        "argv": raw["argv"],
        "cwd": raw["cwd"],
        "exit_code": raw["exit_code"],
        "timed_out": raw["timed_out"],
        "error": raw["error"],
        "stdout_path": raw["stdout_path"],
        "stderr_path": raw["stderr_path"],
        "stdout_tail": raw["stdout"][-4000:],
        "stderr_tail": raw["stderr"][-4000:],
    }


def _donor_artifacts(
    source_target: Path,
    source_build: Dict[str, Any],
) -> List[dict]:
    """Collect concrete build outputs that a real seed would carry over."""
    donor: List[dict] = []
    seen = set()
    source_root = source_target.resolve()
    for unit in source_build.get("units") or []:
        for raw in unit.get("filenames") or []:
            path = Path(str(raw))
            try:
                relative = path.resolve().relative_to(source_root)
            except (OSError, ValueError):
                continue
            key = str(relative)
            if key in seen:
                continue
            seen.add(key)
            try:
                info = path.stat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            donor.append(
                {
                    "path": key,
                    "size": info.st_size,
                    "sha256": sha256_file(path),
                    "dev": int(info.st_dev),
                    "ino": int(info.st_ino),
                    "nlink": int(info.st_nlink),
                    "source_path": str(path),
                    "unit": unit.get("name"),
                    "kind": unit.get("kind"),
                }
            )
    return donor


def _seed_evidence(donor: Sequence[dict], destination_target: Path) -> Dict[str, Any]:
    matched: List[dict] = []
    missing: List[dict] = []
    rejected: List[dict] = []
    for item in donor:
        path = destination_target / item["path"]
        try:
            info = os.lstat(path)
        except OSError:
            missing.append({"path": item["path"], "reason": "missing"})
            continue
        if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
            rejected.append(
                {"path": item["path"], "reason": "symlink/reparse destination artifact"}
            )
            continue
        if not stat.S_ISREG(info.st_mode):
            rejected.append(
                {"path": item["path"], "reason": "destination artifact is not a regular file"}
            )
            continue
        if info.st_nlink != 1:
            rejected.append(
                {
                    "path": item["path"],
                    "reason": f"destination artifact is hardlinked (nlink={info.st_nlink})",
                }
            )
            continue
        if (int(info.st_dev), int(info.st_ino)) == (item["dev"], item["ino"]):
            rejected.append(
                {
                    "path": item["path"],
                    "reason": "destination artifact has the donor's native file identity",
                }
            )
            continue
        try:
            same_file = os.path.samefile(item.get("source_path", ""), path)
        except OSError:
            same_file = False
        if same_file:
            rejected.append(
                {
                    "path": item["path"],
                    "reason": "destination artifact is the same native file as the donor",
                }
            )
            continue
        if info.st_size != item["size"]:
            missing.append(
                {
                    "path": item["path"],
                    "reason": f"size {info.st_size} != donor {item['size']}",
                }
            )
            continue
        try:
            digest = sha256_file(path)
        except OSError as err:
            missing.append({"path": item["path"], "reason": f"unreadable: {err}"})
            continue
        if digest != item["sha256"]:
            missing.append(
                {
                    "path": item["path"],
                    "reason": f"sha256 {digest} != donor {item['sha256']}",
                }
            )
            continue
        matched.append(
            {
                "path": item["path"],
                "sha256": digest,
                "size": info.st_size,
                "dev": int(info.st_dev),
                "ino": int(info.st_ino),
                "nlink": int(info.st_nlink),
                "unit": item.get("unit"),
                "kind": item.get("kind"),
                "mtime_ns": info.st_mtime_ns,
            }
        )
    return {
        "donor_count": len(donor),
        "matched": matched,
        "missing": missing,
        "rejected": rejected,
        "observed": bool(matched),
    }


def _unit_matches(
    unit: dict,
    worktree: Path,
    kind: str,
    package: Optional[str],
) -> bool:
    manifest = unit.get("manifest_path")
    if not manifest:
        return False
    try:
        if not Path(str(manifest)).resolve().is_relative_to(worktree.resolve()):
            return False
    except (OSError, ValueError):
        return False
    kinds = unit.get("kind") or []
    if kind not in kinds:
        return False
    if package is not None and unit.get("name") != package:
        return False
    return True


def _unit_record(unit: dict, expected_fresh: bool, label: str) -> dict:
    return {
        "label": label,
        "name": unit.get("name"),
        "kind": unit.get("kind"),
        "fresh": unit.get("fresh"),
        "expected_fresh": expected_fresh,
        "package_id": unit.get("package_id"),
        "manifest_path": unit.get("manifest_path"),
        "profile_test": unit.get("profile_test"),
        "executable": unit.get("executable"),
    }


def _evaluate_phase(
    case: Dict[str, Any],
    phase: str,
    run: Dict[str, Any],
    worktree: Path,
    spec: Dict[str, Any],
    expected_fresh: bool,
) -> None:
    issues: List[str] = case["issues"]
    prefix = f"{phase}: "
    if run.get("error"):
        issues.append(prefix + str(run["error"]))
    if run.get("timed_out"):
        issues.append(prefix + "Cargo timed out")
    if run.get("exit_code") != 0:
        issues.append(prefix + f"Cargo exited {run.get('exit_code')!r}")
    if run.get("json_errors"):
        issues.extend(prefix + str(item) for item in run["json_errors"])
    if run.get("errors"):
        issues.extend(prefix + f"Cargo error: {item}" for item in run["errors"])
    finished = run.get("finished") or {}
    if finished.get("success") is not True:
        issues.append(prefix + "Cargo did not report build-finished success")

    required: List[dict] = []
    checks = [("lib", "lib", spec["package"])]
    if spec["requires_build_script"]:
        checks.append(("build-script", "custom-build", None))
    for label, kind, package in checks:
        matches = [
            unit
            for unit in (run.get("units") or [])
            if _unit_matches(unit, worktree, kind, package)
        ]
        if not matches:
            issues.append(
                prefix
                + f"missing required {label} unit ({kind}) for "
                + (package or "the package")
            )
            continue
        for unit in matches:
            record = _unit_record(unit, expected_fresh, label)
            required.append(record)
            fresh = unit.get("fresh")
            if type(fresh) is not bool:
                issues.append(
                    prefix
                    + f"{label} unit {unit.get('name')!r} has non-boolean "
                    + f"fresh {fresh!r}"
                )
            elif fresh is not expected_fresh:
                issues.append(
                    prefix
                    + f"{label} unit {unit.get('name')!r} fresh is {fresh}, "
                    + f"expected {expected_fresh}"
                )
    run["required_units"] = required

    test = run.get("test") or {}
    if test.get("ok") is not True:
        issues.append(
            prefix
            + "actual test run did not report a clean pass "
            + f"({test.get('suites')} suites, {test.get('passed')} passed, "
            + f"{test.get('failed')} failed)"
        )
    markers = test.get("markers") or {}
    expected_markers = _expected_markers(case["name"], worktree)
    for key, value in expected_markers.items():
        if markers.get(key) != value:
            issues.append(
                prefix
                + f"test marker {key}={markers.get(key)!r} != expected {value!r}"
            )


def _expected_markers(name: str, worktree: Path) -> Dict[str, str]:
    if name == "manifest_dir_data":
        return {
            "MANIFEST": str(worktree.resolve()),
            "DATA": "DATA_DST",
            "EXPECTED": "DATA_DST",
        }
    if name == "build_script_output":
        return {"BUILD": "BUILD_DST", "EXPECTED": "BUILD_DST"}
    marker = _CASE_SPECS[name]["expected_marker"]
    return {"CASE": marker, "EXPECTED": marker}


def _finish_case(case: Dict[str, Any], status: str, issue: Optional[str] = None) -> dict:
    if issue:
        case["issues"].append(issue)
    case["status"] = status
    return case


def _run_case(
    name: str,
    case_root: Path,
    candidate: Sequence[str],
    cargo: _Cargo,
    logs: _FixtureDirectory,
) -> Dict[str, Any]:
    spec = _CASE_SPECS[name]
    case: Dict[str, Any] = {
        "name": name,
        "description": spec["description"],
        "status": "failed",
        "issues": [],
        "fixture": {},
        "source": {},
        "candidate": {},
        "checked": {},
        "baseline": {},
        "evidence": {},
    }
    try:
        fixture = _make_fixture(case_root, name, cargo)
    except Exception as err:
        return _finish_case(case, "failed", f"fixture setup failed: {err}")

    case["fixture"].update(fixture["summary"])
    case["fixture"]["case_root"] = str(fixture["case_root"])
    target = fixture["destination_target"]
    case["fixture"]["destination_target_absent_before_seed"] = not (
        target.exists() or target.is_symlink()
    )
    case["fixture"]["backdated_ns"] = fixture["backdated_ns"]
    if not case["fixture"]["destination_target_absent_before_seed"]:
        return _finish_case(
            case, "failed", "destination target already existed before seeding"
        )
    try:
        before_worktree = _worktree_state(fixture)
    except SeedCasesError as err:
        return _finish_case(case, "failed", f"fixture worktree check failed: {err}")
    case["fixture"]["worktree_before"] = before_worktree

    source_build = _cargo_test(fixture["source"], cargo, logs, "source")
    case["source"] = _evidence(source_build)
    if (
        source_build.get("exit_code") != 0
        or source_build.get("timed_out")
        or source_build.get("json_errors")
        or source_build.get("errors")
        or (source_build.get("finished") or {}).get("success") is not True
    ):
        return _finish_case(
            case, "failed", "source worktree did not build a clean test target"
        )

    donor = _donor_artifacts(fixture["source_target"], source_build)
    case["candidate"]["donor_artifacts"] = [
        {"path": item["path"], "size": item["size"], "sha256": item["sha256"]}
        for item in donor
    ]
    if not donor:
        return _finish_case(
            case, "failed", "source build produced no concrete donor artifacts"
        )

    donor_mtime_ns: Optional[int] = None
    try:
        donor_mtime_ns = (
            fixture["source_target"] / donor[0]["path"]
        ).stat().st_mtime_ns
    except OSError:
        donor_mtime_ns = None
    destination_source_mtime_ns = case["fixture"].get(
        "destination_source_mtime_ns"
    )
    mtime_poison_established = (
        destination_source_mtime_ns is not None
        and donor_mtime_ns is not None
        and destination_source_mtime_ns < donor_mtime_ns
    )
    case["fixture"]["donor_artifact_mtime_ns"] = donor_mtime_ns
    case["fixture"]["mtime_poison_established"] = mtime_poison_established
    if not mtime_poison_established:
        case["issues"].append(
            "fixture invalid: destination source mtime is not older than "
            "the donor artifact mtime"
        )

    try:
        before_inputs = _snapshot_destination_inputs(fixture["destination"])
    except SeedCasesError as err:
        return _finish_case(case, "failed", f"fixture input check failed: {err}")
    case["fixture"]["inputs_before"] = before_inputs

    # The candidate's own I/O cannot be sandboxed here.  Verify the fixture
    # binding and inputs after it exits, and do not run Cargo on a redirected
    # or modified tree.  Real candidate runs are disposable and isolated.
    state_issues: List[str] = []
    # Keep the native admin inode alive across seed, even if its name is removed.
    with _open_fixture_directory(Path(before_worktree["git"]["gitdir"])) as admin:
        seed = _invoke_candidate(
            candidate, fixture["destination"], case_root, cargo.env, logs, cargo.timeout_s
        )
        case["candidate"].update(seed)
        try:
            admin.check()
            after_worktree = _worktree_state(fixture)
            case["fixture"]["worktree_after"] = after_worktree
            if after_worktree != before_worktree:
                state_issues.append(
                    "destination worktree or .git binding identity changed during seed"
                )
        except (SeedCasesError, OSError) as err:
            case["fixture"]["worktree_after"] = None
            state_issues.append(f"destination worktree/.git binding check failed: {err}")
    try:
        target_state = _target_tree_state(fixture["destination"])
        case["fixture"]["target_state"] = target_state
    except SeedCasesError as err:
        case["fixture"]["target_state"] = None
        state_issues.append(f"destination target check failed: {err}")
    input_issues: List[str] = []
    try:
        after_inputs = _snapshot_destination_inputs(fixture["destination"])
        case["fixture"]["inputs_after"] = after_inputs
        input_issues = _compare_destination_inputs(before_inputs, after_inputs)
        state_issues.extend(input_issues)
    except SeedCasesError as err:
        after_inputs = None
        case["fixture"]["inputs_after"] = None
        input_issues = [f"destination input check failed: {err}"]
        state_issues.extend(input_issues)
    case["fixture"]["inputs_untouched"] = not input_issues
    try:
        cargo.check_config(fixture["destination"])
    except (SeedCasesError, OSError) as err:
        state_issues.append(f"Cargo preflight failed: {err}")
    if state_issues:
        case["issues"].extend(state_issues)
        return _finish_case(case, "failed")

    evidence = _seed_evidence(donor, fixture["destination_target"])
    case["candidate"]["seed_evidence"] = evidence
    case["candidate"]["seed_observed"] = bool(evidence["observed"])

    source_file = fixture["destination"] / spec["source_file"]
    try:
        case["fixture"]["destination_source_mtime_after_seed_ns"] = (
            source_file.stat().st_mtime_ns
        )
    except OSError:
        case["fixture"]["destination_source_mtime_after_seed_ns"] = None
    if evidence["matched"]:
        matched_path = fixture["destination_target"] / evidence["matched"][0]["path"]
        try:
            case["fixture"]["destination_artifact_mtime_ns"] = (
                matched_path.stat().st_mtime_ns
            )
        except OSError:
            case["fixture"]["destination_artifact_mtime_ns"] = None

    if seed.get("timed_out"):
        return _finish_case(case, "blocked", "candidate timed out")
    if seed.get("error") and seed.get("exit_code") is None:
        return _finish_case(case, "blocked", f"candidate could not run: {seed['error']}")
    if seed.get("exit_code") != 0:
        return _finish_case(
            case,
            "blocked",
            f"candidate refused or failed with exit {seed.get('exit_code')}",
        )
    if not evidence["observed"]:
        rejected = evidence.get("rejected") or []
        detail = ""
        if rejected:
            detail = " (rejected " + "; ".join(
                f"{item['path']}: {item['reason']}" for item in rejected
            ) + ")"
        return _finish_case(
            case,
            "failed",
            "no observable seeded artifact from the source target; "
            "candidate stdout/report is not evidence" + detail,
        )

    checked = _cargo_test(fixture["destination"], cargo, logs, "checked")
    _evaluate_phase(case, "checked", checked, fixture["destination"], spec, False)
    case["checked"] = _evidence(checked)

    baseline = _cargo_test(fixture["destination"], cargo, logs, "baseline")
    _evaluate_phase(case, "baseline", baseline, fixture["destination"], spec, True)
    case["baseline"] = _evidence(baseline)

    case["evidence"] = {
        "source_json": source_build.get("stdout_path"),
        "seed_stdout": seed.get("stdout_path"),
        "seed_stderr": seed.get("stderr_path"),
        "checked_json": checked.get("stdout_path"),
        "baseline_json": baseline.get("stdout_path"),
    }
    case["status"] = "ok" if not case["issues"] else "failed"
    return case


# --------------------------------------------------------------------------
# Public interface
# --------------------------------------------------------------------------


def _select_cases(cases: Optional[Sequence[str]]) -> Tuple[str, ...]:
    if cases is None:
        return CASE_NAMES
    if isinstance(cases, str):
        cases = (cases,)
    selected = tuple(str(name) for name in cases)
    unknown = [name for name in selected if name not in CASE_NAMES]
    if unknown:
        raise ValueError(f"unknown seed case(s): {', '.join(unknown)}")
    if not selected:
        raise ValueError("at least one seed case must be selected")
    if len(set(selected)) != len(selected):
        raise ValueError("duplicate seed case in selection")
    return selected


def _overall_status(cases: Sequence[Dict[str, Any]]) -> str:
    statuses = [case.get("status") for case in cases]
    if not statuses:
        return "blocked"
    if "failed" in statuses:
        return "failed"
    if "blocked" in statuses:
        return "blocked"
    if "uncertain" in statuses:
        return "uncertain"
    return "ok" if all(status == "ok" for status in statuses) else "failed"


def run_seed_cases(
    candidate: Union[str, os.PathLike, Sequence[str]],
    *,
    work_root: Optional[os.PathLike] = None,
    cases: Optional[Sequence[str]] = None,
    cargo: str = "cargo",
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Run the poisoning cases against ``candidate seed <dest-worktree>``.

    ``candidate`` may be a binary path or an injected argv prefix (for example
    ``[sys.executable, "/tmp/reference-seed.py"]``).  ``work_root`` must be
    absent/empty; when omitted a fresh temporary directory is used.  The
    returned object is also written to ``<work_root>/seed-cases.json``. A
    refused summary write returns ``failed`` with no ``evidence_path``.

    ``status == "ok"`` requires every selected case to pass.  ``verified`` is
    true only when all four cases ran and passed; a subset run is useful for
    diagnostics but never claims full verification.
    """
    selected = _select_cases(cases)
    candidate_argv = _normalize_candidate(candidate)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise TypeError("timeout_s must be a number")
    if float(timeout_s) <= 0:
        raise ValueError("timeout_s must be positive")

    requested_root = (
        Path(work_root)
        if work_root is not None
        else Path(
            tempfile.mkdtemp(
                prefix="ferun-seed-cases-",
                dir=os.environ.get("TMPDIR") or tempfile.gettempdir(),
            )
        )
    )
    if requested_root.is_symlink():
        raise ValueError(f"seed-cases work root is a symlink: {requested_root}")
    root = requested_root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _open_fixture_directory(root) as output:
        if os.listdir(output.fd):
            raise ValueError(f"seed-cases work root is not empty: {root}")
        payload = _run_selected_cases(output, selected, candidate_argv, cargo, float(timeout_s))
        try:
            output.write("seed-cases.json", json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        except (SeedCasesError, OSError) as err:
            issue = f"cannot safely write seed-cases summary: {err}"
            payload["reason"] = "; ".join(filter(None, (payload["reason"], issue)))
            payload.update(status="failed", verified=False, evidence_path=None)
        return payload


def _run_selected_cases(
    output: _FixtureDirectory,
    selected: Sequence[str],
    candidate_argv: Sequence[str],
    cargo: str,
    timeout_s: float,
) -> Dict[str, Any]:
    root = output.path
    payload: Dict[str, Any] = {
        "schema": SEED_CASES_SCHEMA,
        "generated_at": utc_now_iso(),
        "generated_unix_ms": now_unix_ms(),
        "work_root": str(root),
        "candidate": {"argv": candidate_argv, "command": candidate_argv[0]},
        "requested_cases": list(selected),
        "all_cases_run": set(selected) == set(CASE_NAMES)
        and len(selected) == len(CASE_NAMES),
        "status": "blocked",
        "verified": False,
        "cases": [],
        "reason": None,
        "evidence_path": str(root / "seed-cases.json"),
    }

    problem = _candidate_problem(candidate_argv)
    if problem is not None:
        payload["reason"] = problem
        return payload

    cargo_path = shutil.which(cargo)
    if cargo_path is None:
        payload["reason"] = f"cargo does not exist on PATH: {cargo}"
        return payload

    cargo_home = root / "cargo-home"
    env = _cargo_env(cargo_home)
    with _open_fixture_directory(cargo_home) as home:
        runner = _Cargo(cargo_path, home, env, timeout_s)
        for name in selected:
            try:
                output.check()
                os.mkdir(name, 0o700, dir_fd=output.fd)
                case_root = root / name
                logs_path = case_root / "logs"
                logs_path.mkdir(mode=0o700)
                with _open_fixture_directory(logs_path) as logs:
                    case = _run_case(name, case_root, candidate_argv, runner, logs)
            except Exception as err:  # Fail closed: an oracle bug is never a pass.
                case = {
                    "name": name,
                    "description": _CASE_SPECS[name]["description"],
                    "status": "failed",
                    "issues": [f"oracle failed: {type(err).__name__}: {err}"],
                    "fixture": {},
                    "source": {},
                    "candidate": {},
                    "checked": {},
                    "baseline": {},
                    "evidence": {},
                }
            payload["cases"].append(case)

    payload["status"] = _overall_status(payload["cases"])
    payload["verified"] = bool(payload["status"] == "ok" and payload["all_cases_run"])
    if payload["status"] != "ok":
        payload["reason"] = "; ".join(
            f"{case['name']}: {issue}"
            for case in payload["cases"]
            for issue in (case.get("issues") or [])
        )[:8000]
    return payload
