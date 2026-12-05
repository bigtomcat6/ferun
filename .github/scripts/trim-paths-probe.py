#!/usr/bin/env python3
"""Throwaway Cargo trim-paths evidence probe for macOS Intel.

Usage:
    python3 .github/scripts/trim-paths-probe.py ripgrep
    python3 .github/scripts/trim-paths-probe.py leptos

The workflow supplies RUNNER_TEMP, a job-local CARGO_HOME, and
TRIM_PATHS_REPORT.  The script never modifies the project under test: it
creates linked worktrees at fixed absolute paths, writes only the build-dir
setting and, in the treatment arm, `[profile.dev] trim-paths = "all"` to
CARGO_HOME/config.toml, and builds each arm with a clean target directory.

Only the Python standard library is used.  This is a measurement probe, not a
test of Ferun; optional evidence sources (LLDB, dwarfdump, dSYM) are recorded
as unavailable instead of failing the run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import traceback
from collections import Counter, defaultdict
from pathlib import Path

SCHEMA = "ferun.trim-paths-probe/v1"
PROFILE_DIR = "debug"  # Cargo's dev profile writes to target/debug.
HASH_RE = re.compile(r"[0-9a-f]{8,64}")
HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{8,64}(?![0-9A-Za-z])")
BUILD_TIMEOUT = int(os.environ.get("TRIM_PATHS_BUILD_TIMEOUT", "3600"))
SMALL_TIMEOUT = int(os.environ.get("TRIM_PATHS_SMALL_TIMEOUT", "600"))
EVIDENCE_TIMEOUT = int(os.environ.get("TRIM_PATHS_EVIDENCE_TIMEOUT", "180"))
LLDB_TIMEOUT = int(os.environ.get("TRIM_PATHS_LLDB_TIMEOUT", "90"))

SAMPLES = {
    "ripgrep": {
        "url": "https://github.com/BurntSushi/ripgrep.git",
        "ref": "refs/tags/14.1.1",
        "tag": "14.1.1",
        "commit": "4649aa9700619f94cf9c66876e9549d83420e16c",
        "build": ["build", "-p", "ripgrep", "--locked"],
        "bin": "rg",
        "source_markers": ["crates/core/main.rs", "crates/searcher", "crates/ignore"],
        "kind": "binary",
    },
    "leptos": {
        "url": "https://github.com/leptos-rs/leptos.git",
        "ref": "refs/tags/v0.8.12",
        "tag": "v0.8.12",
        "commit": "7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d",
        "build": ["build", "-p", "leptos", "--locked"],
        "bin": None,
        "source_markers": ["leptos/src/lib.rs", "leptos/src", "leptos_macro/src/lib.rs"],
        "kind": "library",
    },
}

UNSET_ENV = {
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_PROFILE",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_UNSTABLE_BUILD_DIR_NEW_LAYOUT",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTDOC",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_BOOTSTRAP",
    "CARGO_PROFILE_DEV_TRIM_PATHS",
}

LIMITATIONS = [
    "Build output is measured as regular files under each target directory, excluding `incremental/`, `CACHEDIR.TAG`, and `.cargo-lock`.",
    "Logical bytes and hard-link-collapsed unique bytes are both reported; content multisets use one entry per (device, inode).",
    "The job-local registry may be reused between arms. Only target directories are cleaned, so this is cold build output, not a cold registry cache.",
    "Absolute job paths in this report are placeholders; exact paths remain in the retained logs.",
    "dSYM/DWARF/LLDB evidence is optional. A missing or denied tool is reported, not turned into a fake pass.",
    "The small stable-1.100.1 build is a config acceptance check, not the large sample's byte workload.",
]


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr, flush=True)


class ProbeError(RuntimeError):
    pass


def sha256_file(path: Path, limit: int | None = None) -> str:
    digest = hashlib.sha256()
    read = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if limit is not None:
                chunk = chunk[: max(0, limit - read)]
                read += len(chunk)
                digest.update(chunk)
                if read >= limit:
                    break
            else:
                digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_hash(text: str) -> bool:
    return bool(HASH_RE.fullmatch(text))


def split_hashed_stem(name: str) -> tuple[str, str] | None:
    """Split `foo-0123abcd` / `libfoo-0123abcd.rlib` into (stem, hash)."""
    stem = name
    for suffix in (".dSYM", ".rlib", ".rmeta", ".dylib", ".so", ".a", ".o", ".d"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    match = re.fullmatch(r"(.*)-([0-9a-f]{8,64})", stem)
    if not match:
        return None
    return match.group(1), match.group(2)


def canonical_pkg(name: str) -> str:
    # Cargo package names and rustc crate names differ by '-' vs '_'.  A
    # comparison label only needs to be stable inside this probe.
    return name.replace("-", "").replace("_", "").lower()


FEATURE_GATE_TOKENS = (
    "trim-paths` is unstable",
    "trim-paths is unstable",
    "remap-path-scope",
    "only accepted on the nightly compiler",
    "requires nightly",
    # Cargo 1.100.1 rejects the profile key at config-loading time with this
    # exact text (see logs/stable-build-trim.log in run 47536735293):
    #   error: config profile `dev` is not valid
    #   Caused by: feature `trim-paths` is required
    # Without the token the expected gate was reported as "other-error" and
    # aborted the whole probe after the build matrix had already succeeded.
    "feature `trim-paths` is required",
)


def classify_build_error(text: str) -> str:
    """Separate the expected stable trim-paths gate from unrelated failures."""
    lower = text.lower()
    if any(token in lower for token in FEATURE_GATE_TOKENS):
        return "feature-gate"
    return "other-error"


def looks_like_object_path(line: str) -> bool:
    """A Mach-O OSO string is an absolute path ending in `.o`, not any `.o`."""
    candidate = line.strip().strip('"').strip("'")
    return candidate.startswith("/") and candidate.endswith(".o")


def fmt_bytes(value: int | None) -> str:
    if value is None:
        return "n/a"
    mib = value / (1024 * 1024)
    return f"{value:,} B ({mib:.2f} MiB)"


def redact_text(text: str, replacements: list[tuple[str, str]]) -> str:
    for needle, label in replacements:
        if needle:
            text = text.replace(needle, label)
    return text


class Probe:
    def __init__(self, sample: str) -> None:
        self.sample = sample
        self.spec = SAMPLES[sample]
        self.status = "running"
        self.error: str | None = None
        self.started = time.time()
        self.data: dict = {
            "schema": SCHEMA,
            "sample": sample,
            "status": self.status,
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "pins": {
                "url": self.spec["url"],
                "ref": self.spec["ref"],
                "tag": self.spec["tag"],
                "commit": self.spec["commit"],
                "build": self.spec["build"],
            },
            "environment": {},
            "config": {},
            "worktrees": {},
            "arms": {},
            "comparisons": {},
            "stable": {},
            "limitations": list(LIMITATIONS),
            "artifacts": {},
            "steps": [],
        }

        runner_temp = os.environ.get("RUNNER_TEMP")
        cargo_home = os.environ.get("CARGO_HOME")
        report_dir = os.environ.get("TRIM_PATHS_REPORT")
        missing = [
            name
            for name, value in (
                ("RUNNER_TEMP", runner_temp),
                ("CARGO_HOME", cargo_home),
                ("TRIM_PATHS_REPORT", report_dir),
            )
            if not value
        ]
        if missing:
            raise ProbeError("missing required environment: " + ", ".join(missing))

        self.runner_temp = Path(runner_temp).resolve()
        self.cargo_home = Path(cargo_home).resolve()
        self.report_dir = Path(report_dir).resolve()
        self.scratch = (self.runner_temp / "trim-paths-probe" / sample).resolve()
        self.worktree_root = self.scratch / "worktrees"
        self.logs = self.report_dir / "logs"
        self.inventory_dir = self.report_dir / "inventory"

        # Refuse to rmtree anything outside RUNNER_TEMP.
        try:
            self.scratch.relative_to(self.runner_temp)
        except ValueError as exc:
            raise ProbeError(f"scratch path escaped RUNNER_TEMP: {self.scratch}") from exc

        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)
        self.inventory_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.report_dir.relative_to(self.scratch)
        except ValueError:
            pass
        else:
            raise ProbeError("TRIM_PATHS_REPORT must not be inside the disposable scratch directory")
        if self.scratch.exists():
            shutil.rmtree(self.scratch)
        self.worktree_root.mkdir(parents=True, exist_ok=True)
        self.cargo_home.mkdir(parents=True, exist_ok=True)

        self.replacements = sorted(
            [
                (str(self.scratch), "$TRIM_SCRATCH"),
                (str(self.runner_temp), "$RUNNER_TEMP"),
                (str(self.cargo_home), "$CARGO_HOME"),
                (str(self.report_dir), "$TRIM_PATHS_REPORT"),
                (str(Path.home()), "$HOME"),
                (str(Path.cwd()), "$PWD"),
            ],
            key=lambda item: len(item[0]),
            reverse=True,
        )
        self.full_inventories: dict[tuple[str, str], dict] = {}
        self._summary_written = False
        self.original_config: bytes | None = None
        config_path = self.cargo_home / "config.toml"
        alternate_config = self.cargo_home / "config"
        if alternate_config.exists():
            raise ProbeError(
                f"CARGO_HOME has an extensionless config file; refusing to guess Cargo precedence: {alternate_config}"
            )
        if config_path.exists():
            self.original_config = config_path.read_bytes()
        self.config_path = config_path
        self.data["config"] = {
            "original_present": self.original_config is not None,
            "original_sha256": sha256_bytes(self.original_config) if self.original_config else None,
        }
        self.env = self._build_env()
        self.data["environment"] = self._environment_data()
        self.data["paths"] = {
            "scratch": self.redact(str(self.scratch)),
            "worktrees": self.redact(str(self.worktree_root)),
            "cargo_home": self.redact(str(self.cargo_home)),
            "report": self.redact(str(self.report_dir)),
            "target_layout": "detected from the target tree; not assumed",
        }
        self.write_reports()

    # ------------------------------------------------------------------ env
    def redact(self, text: str) -> str:
        return redact_text(text, self.replacements)

    def redact_obj(self, value):
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, list):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, dict):
            return {self.redact(str(key)): self.redact_obj(item) for key, item in value.items()}
        return value

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in list(env):
            if key in UNSET_ENV or key.startswith("CARGO_PROFILE_"):
                env.pop(key, None)
        env["CARGO_HOME"] = str(self.cargo_home)
        env["CARGO_TERM_COLOR"] = "never"
        env["CARGO_NET_RETRY"] = env.get("CARGO_NET_RETRY", "2")
        env["GIT_TERMINAL_PROMPT"] = "0"
        return env

    def _environment_data(self) -> dict:
        uname = platform.uname()
        return {
            "platform": sys.platform,
            "machine": uname.machine,
            "release": uname.release,
            "python": sys.version.split()[0],
            "ci": bool(os.environ.get("CI")),
            "cwd": self.redact(str(Path.cwd())),
            "sw_vers": self._capture_text(["sw_vers"], timeout=30).get("stdout", "").strip(),
            "uname": {
                "system": uname.system,
                "release": uname.release,
                "machine": uname.machine,
            },
        }

    # -------------------------------------------------------------- process
    def _log_path(self, name: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name)
        return self.logs / safe

    def _write_command_header(self, handle, cmd: list[str], cwd: Path | None) -> None:
        handle.write("$ " + " ".join(shlex.quote(part) for part in cmd) + "\n")
        if cwd is not None:
            handle.write(f"# cwd: {cwd}\n")
        handle.flush()

    def run_logged(
        self,
        cmd: list[str],
        *,
        cwd: Path | None,
        log_name: str,
        timeout: int,
        check: bool = False,
    ) -> dict:
        log_path = self._log_path(log_name)
        started = time.time()
        record = {
            "argv": [self.redact(part) for part in cmd],
            "cwd": self.redact(str(cwd)) if cwd else None,
            "log": str(log_path.relative_to(self.report_dir)),
            "exit_code": None,
            "duration_s": None,
            "timed_out": False,
        }
        try:
            with log_path.open("w", encoding="utf-8", errors="replace") as handle:
                self._write_command_header(handle, cmd, cwd)
                completed = subprocess.run(
                    cmd,
                    cwd=str(cwd) if cwd else None,
                    env=self.env,
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    timeout=timeout,
                )
            record["exit_code"] = completed.returncode
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            record["exit_code"] = 124
            with log_path.open("a", encoding="utf-8", errors="replace") as handle:
                handle.write(f"\n[probe] command timed out after {timeout}s\n")
        except OSError as exc:
            record["exit_code"] = 127
            with log_path.open("a", encoding="utf-8", errors="replace") as handle:
                handle.write(f"\n[probe] command failed to start: {exc}\n")
        finally:
            record["duration_s"] = round(time.time() - started, 3)
        if check and record["exit_code"] != 0:
            raise ProbeError(
                f"command failed ({record['exit_code']}): {' '.join(cmd)}; see {record['log']}"
            )
        return record

    def _capture_bytes(self, cmd: list[str], *, cwd: Path | None = None, timeout: int = 60) -> dict:
        started = time.time()
        try:
            completed = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=self.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
            return {
                "argv": [self.redact(part) for part in cmd],
                "exit_code": completed.returncode,
                "stdout_bytes": completed.stdout,
                "stderr_bytes": completed.stderr,
                "duration_s": round(time.time() - started, 3),
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "argv": [self.redact(part) for part in cmd],
                "exit_code": 127,
                "stdout_bytes": b"",
                "stderr_bytes": str(exc).encode("utf-8", "replace"),
                "duration_s": round(time.time() - started, 3),
            }

    def _capture_text(self, cmd: list[str], *, cwd: Path | None = None, timeout: int = 60) -> dict:
        result = self._capture_bytes(cmd, cwd=cwd, timeout=timeout)
        return {
            "argv": result["argv"],
            "exit_code": result["exit_code"],
            "stdout": result["stdout_bytes"].decode("utf-8", "replace"),
            "stderr": result["stderr_bytes"].decode("utf-8", "replace"),
            "duration_s": result["duration_s"],
        }

    def step(self, name: str, **fields) -> None:
        entry = {"name": name, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        entry.update(fields)
        self.data["steps"].append(entry)
        if fields.get("status") == "failed":
            eprint(f"[probe] {name}: failed {fields.get('detail', '')}")
        else:
            eprint(f"[probe] {name}")

    # --------------------------------------------------------------- config
    def config_text(self, trim_paths: bool) -> str:
        text = '[build]\nbuild-dir = "{workspace-root}/target"\n'
        if trim_paths:
            text += '\n[profile.dev]\ntrim-paths = "all"\n'
        return text

    def write_config(self, trim_paths: bool) -> dict:
        text = self.config_text(trim_paths)
        self.config_path.write_text(text, encoding="utf-8")
        record = {
            "trim_paths": trim_paths,
            "path": self.redact(str(self.config_path)),
            "sha256": sha256_bytes(text.encode()),
            "text": text,
        }
        self.data["config"]["active"] = record
        written = self.config_path.read_text(encoding="utf-8")
        if trim_paths:
            self.data["config"]["treatment_has_trim_paths"] = 'trim-paths = "all"' in written
        else:
            self.data["config"]["baseline_has_trim_paths"] = 'trim-paths = "all"' in written
        self.write_reports()
        return record

    def restore_config(self) -> None:
        if self.original_config is None:
            try:
                self.config_path.unlink()
            except FileNotFoundError:
                pass
        else:
            self.config_path.write_bytes(self.original_config)
        self.data.setdefault("config", {})["restored_original"] = True

    # ------------------------------------------------------------- inventory
    def _classify(self, rel: Path, target: Path) -> dict:
        parts = list(rel.parts)
        profile_index = None
        for index, part in enumerate(parts):
            if part == PROFILE_DIR:
                profile_index = index
                break
        rest = parts[profile_index + 1 :] if profile_index is not None else parts
        result = {
            "package": "_unclassified",
            "package_key": "_unclassified",
            "unit": "unclassified",
            "unit_kind": "unclassified",
            "norm_unit": "unclassified",
        }
        if not rest:
            return result

        if rest[0] == "build":
            if len(rest) >= 3 and not is_hash(rest[1]) and is_hash(rest[2]):
                package = rest[1]
                unit = f"build/{rest[1]}/{rest[2]}"
                kind = "build-dir-v2"
            elif len(rest) >= 2:
                split = split_hashed_stem(rest[1])
                if split:
                    package, _digest = split
                    unit = f"build/{rest[1]}"
                    kind = "build-dir-v1"
                else:
                    package = "_build_other"
                    unit = "build/other"
                    kind = "build-other"
            else:
                package = "_build_other"
                unit = "build/other"
                kind = "build-other"
            result.update(
                package=package,
                unit=unit,
                unit_kind=kind,
                norm_unit=HEX_TOKEN_RE.sub("<hash>", unit),
            )
            return result

        if rest[0] == ".fingerprint" and len(rest) >= 2:
            split = split_hashed_stem(rest[1])
            if split:
                package = split[0]
            else:
                package = "_fingerprint_other"
            unit = f"fingerprint/{rest[1]}"
            result.update(
                package=package,
                unit=unit,
                unit_kind="fingerprint-v1",
                norm_unit=HEX_TOKEN_RE.sub("<hash>", unit),
            )
            return result

        if rest[0] == "deps" and len(rest) >= 2:
            name = rest[1]
            dSYM = name.endswith(".dSYM")
            unremap = name.endswith(".trim-paths.json")
            lookup = name[: -len(".trim-paths.json")] if unremap else name
            split = split_hashed_stem(lookup)
            if split:
                package = split[0]
                if package.startswith("lib") and len(package) > 3:
                    package = package[3:]
                unit = f"deps/{lookup}"
                if dSYM:
                    kind = "dsym"
                elif unremap:
                    kind = "unremap"
                else:
                    kind = "deps-artifact"
            else:
                package = "_deps_other"
                unit = f"deps/{name}"
                kind = "deps-other"
            result.update(
                package=package,
                unit=unit,
                unit_kind=kind,
                norm_unit=HEX_TOKEN_RE.sub("<hash>", unit),
            )
            return result

        if rest[0] == "examples":
            result.update(
                package="_examples",
                unit=f"examples/{rest[-1]}",
                unit_kind="example",
                norm_unit=f"examples/{HEX_TOKEN_RE.sub('<hash>', rest[-1])}",
            )
            return result

        if rest[0] in {"build", "deps", "incremental"}:
            result.update(package=rest[0], unit=f"{rest[0]}/other", unit_kind=rest[0])
            return result

        if rest[0].startswith("."):
            result.update(
                package="_metadata",
                unit=f"metadata/{rest[0]}",
                unit_kind="metadata",
                norm_unit=f"metadata/{rest[0]}",
            )
            return result

        # A final executable, its dSYM, or its unremap file.  Keep them under
        # one unit so their bytes are visible together.
        base = rest[0]
        unremap = base.endswith(".trim-paths.json")
        if unremap:
            base = base[: -len(".trim-paths.json")]
        if base.endswith(".dSYM"):
            base = base[:-5]
        result.update(
            package=f"bin:{base}",
            unit=f"bin/{base}",
            unit_kind="unremap" if unremap else "top-level-binary",
            norm_unit=f"bin/{HEX_TOKEN_RE.sub('<hash>', base)}",
        )
        return result

    def inventory_target(self, target: Path) -> dict:
        if not target.exists():
            return {
                "target": self.redact(str(target)),
                "exists": False,
                "files": [],
                "totals": {},
                "packages": {},
                "units": {},
                "units_by_package": {},
                "layout": "missing",
            }
        records = []
        seen_inodes: set[tuple[int, int]] = set()
        symlinks = 0
        skipped = Counter()
        for root, dirnames, filenames in os.walk(target, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != "incremental")
            root_path = Path(root)
            for name in sorted(filenames):
                if name in {".cargo-lock", "CACHEDIR.TAG"}:
                    skipped[name] += 1
                    continue
                path = root_path / name
                try:
                    st = path.lstat()
                except OSError:
                    skipped["lstat-error"] += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    symlinks += 1
                    continue
                if not stat.S_ISREG(st.st_mode):
                    skipped["non-regular"] += 1
                    continue
                rel = path.relative_to(target)
                classification = self._classify(rel, target)
                classification["package_key"] = canonical_pkg(classification["package"])
                inode = (st.st_dev, st.st_ino)
                unique = inode not in seen_inodes
                seen_inodes.add(inode)
                try:
                    digest = sha256_file(path)
                except OSError:
                    digest = None
                    skipped["hash-error"] += 1
                records.append(
                    {
                        "path": rel.as_posix(),
                        "norm_path": HEX_TOKEN_RE.sub("<hash>", rel.as_posix()),
                        "size": int(st.st_size),
                        "sha256": digest,
                        "inode_unique": unique,
                        "hardlinked": st.st_nlink > 1,
                        **classification,
                    }
                )
        return self._summarize_inventory(target, records, symlinks, skipped)

    def _summarize_inventory(
        self, target: Path, records: list[dict], symlinks: int, skipped: Counter
    ) -> dict:
        package_totals: dict[str, dict] = {}
        units_by_package: dict[str, set[str]] = defaultdict(set)
        norm_units_by_package: dict[str, set[str]] = defaultdict(set)
        units: dict[str, dict] = {}
        totals = {
            "file_count_logical": len(records),
            "file_count_unique": sum(1 for r in records if r["inode_unique"]),
            "logical_bytes": sum(r["size"] for r in records),
            "unique_bytes": sum(r["size"] for r in records if r["inode_unique"]),
            "symlinks_skipped": symlinks,
            "skipped": dict(skipped),
            "incremental": "excluded",
        }
        for record in records:
            package = record["package"]
            entry = package_totals.setdefault(
                package,
                {
                    "file_count": 0,
                    "unique_file_count": 0,
                    "logical_bytes": 0,
                    "unique_bytes": 0,
                    "units": set(),
                },
            )
            entry["file_count"] += 1
            entry["logical_bytes"] += record["size"]
            if record["inode_unique"]:
                entry["unique_file_count"] += 1
                entry["unique_bytes"] += record["size"]
            entry["units"].add(record["unit"])
            units_by_package[package].add(record["unit"])
            norm_units_by_package[package].add(record["norm_unit"])
            unit = units.setdefault(
                record["unit"],
                {
                    "unit": record["unit"],
                    "package": package,
                    "kind": record["unit_kind"],
                    "files": 0,
                    "logical_bytes": 0,
                    "unique_bytes": 0,
                    "sample_files": [],
                },
            )
            unit["files"] += 1
            unit["logical_bytes"] += record["size"]
            if record["inode_unique"]:
                unit["unique_bytes"] += record["size"]
            if len(unit["sample_files"]) < 4:
                unit["sample_files"].append(record["path"])
        package_data = {}
        for name, entry in package_totals.items():
            package_data[name] = {
                "file_count": entry["file_count"],
                "unique_file_count": entry["unique_file_count"],
                "logical_bytes": entry["logical_bytes"],
                "unique_bytes": entry["unique_bytes"],
                "units": sorted(entry["units"]),
                "norm_units": sorted(norm_units_by_package[name]),
            }
        unit_data = {
            key: {
                **value,
                "sample_files": value["sample_files"],
            }
            for key, value in sorted(units.items())
        }
        layout = "unknown"
        kinds = Counter(unit["kind"] for unit in unit_data.values())
        if kinds.get("build-dir-v2"):
            layout = "v2-sharded" if not kinds.get("build-dir-v1") else "mixed"
        elif kinds.get("build-dir-v1"):
            layout = "v1-flat"
        return {
            "target": self.redact(str(target)),
            "exists": True,
            "scope": "regular files under target excluding incremental/, CACHEDIR.TAG, .cargo-lock",
            "totals": totals,
            "packages": package_data,
            "units": unit_data,
            "units_by_package": {
                name: sorted(values) for name, values in units_by_package.items()
            },
            "norm_units_by_package": {
                name: sorted(values) for name, values in norm_units_by_package.items()
            },
            "layout": layout,
            "unit_kinds": dict(kinds),
            "files": records,
        }

    def compare_inventories(self, left: dict, right: dict) -> dict:
        """Compare paired inventories (a↔b) for the same arm."""

        def unique_files(inventory: dict) -> list[dict]:
            return [record for record in inventory.get("files", []) if record["inode_unique"]]

        def grouped(records: list[dict]) -> dict[str, list[dict]]:
            result: dict[str, list[dict]] = defaultdict(list)
            for record in records:
                result[record["package_key"]].append(record)
            return result

        left_files = unique_files(left)
        right_files = unique_files(right)
        left_groups = grouped(left_files)
        right_groups = grouped(right_files)
        packages = sorted(set(left_groups) | set(right_groups))
        package_results = {}
        aggregate = {
            "left_files": len(left_files),
            "right_files": len(right_files),
            "left_bytes": sum(r["size"] for r in left_files),
            "right_bytes": sum(r["size"] for r in right_files),
            "shared_content_files": 0,
            "shared_content_bytes": 0,
            "same_norm_path_files": 0,
            "left_changed_files": 0,
            "right_changed_files": 0,
        }
        for package_key in packages:
            base = left_groups.get(package_key, [])
            trim = right_groups.get(package_key, [])
            package = (base or trim)[0]["package"] if (base or trim) else package_key

            def norm_path_counter(records: list[dict]) -> dict[str, Counter]:
                result: dict[str, Counter] = defaultdict(Counter)
                for record in records:
                    result[record["norm_path"]][(record["size"], record["sha256"])] += 1
                return result

            base_paths = norm_path_counter(base)
            trim_paths = norm_path_counter(trim)
            shared_paths = set(base_paths) & set(trim_paths)
            only_base_paths = set(base_paths) - set(trim_paths)
            only_trim_paths = set(trim_paths) - set(base_paths)
            same_content_paths = 0
            changed_content_paths = 0
            for path in shared_paths:
                if base_paths[path] == trim_paths[path]:
                    same_content_paths += 1
                else:
                    changed_content_paths += 1
            content_base = Counter((r["size"], r["sha256"]) for r in base)
            content_trim = Counter((r["size"], r["sha256"]) for r in trim)
            shared_content = content_base & content_trim
            shared_content_files = sum(shared_content.values())
            shared_content_bytes = sum((size or 0) * count for (size, _digest), count in shared_content.items())
            left_hashes = {record["sha256"] for record in base if record["sha256"]}
            right_hashes = {record["sha256"] for record in trim if record["sha256"]}
            shared_hashes = left_hashes & right_hashes
            unit_set_base = {record["unit"] for record in base}
            unit_set_trim = {record["unit"] for record in trim}
            exact_shared_units = unit_set_base & unit_set_trim
            exact_union_units = unit_set_base | unit_set_trim
            norm_unit_base = {record["norm_unit"] for record in base}
            norm_unit_trim = {record["norm_unit"] for record in trim}
            package_results[package] = {
                "left": {
                    "files": len(base),
                    "bytes": sum(r["size"] for r in base),
                    "units": sorted(unit_set_base),
                    "norm_units": sorted(norm_unit_base),
                },
                "right": {
                    "files": len(trim),
                    "bytes": sum(r["size"] for r in trim),
                    "units": sorted(unit_set_trim),
                    "norm_units": sorted(norm_unit_trim),
                },
                "hashes": {
                    "left_count": len(left_hashes),
                    "right_count": len(right_hashes),
                    "shared_count": len(shared_hashes),
                    "left_only_count": len(left_hashes - right_hashes),
                    "right_only_count": len(right_hashes - left_hashes),
                    "set_identical": left_hashes == right_hashes,
                    "left_digest": sha256_bytes("\n".join(sorted(left_hashes)).encode()),
                    "right_digest": sha256_bytes("\n".join(sorted(right_hashes)).encode()),
                },
                "units": {
                    "exact_shared": sorted(exact_shared_units),
                    "exact_changed": sorted(exact_union_units - exact_shared_units),
                    "exact_left_only": sorted(unit_set_base - unit_set_trim),
                    "exact_right_only": sorted(unit_set_trim - unit_set_base),
                    "exact_shared_count": len(exact_shared_units),
                    "exact_changed_count": len(exact_union_units - exact_shared_units),
                    "norm_shared": sorted(norm_unit_base & norm_unit_trim),
                    "norm_shared_count": len(norm_unit_base & norm_unit_trim),
                },
                "files": {
                    "same_norm_path_count": len(shared_paths),
                    "same_norm_path_same_content": same_content_paths,
                    "same_norm_path_changed_content": changed_content_paths,
                    "left_only_norm_paths": len(only_base_paths),
                    "right_only_norm_paths": len(only_trim_paths),
                    "identical_content_files": shared_content_files,
                    "identical_content_bytes": shared_content_bytes,
                    "left_changed_files": len(base) - shared_content_files,
                    "right_changed_files": len(trim) - shared_content_files,
                },
            }
            aggregate["shared_content_files"] += shared_content_files
            aggregate["shared_content_bytes"] += shared_content_bytes
            aggregate["same_norm_path_files"] += len(shared_paths)
            aggregate["left_changed_files"] = sum(
                entry["files"]["left_changed_files"] for entry in package_results.values()
            )
            aggregate["right_changed_files"] = sum(
                entry["files"]["right_changed_files"] for entry in package_results.values()
            )
        return {"aggregate": aggregate, "packages": package_results}

    # ----------------------------------------------------------------- git
    def verify_toolchain(self) -> None:
        tools = {}
        for name, toolchain in (("beta", "beta"), ("stable", "1.100.1")):
            cargo_version = self._capture_text(["cargo", f"+{toolchain}", "--version"], timeout=30)
            rustc_version = self._capture_text(["rustc", f"+{toolchain}", "-vV"], timeout=30)
            tools[name] = {
                "cargo_version": cargo_version,
                "rustc_version": rustc_version,
            }
            if cargo_version["exit_code"] != 0 or rustc_version["exit_code"] != 0:
                raise ProbeError(
                    f"required toolchain cargo +{toolchain} / rustc +{toolchain} is not runnable"
                )
        self.data["tools"] = tools

    def prepare_worktrees(self) -> None:
        repo = self.scratch / "repo.git"
        self.run_logged(["git", "init", "--bare", str(repo)], cwd=None, log_name="git-init.log", timeout=120, check=True)
        self.run_logged(
            ["git", "-C", str(repo), "remote", "add", "origin", self.spec["url"]],
            cwd=None,
            log_name="git-remote.log",
            timeout=120,
            check=True,
        )
        fetch = self.run_logged(
            ["git", "-C", str(repo), "-c", "protocol.version=2", "fetch", "--depth=1", "origin", self.spec["commit"]],
            cwd=None,
            log_name="git-fetch-commit.log",
            timeout=600,
        )
        if fetch["exit_code"] != 0:
            self.run_logged(
                ["git", "-C", str(repo), "fetch", "--depth=1", "origin", self.spec["ref"]],
                cwd=None,
                log_name="git-fetch-ref.log",
                timeout=600,
                check=True,
            )
        fetched = self._capture_text(["git", "-C", str(repo), "rev-parse", "FETCH_HEAD"], timeout=60)
        if fetched["exit_code"] != 0:
            raise ProbeError("cannot resolve FETCH_HEAD in prepared repository")
        actual = fetched["stdout"].strip()
        if actual != self.spec["commit"]:
            raise ProbeError(
                f"fetched commit mismatch: expected {self.spec['commit']}, got {actual}"
            )
        self.data["worktrees"]["repo"] = self.redact(str(repo))
        for name in ("a", "b"):
            path = self.worktree_root / name
            self.run_logged(
                ["git", "--git-dir", str(repo), "worktree", "add", "--detach", str(path), self.spec["commit"]],
                cwd=None,
                log_name=f"git-worktree-{name}.log",
                timeout=600,
                check=True,
            )
            head = self._capture_text(["git", "-C", str(path), "rev-parse", "HEAD"], timeout=60)
            status = self._capture_text(["git", "-C", str(path), "status", "--porcelain"], timeout=60)
            commit = head["stdout"].strip()
            if commit != self.spec["commit"]:
                raise ProbeError(f"worktree {name} has commit {commit}, expected {self.spec['commit']}")
            if status["stdout"].strip():
                raise ProbeError(f"worktree {name} is not clean after checkout")
            configs = {}
            for candidate in (path / ".cargo" / "config.toml", path / ".cargo" / "config"):
                if candidate.exists():
                    configs[self.redact(str(candidate))] = sha256_file(candidate)
            toolchain_file = path / "rust-toolchain.toml"
            if toolchain_file.exists():
                configs[self.redact(str(toolchain_file))] = sha256_file(toolchain_file)
            self.data["worktrees"][name] = {
                "path": self.redact(str(path)),
                "commit": commit,
                "clean": True,
                "cargo_config": configs,
            }
        self.data["worktrees"]["pinned_commit_verified"] = True
        self.data["pins"]["verified_commit"] = self.spec["commit"]
        self.write_reports()

    def metadata(self) -> dict:
        path = self.worktree_root / "a"
        result = self.run_logged(
            ["cargo", "+beta", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            cwd=path,
            log_name="cargo-metadata.log",
            timeout=300,
        )
        summary = {"exit_code": result["exit_code"], "log": result["log"]}
        if result["exit_code"] == 0:
            try:
                raw = (self.report_dir / result["log"]).read_text(encoding="utf-8", errors="replace")
                # The log starts with the shell header; metadata is one JSON object.
                start = raw.find("{")
                if start < 0:
                    raise ValueError("metadata JSON object not found")
                metadata = json.loads(raw[start:])
                if not isinstance(metadata, dict):
                    raise ValueError("metadata JSON is not an object")
                members = set(metadata.get("workspace_members", []))
                names = [
                    package["name"]
                    for package in metadata.get("packages", [])
                    if package.get("id") in members
                ]
                summary.update(
                    workspace_root=self.redact(str(metadata.get("workspace_root", ""))),
                    target_directory=self.redact(str(metadata.get("target_directory", ""))),
                    workspace_members=sorted(names),
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                summary["parse_error"] = str(exc)
        self.data["metadata"] = summary
        self.write_reports()
        return summary

    # ---------------------------------------------------------------- build
    def build_workload(self, arm: str, worktree_name: str) -> dict:
        path = self.worktree_root / worktree_name
        target = path / "target"
        if target.exists():
            shutil.rmtree(target)
        trim = arm == "trim"
        config = self.write_config(trim_paths=trim)
        self.step(f"build-{arm}-{worktree_name}-start", config_sha256=config["sha256"])
        result = self.run_logged(
            ["cargo", "+beta"] + self.spec["build"],
            cwd=path,
            log_name=f"build-{self.sample}-{arm}-{worktree_name}.log",
            timeout=BUILD_TIMEOUT,
        )
        inventory = self.inventory_target(target)
        self.full_inventories[(arm, worktree_name)] = inventory
        inventory_name = f"inventory-{self.sample}-{arm}-{worktree_name}.json"
        (self.inventory_dir / inventory_name).write_text(
            json.dumps(self.redact_obj(inventory), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        record = {
            "arm": arm,
            "worktree": worktree_name,
            "path": self.redact(str(path)),
            "target": self.redact(str(target)),
            "commit": self.spec["commit"],
            "config": config,
            "build": result,
            "inventory_summary": {
                key: inventory.get(key)
                for key in ("totals", "layout", "unit_kinds", "packages", "units_by_package")
            },
            "inventory_file": f"inventory/{inventory_name}",
            "inventory_full": inventory,
        }
        self.data["arms"].setdefault(arm, {})[worktree_name] = self._strip_full(record)
        self.write_reports()
        if result["exit_code"] != 0:
            self.step(f"build-{arm}-{worktree_name}", status="failed", detail=str(result["exit_code"]))
            self.data["arms"].setdefault(arm, {})[worktree_name] = self._strip_full(record)
            self.write_reports()
            raise ProbeError(
                f"{self.sample} {arm} build failed in worktree {worktree_name}: {result['log']}"
            )
        if self.spec.get("bin") and not (target / PROFILE_DIR / self.spec["bin"]).is_file():
            raise ProbeError(
                f"{self.sample} {arm} build reported success but {target / PROFILE_DIR / self.spec['bin']} is missing"
            )
        if self.sample == "leptos" and self.find_workspace_rlib(target) is None:
            raise ProbeError(
                f"leptos {arm} build reported success but no libleptos-*.rlib was found"
            )
        self.step(
            f"build-{arm}-{worktree_name}",
            exit_code=result["exit_code"],
            duration_s=result["duration_s"],
            logical_bytes=inventory["totals"].get("logical_bytes"),
        )

        evidence = self.collect_workload_evidence(arm, worktree_name, path, target)
        # Generate a dSYM with stock dsymutil after the cold-build inventory
        # above, writing it outside every target tree so the measured build
        # output is unchanged.  Recorded even when Cargo itself emitted no
        # dSYM; unavailable evidence stays unavailable, never a fake pass.
        exe = None
        if self.spec.get("bin"):
            candidate = target / PROFILE_DIR / self.spec["bin"]
            if candidate.exists():
                exe = candidate
        evidence["dsymutil"] = self._collect_dsymutil(
            label=f"{self.sample}-{arm}-{worktree_name}",
            exe=exe,
            arm=arm,
            worktree_name=worktree_name,
            markers=list(self.spec["source_markers"]),
        )
        record["evidence"] = evidence
        self.data["arms"].setdefault(arm, {})[worktree_name] = self._strip_full(record)
        self.write_reports()
        # The caller deletes this target after the last evidence run; the full
        # manifest is already retained in self.full_inventories.
        return record

    def _strip_full(self, record: dict) -> dict:
        return {key: value for key, value in record.items() if key != "inventory_full"}

    def _workspace_package_names(self) -> set[str]:
        names = set(self.data.get("metadata", {}).get("workspace_members", []))
        if not names:
            # The root package is a useful fallback when metadata is unavailable.
            names.add(self.sample)
        return names

    def find_workspace_rlib(self, target: Path) -> Path | None:
        deps = target / PROFILE_DIR / "deps"
        # Final artifacts normally stay in deps, but inspect the whole profile
        # as well so an unexpected build-dir layout is reported, not silently
        # treated as a missing rlib.
        rlibs = set(deps.glob("lib*.rlib")) if deps.exists() else set()
        profile_root = target / PROFILE_DIR
        if profile_root.exists():
            for root, dirnames, filenames in os.walk(profile_root):
                dirnames[:] = [name for name in dirnames if name != "incremental"]
                for name in filenames:
                    if name.startswith("lib") and name.endswith(".rlib"):
                        rlibs.add(Path(root) / name)
        if not rlibs:
            return None
        candidates = []
        workspace = self._workspace_package_names()
        for path in sorted(rlibs):
            split = split_hashed_stem(path.name)
            stem = split[0] if split else path.name[: -len(".rlib")]
            crate = stem[3:] if stem.startswith("lib") else stem
            matches = canonical_pkg(crate) in {canonical_pkg(name) for name in workspace}
            if self.sample == "leptos" and canonical_pkg(crate) != canonical_pkg("leptos"):
                continue
            candidates.append((matches, path.stat().st_size, path))
        if not candidates:
            # Metadata may be unavailable or a package may be binary-only.
            # Fall back to the largest rlib so the workspace scan still runs,
            # and label the fallback in the report.
            fallback = sorted(
                ((path.stat().st_size, path) for path in rlibs),
                reverse=True,
            )
            if fallback:
                self.data["rlib_selection"] = "largest-rlib fallback (workspace metadata did not identify a member)"
                return fallback[0][1]
            return None
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        self.data["rlib_selection"] = "workspace-member rlib" if candidates[0][0] else "largest-rlib fallback"
        return candidates[0][2]

    def find_dsym(self, target: Path, artifact: Path | None) -> Path | None:
        if artifact is None:
            return None
        profile_root = target / PROFILE_DIR
        bases = {artifact.name}
        if artifact.suffix:
            bases.add(artifact.stem)
        candidates = []
        for root, dirnames, _filenames in os.walk(profile_root):
            keep = []
            for name in dirnames:
                if name == "incremental":
                    continue
                candidate = Path(root) / name
                if name.endswith(".dSYM"):
                    for base in bases:
                        if name == base + ".dSYM" or name.startswith(base + "."):
                            candidates.append(candidate)
                            break
                else:
                    keep.append(name)
            dirnames[:] = keep
        if not candidates:
            return None
        candidates.sort(key=lambda p: (p.stat().st_mtime, len(str(p))), reverse=True)
        return candidates[0]

    def dwarfdump_file(self, dsym: Path | None) -> Path | None:
        if dsym is None:
            return None
        dwarf_root = dsym / "Contents" / "Resources" / "DWARF"
        if not dwarf_root.exists():
            return None
        files = [p for p in dwarf_root.iterdir() if p.is_file()]
        if not files:
            return None
        files.sort(key=lambda p: p.stat().st_size, reverse=True)
        return files[0]

    def find_unremap(self, target: Path) -> list[Path]:
        found = []
        for root, dirnames, filenames in os.walk(target):
            dirnames[:] = [name for name in dirnames if name != "incremental"]
            for name in filenames:
                if name.endswith(".trim-paths.json"):
                    found.append(Path(root) / name)
        return sorted(found)

    def find_exe_sidecar(self, target: Path, exe: Path) -> list[Path]:
        """Return only the trim-paths sidecar for this executable."""
        names = {exe.name, exe.stem}
        found = []
        for path in self.find_unremap(target):
            base = path.name[: -len(".trim-paths.json")]
            if base in names or any(base.startswith(name + ".") for name in names):
                found.append(path)
        return found

    def read_unremap(self, paths: list[Path], *, redact: bool = True) -> list[dict]:
        records = []
        for path in paths:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                records.append({"path": self.redact(str(path)), "error": str(exc)})
                continue
            if not isinstance(payload, dict):
                records.append({"path": self.redact(str(path)), "error": "unremap JSON is not an object"})
                continue
            remaps = payload.get("remaps", [])
            if not isinstance(remaps, list):
                remaps = []
            record = {
                "path": self.redact(str(path)),
                "v": payload.get("v"),
                "rust_version": payload.get("rust_version"),
                "workspace_root": self.redact(str(payload.get("workspace_root", ""))),
                "remaps": self.redact_obj(remaps),
            }
            if not redact:
                record["path"] = str(path)
                record["workspace_root"] = str(payload.get("workspace_root", ""))
                record["remaps"] = remaps
            records.append(record)
        return records

    # ------------------------------------------------------------- evidence
    def _string_scan(self, path: Path, extra_markers: list[str] | None = None) -> dict:
        if not path.exists():
            return {"available": False, "reason": "file missing", "path": self.redact(str(path))}
        strings_bin = shutil.which("strings") or "/usr/bin/strings"
        markers = {
            "absolute_workspace": str(self.worktree_root / "a"),
            "absolute_worktree_b": str(self.worktree_root / "b"),
            "absolute_scratch": str(self.scratch),
            "target_dir_a": str(self.worktree_root / "a" / "target"),
            "target_dir_b": str(self.worktree_root / "b" / "target"),
            "fixture_target": str(self.scratch / "linked-fixture" / "target"),
            "cargo_home": str(self.cargo_home),
            "rustc_remap": "/rustc/",
            "cargo_registry": "/cargo/registry/",
            "cargo_git": "/cargo/git/",
            "cargo_deps": "/cargo/deps/",
            "cargo_build_dir": "/cargo/build-dir",
            "relative_dot": "./",
            "dsym": ".dSYM",
            "trim_paths_json": ".trim-paths.json",
        }
        if extra_markers:
            for index, marker in enumerate(extra_markers):
                markers[f"marker_{index}"] = marker
        counts = Counter()
        samples: dict[str, list[str]] = defaultdict(list)
        total_lines = 0
        result = {
            "available": False,
            "path": self.redact(str(path)),
            "size": path.stat().st_size,
            "strings_bin": strings_bin,
            "counts": {},
            "samples": {},
            "positive_control": False,
            "positive_marker": None,
        }
        try:
            process = subprocess.Popen(
                [strings_bin, "-a", str(path)],
                env=self.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError as exc:
            result["reason"] = str(exc)
            return result
        assert process.stdout is not None
        timed_out = False
        try:
            for line in process.stdout:
                total_lines += 1
                for label, needle in markers.items():
                    if needle in line:
                        counts[label] += 1
                        if len(samples[label]) < 5:
                            samples[label].append(self.redact(line.strip()[:300]))
                stripped = line.strip()
                candidate = stripped.strip('"').strip("'")
                if looks_like_object_path(candidate):
                    counts["macho_object_path"] += 1
                    if len(samples["macho_object_path"]) < 5:
                        samples["macho_object_path"].append(self.redact(candidate[:300]))
                if candidate.startswith("/") and candidate.endswith(".rs"):
                    counts["source_rs_path"] += 1
                    if candidate.startswith(str(self.scratch)):
                        counts["control_source_path"] += 1
                        if len(samples["control_source_path"]) < 5:
                            samples["control_source_path"].append(self.redact(candidate[:300]))
            process.wait(timeout=EVIDENCE_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            process.wait()
        finally:
            if process.stdout:
                process.stdout.close()
        result.update(
            available=process.returncode == 0 and not timed_out,
            returncode=process.returncode,
            timed_out=timed_out,
            total_lines=total_lines,
            counts=dict(counts),
            samples={key: values for key, values in samples.items()},
        )
        # Only a known artifact string is a positive control.  A nonempty dump
        # is not evidence that the scan saw the artifact.
        marker_labels = [f"marker_{index}" for index in range(len(extra_markers or []))]
        if total_lines and any(counts.get(label, 0) for label in marker_labels):
            result["positive_control"] = True
            result["positive_marker"] = next(
                extra_markers[index]
                for index, label in enumerate(marker_labels)
                if counts.get(label, 0)
            )
        return result

    def _dwarfdump(self, file: Path, label: str) -> dict:
        if not file.exists():
            return {"available": False, "reason": "file missing", "file": self.redact(str(file))}
        xcrun = shutil.which("xcrun")
        if not xcrun:
            return {"available": False, "reason": "xcrun missing", "file": self.redact(str(file))}
        result = {"file": self.redact(str(file)), "label": label, "runs": {}}
        for mode in ("--debug-info", "--debug-line"):
            captured = self._capture_bytes([xcrun, "dwarfdump", mode, str(file)], timeout=EVIDENCE_TIMEOUT)
            text = captured["stdout_bytes"].decode("utf-8", "replace")
            stderr = captured["stderr_bytes"].decode("utf-8", "replace")
            lines = text.splitlines()
            interesting = [
                self.redact(line.strip()[:300])
                for line in lines
                if any(
                    token in line
                    for token in (
                        "DW_TAG",
                        "DW_AT_name",
                        "DW_AT_comp_dir",
                        ".rs",
                        "include_directories",
                        "file_names",
                    )
                )
            ][:12]
            comp_dirs = [
                self.redact(line.strip()[:300])
                for line in lines
                if "DW_AT_comp_dir" in line
            ][:5]
            source_paths = [
                self.redact(line.strip()[:300])
                for line in lines
                if ".rs" in line
                and any(token in line for token in ("DW_AT_name", "file_names", "include_directories"))
            ][:8]
            object_paths = [
                self.redact(line.strip()[:300])
                for line in lines
                if looks_like_object_path(line)
            ][:5]
            result["runs"][mode] = {
                "exit_code": captured["exit_code"],
                "line_count": len(lines),
                "positive": "DW_TAG" in text or bool(interesting),
                "interesting": interesting,
                "detection": {
                    "comp_dir": "lines containing DW_AT_comp_dir",
                    "source_paths": "*.rs lines with DW_AT_name/file_names/include_directories",
                    "object_paths": "absolute lines ending in .o",
                },
                "comp_dirs": comp_dirs,
                "source_paths": source_paths,
                "object_paths": object_paths,
                "stderr_excerpt": self.redact(stderr.strip()[:500]),
            }
        result["available"] = any(
            run["exit_code"] == 0 and run["line_count"] > 0
            for run in result["runs"].values()
        )
        return result

    def _rlib_object(self, rlib: Path) -> tuple[Path | None, dict]:
        ar = shutil.which("ar") or "/usr/bin/ar"
        listed = self._capture_bytes([ar, "-t", str(rlib)], timeout=60)
        if listed["exit_code"] != 0:
            return None, {"available": False, "reason": "ar -t failed", "stderr": listed["stderr_bytes"].decode("utf-8", "replace")[:300]}
        members = [line.strip() for line in listed["stdout_bytes"].decode("utf-8", "replace").splitlines()]
        objects = [member for member in members if member.endswith(".o")]
        if not objects:
            return None, {"available": False, "reason": "no object member", "members": len(members)}
        member = objects[0]
        extracted = self._capture_bytes([ar, "-p", str(rlib), member], timeout=60)
        if extracted["exit_code"] != 0 or not extracted["stdout_bytes"]:
            return None, {"available": False, "reason": "ar -p failed", "member": member}
        out_dir = self.scratch / "archive-extract"
        out_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", member)
        out = out_dir / f"{rlib.stem}-{safe}"
        out.write_bytes(extracted["stdout_bytes"])
        return out, {"available": True, "member": member, "members": len(members), "extracted": self.redact(str(out))}

    def _collect_dsymutil(
        self,
        *,
        label: str,
        exe: Path | None,
        arm: str | None = None,
        worktree_name: str | None = None,
        markers: list[str] | None = None,
    ) -> dict:
        """Run stock `xcrun dsymutil` on an executable and scan its DWARF file.

        The output bundle lives under `$scratch/dsymutil/<label>/` so it never
        mixes with Cargo's own target tree (and therefore does not affect the
        measured build output).  A missing executable, missing xcrun, or a
        failed dsymutil invocation is recorded as unavailable rather than
        failing the probe; the caller decides how to surface that.
        """
        result: dict = {
            "label": label,
            "available": False,
            "reason": None,
            "exe": self.redact(str(exe)) if exe else None,
            "dsym_path": None,
            "dwarf_file": None,
            "dsymutil": {"exit_code": None, "duration_s": None, "stderr_excerpt": []},
            "strings": None,
            "dwarf": None,
        }
        if exe is None or not exe.exists():
            result["reason"] = "executable missing"
            return result
        xcrun = shutil.which("xcrun")
        if not xcrun:
            result["reason"] = "xcrun missing"
            return result
        out_root = self.scratch / "dsymutil" / label
        out_root.mkdir(parents=True, exist_ok=True)
        dsym_path = out_root / f"{exe.name}.dSYM"
        cmd = [xcrun, "dsymutil", str(exe), "-o", str(dsym_path)]
        log_name = f"dsymutil-{label}.log"
        run = self.run_logged(cmd, cwd=None, log_name=log_name, timeout=EVIDENCE_TIMEOUT)
        result["dsymutil"].update(
            exit_code=run["exit_code"],
            duration_s=run["duration_s"],
            log=run["log"],
        )
        try:
            stderr_text = (self.report_dir / run["log"]).read_text(encoding="utf-8", errors="replace")
        except OSError:
            stderr_text = ""
        result["dsymutil"]["stderr_excerpt"] = [
            self.redact(line.strip()[:300]) for line in stderr_text.splitlines()[-12:]
        ]
        if run["exit_code"] != 0 or not dsym_path.exists():
            result["reason"] = "dsymutil failed or did not produce a .dSYM bundle"
            return result
        dwarf_file = self.dwarfdump_file(dsym_path)
        if dwarf_file is None:
            result["reason"] = "dsymutil produced a bundle but no DWARF file was found inside"
            result["dsym_path"] = self.redact(str(dsym_path))
            return result
        result.update(
            available=True,
            dsym_path=self.redact(str(dsym_path)),
            dwarf_file=self.redact(str(dwarf_file)),
            strings=self._string_scan(dwarf_file, markers),
            dwarf=self._dwarfdump(dwarf_file, f"dsymutil-{label}"),
        )
        return result

    def collect_workload_evidence(self, arm: str, worktree_name: str, path: Path, target: Path) -> dict:
        rlib = self.find_workspace_rlib(target)
        exe = None
        if self.spec.get("bin"):
            candidate = target / PROFILE_DIR / self.spec["bin"]
            if candidate.exists():
                exe = candidate
        dsym = self.find_dsym(target, exe) or self.find_dsym(target, rlib)
        dwarf_file = self.dwarfdump_file(dsym)
        unremap_paths = self.find_unremap(target)
        rlib_object, rlib_archive = (None, {})
        if rlib is not None:
            rlib_object, rlib_archive = self._rlib_object(rlib)
        markers = list(self.spec["source_markers"])
        evidence = {
            "arm": arm,
            "worktree": worktree_name,
            "workspace_rlib": None,
            "executable": None,
            "dsym": None,
            "unremap": self.read_unremap(unremap_paths),
            "notes": [],
        }
        if self.spec["kind"] == "library" and exe is None:
            evidence["notes"].append("Leptos is library-only; linked exe/dSYM/LLDB evidence uses the separate fixture.")
        if rlib is None:
            evidence["notes"].append("No workspace rlib was found for the selected sample.")
        else:
            evidence["workspace_rlib"] = {
                "path": self.redact(str(rlib)),
                "size": rlib.stat().st_size,
                "strings": self._string_scan(rlib, markers),
                "dwarf_archive": rlib_archive,
                "dwarf": self._dwarfdump(rlib_object, "rlib-object") if rlib_object else {
                    "available": False,
                    "reason": "rlib object unavailable",
                },
            }
        if exe is not None:
            evidence["executable"] = {
                "path": self.redact(str(exe)),
                "size": exe.stat().st_size,
                "strings": self._string_scan(exe, markers + ["rg"]),
                "dwarf": self._dwarfdump(exe, "executable"),
            }
        else:
            evidence["executable"] = {
                "available": False,
                "reason": "sample has no linked executable; fixture evidence is separate",
            }
        if dsym is not None and dwarf_file is not None:
            evidence["dsym"] = {
                "path": self.redact(str(dsym)),
                "dwarf_file": self.redact(str(dwarf_file)),
                "strings": self._string_scan(dwarf_file, markers),
                "dwarf": self._dwarfdump(dwarf_file, "dsym"),
            }
        else:
            evidence["dsym"] = {
                "available": False,
                "reason": "matching dSYM/DWARF file not found",
            }
        if unremap_paths:
            evidence["notes"].append(f"Found {len(unremap_paths)} trim-paths unremap file(s).")
        elif arm == "trim":
            evidence["notes"].append("No trim-paths unremap file was found in the trim arm.")
        return evidence

    # ----------------------------------------------------------- linked fixture
    def fixture_source(self) -> dict[str, str]:
        return {
            "Cargo.toml": """[package]
name = "trim-paths-linked-fixture"
version = "0.1.0"
edition = "2021"

[lib]
name = "trim_paths_fixture"
path = "src/lib.rs"

[[bin]]
name = "trim-paths-fixture"
path = "src/main.rs"
""",
            "src/lib.rs": """pub fn add_one(value: u32) -> u32 {
    let incremented = value.wrapping_add(1);
    incremented
}
""",
            "src/main.rs": """fn main() {
    let value = trim_paths_fixture::add_one(41);
    if std::env::args().any(|arg| arg == "panic") {
        panic!("trim-paths-probe-panic-marker");
    }
    println!("{value}");
}
""",
        }

    def ensure_fixture(self, root: Path, label: str = "linked") -> None:
        root.mkdir(parents=True, exist_ok=True)
        for rel, content in self.fixture_source().items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                path.write_text(content, encoding="utf-8")
        self.data.setdefault("fixture_sources", {})[label] = {
            "path": self.redact(str(root)),
            "source_sha256": {
                rel: sha256_bytes(content.encode())
                for rel, content in self.fixture_source().items()
            },
        }

    def source_line(self, path: Path, needle: str) -> dict:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return {"available": False, "reason": str(exc)}
        for number, line in enumerate(lines, start=1):
            if needle in line:
                return {
                    "available": True,
                    "line": number,
                    "text": line.strip(),
                    "sha256": sha256_bytes(line.encode()),
                    "file": self.redact(str(path)),
                }
        return {"available": False, "reason": f"needle not found: {needle}"}

    def lldb_run(
        self,
        *,
        arm: str,
        label: str,
        exe: Path,
        cwd: Path,
        source_file: Path,
        source_name: str,
        line: int,
        run_args: list[str],
        unremap: list[dict],
        source_text: str | None = None,
    ) -> dict:
        xcrun = shutil.which("xcrun")
        if not xcrun:
            return {"available": False, "reason": "xcrun/lldb missing", "label": label}
        attempts = []
        source_maps: list[tuple[str, str]] = []
        absent_destinations: list[str] = []
        if arm == "trim":
            seen: set[tuple[str, str]] = set()
            for record in unremap:
                for remap in record.get("remaps", []):
                    if not isinstance(remap, dict) or "from" not in remap or "to" not in remap:
                        continue
                    debug_path = str(remap["from"])
                    actual = Path(str(remap["to"]))
                    if not actual.is_absolute():
                        actual = cwd / actual
                    if not debug_path or not actual.exists():
                        absent_destinations.append(str(actual))
                        continue
                    pair = (debug_path, str(actual))
                    if pair not in seen:
                        seen.add(pair)
                        source_maps.append(pair)
        file_specs = [("absolute", source_name)]
        relative = os.path.relpath(source_file, cwd)
        if not relative.startswith(".."):
            file_specs.append(("relative", "./" + relative.replace(os.sep, "/")))
        file_specs.append(("basename", source_file.name))
        # Pair mapped and unmapped attempts on the same file spec so the
        # difference is the mapping, not the breakpoint spelling.
        attempts_to_try = []
        for spec_name, spec in file_specs:
            attempts_to_try.append((f"without-source-map-{spec_name}", [], spec))
            if source_maps:
                attempts_to_try.append((f"with-source-map-{spec_name}", source_maps, spec))
        for attempt_name, mappings, file_spec in attempts_to_try:
            cmd = [xcrun, "lldb", "--batch", "--no-lldbinit"]
            if mappings:
                # One settings set with every pair: repeated settings set calls
                # replace the previous mapping array instead of extending it.
                pairs = " ".join(f'"{from_path}" "{to_path}"' for from_path, to_path in mappings)
                cmd += ["--one-line", f"settings set target.source-map {pairs}"]
            # `settings set target.run-args` rejects bare `--version` on this
            # LLDB ("unknown or ambiguous option"), so pass arguments via
            # `process launch -- <args>` instead. Disable ASLR to keep the
            # breakpoint address stable across attempts; if the host denies it
            # LLDB still launches, so we do not treat that as a hard failure.
            launch_cmd = "process launch"
            if run_args:
                launch_cmd += " --disable-aslr -- " + " ".join(run_args)
            else:
                launch_cmd += " --disable-aslr"
            cmd += [
                "--one-line",
                f'breakpoint set --file "{file_spec}" --line {line}',
                "--one-line",
                launch_cmd,
                "--one-line",
                "frame info",
                "--one-line",
                "source list --count 1",
                "--one-line",
                "quit",
                str(exe),
            ]
            log_name = f"lldb-{self.sample}-{arm}-{label}-{attempt_name}.log"
            result = self.run_logged(cmd, cwd=cwd, log_name=log_name, timeout=LLDB_TIMEOUT)
            text = ""
            try:
                text = (self.report_dir / result["log"]).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
            resolved = "Breakpoint 1:" in text and (
                "resolved" in text.lower() or "where =" in text.lower()
            )
            frame_excerpt = [
                self.redact(line.strip()[:300])
                for line in text.splitlines()
                if "frame #0" in line
            ][:3]
            stopped = "stop reason = breakpoint" in text.lower()
            displayed_source = (source_text in text) if source_text else None
            hit = bool(stopped and displayed_source)
            launch_issue = any(
                marker in text.lower()
                for marker in (
                    "process launch failed",
                    "attach failed",
                    "operation not permitted",
                    "ptrace",
                    "not allowed",
                )
            )
            excerpt = [
                self.redact(line.strip()[:300])
                for line in text.splitlines()
                if any(token in line for token in ("Breakpoint 1", "stop reason", "frame #", "error:", "warning:"))
            ][:20]
            attempt = {
                "name": attempt_name,
                "file_spec": file_spec,
                "source_maps": self.redact_obj(mappings),
                "exit_code": result["exit_code"],
                "resolved": resolved,
                "stopped": stopped,
                "displayed_source": displayed_source,
                "hit": hit,
                "launch_issue": launch_issue,
                "frame_excerpt": frame_excerpt,
                "excerpt": excerpt,
                "log": result["log"],
            }
            attempts.append(attempt)
            if hit or launch_issue:
                break
        return {
            "available": any(attempt["exit_code"] == 0 for attempt in attempts),
            "label": label,
            "exe": self.redact(str(exe)),
            "source": self.redact(str(source_file)),
            "line": line,
            "source_text": source_text,
            "attempts": attempts,
            "absent_source_map_destinations": absent_destinations,
            "resolved": any(attempt["resolved"] for attempt in attempts),
            "hit": any(attempt["hit"] for attempt in attempts),
        }

    def panic_run(self, *, arm: str, label: str, exe: Path, cwd: Path) -> dict:
        env = self.env.copy()
        env["RUST_BACKTRACE"] = "full"
        env["RUST_LIB_BACKTRACE"] = "1"
        started = time.time()
        try:
            completed = subprocess.run(
                [str(exe), "panic"],
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=60,
            )
            stderr = completed.stderr
            exit_code = completed.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            stderr = str(exc)
            exit_code = 127
        log_name = f"panic-{self.sample}-{arm}-{label}.log"
        log_path = self._log_path(log_name)
        log_path.write_text(
            f"$ {shlex.quote(str(exe))} panic\n# cwd: {cwd}\n# RUST_BACKTRACE=full\n"
            + stderr,
            encoding="utf-8",
        )
        backtrace_lines = [
            self.redact(line.strip()[:300])
            for line in stderr.splitlines()
            if ".rs" in line or "panicked at" in line or "stack backtrace" in line
        ][:30]
        counts = Counter()
        for needle, label_name in (
            (str(cwd), "absolute_fixture"),
            (str(self.scratch), "absolute_scratch"),
            (str(self.cargo_home), "cargo_home"),
            ("/rustc/", "rustc_remap"),
            ("/cargo/registry/", "cargo_registry"),
            ("./src/", "relative_dot_src"),
        ):
            counts[label_name] = stderr.count(needle)
        marker_present = "trim-paths-probe-panic-marker" in stderr
        expected_exit_code = 101
        return {
            "available": True,
            "label": label,
            "exe": self.redact(str(exe)),
            "exit_code": exit_code,
            "expected_exit_code": expected_exit_code,
            "marker_present": marker_present,
            # Data is only valid when the marker was actually printed and the
            # process exited with the panic code, not some other failure.
            "valid": marker_present and exit_code == expected_exit_code,
            "path_counts": dict(counts),
            "backtrace": backtrace_lines,
            "stderr_excerpt": [self.redact(line.strip()[:300]) for line in stderr.splitlines()[:25]],
            "log": str(log_path.relative_to(self.report_dir)),
            "duration_s": round(time.time() - started, 3),
        }

    def run_fixture(self, arm: str) -> dict:
        root = self.scratch / "linked-fixture"
        self.ensure_fixture(root, label="linked")
        target = root / "target"
        if target.exists():
            shutil.rmtree(target)
        trim = arm == "trim"
        config = self.write_config(trim_paths=trim)
        build = self.run_logged(
            ["cargo", "+beta", "build"],
            cwd=root,
            log_name=f"fixture-build-{arm}.log",
            timeout=SMALL_TIMEOUT,
        )
        exe = target / PROFILE_DIR / "trim-paths-fixture"
        rlib = target / PROFILE_DIR / "libtrim_paths_fixture.rlib"
        if not rlib.exists():
            candidates = list((target / PROFILE_DIR / "deps").glob("libtrim_paths_fixture-*.rlib"))
            if candidates:
                rlib = candidates[0]
        dsym = self.find_dsym(target, exe)
        dwarf_file = self.dwarfdump_file(dsym)
        unremap_records = self.read_unremap(self.find_unremap(target))
        unremap_raw = self.read_unremap(self.find_exe_sidecar(target, exe), redact=False)
        unremap = unremap_records
        result = {
            "arm": arm,
            "fixture": self.redact(str(root)),
            "config": config,
            "build": build,
            "executable": self.redact(str(exe)) if exe.exists() else None,
            "rlib": self.redact(str(rlib)) if rlib.exists() else None,
            "dsym": self.redact(str(dsym)) if dsym else None,
            "unremap": unremap,
            "exists": exe.exists(),
        }
        if build["exit_code"] != 0:
            self.step(f"fixture-{arm}", status="failed", detail=str(build["exit_code"]))
            result["status"] = "failed"
            self.data.setdefault("fixtures", {})[arm] = result
            self.write_reports()
            shutil.rmtree(target, ignore_errors=True)
            return result
        result["status"] = "ok" if exe.exists() else "failed"
        if not exe.exists():
            result["reason"] = "fixture build succeeded but the linked executable is missing"
        if exe.exists():
            result["exe_strings"] = self._string_scan(exe, ["trim-paths-probe-panic-marker", "trim_paths_fixture"])
            result["exe_dwarf"] = self._dwarfdump(exe, "fixture-executable")
            if dwarf_file:
                result["dsym_strings"] = self._string_scan(dwarf_file, ["trim-paths-probe-panic-marker"])
                result["dsym_dwarf"] = self._dwarfdump(dwarf_file, "fixture-dsym")
            # The tiny linked debug fixture is the only executable for the
            # library-only sample; it is a probe fixture, not Leptos upstream
            # output.  Stock dsymutil extracts its DWARF outside the target.
            result["dsymutil"] = self._collect_dsymutil(
                label=f"{self.sample}-fixture-{arm}",
                exe=exe,
                markers=["trim-paths-probe-panic-marker", "trim_paths_fixture"],
            )
            source = root / "src" / "lib.rs"
            line_info = self.source_line(source, "let incremented")
            if line_info.get("available"):
                result["lldb"] = self.lldb_run(
                    arm=arm,
                    label="fixture",
                    exe=exe,
                    cwd=root,
                    source_file=source,
                    source_name=str(source),
                    line=int(line_info["line"]),
                    run_args=[],
                    unremap=unremap_raw,
                    source_text=line_info["text"],
                )
                result["lldb"]["source_line"] = line_info
            result["panic"] = self.panic_run(arm=arm, label="fixture", exe=exe, cwd=root)
        self.data.setdefault("fixtures", {})[arm] = result
        self.step(f"fixture-{arm}", status=result["status"], exit_code=build["exit_code"])
        self.write_reports()
        shutil.rmtree(target, ignore_errors=True)
        return result

    def run_real_lldb(self, arm: str, worktree_name: str, path: Path, target: Path, evidence: dict) -> dict:
        if not self.spec.get("bin"):
            return {"available": False, "reason": "sample has no linked executable"}
        exe = target / PROFILE_DIR / self.spec["bin"]
        if not exe.exists():
            return {"available": False, "reason": "sample executable missing"}
        source_name = "crates/core/main.rs"
        source = path / source_name
        if not source.exists():
            return {"available": False, "reason": f"{source_name} missing"}
        info = self.source_line(source, "fn main")
        if not info.get("available"):
            return {"available": False, "reason": "fn main not found"}
        unremap = self.read_unremap(self.find_exe_sidecar(target, exe), redact=False)
        return self.lldb_run(
            arm=arm,
            label=f"real-{worktree_name}",
            exe=exe,
            cwd=path,
            source_file=source,
            source_name=str(source),
            line=int(info["line"]),
            run_args=["--version"],
            unremap=unremap,
            source_text=info["text"],
        )

    # --------------------------------------------------------------- stable
    def stable_check(self) -> dict:
        root = self.scratch / "stable-fixture"
        self.ensure_fixture(root, label="stable")
        result = {"fixture": self.redact(str(root)), "arms": {}}
        for arm in ("baseline", "trim"):
            target = root / "target"
            if target.exists():
                shutil.rmtree(target)
            config = self.write_config(trim_paths=arm == "trim")
            build = self.run_logged(
                ["cargo", "+1.100.1", "build"],
                cwd=root,
                log_name=f"stable-build-{arm}.log",
                timeout=SMALL_TIMEOUT,
            )
            exe = target / PROFILE_DIR / "trim-paths-fixture"
            rlib = target / PROFILE_DIR / "libtrim_paths_fixture.rlib"
            if not rlib.exists():
                candidates = list((target / PROFILE_DIR / "deps").glob("libtrim_paths_fixture-*.rlib"))
                if candidates:
                    rlib = candidates[0]
            entry = {
                "config": config,
                "build": build,
                "exists": exe.exists(),
                "exe": self.redact(str(exe)) if exe.exists() else None,
                "rlib": self.redact(str(rlib)) if rlib.exists() else None,
                "unremap": self.read_unremap(self.find_unremap(target)),
                "stderr_excerpt": self._log_excerpt(build["log"], 30),
                "error_class": None,
            }
            if build["exit_code"] != 0:
                entry["error_class"] = classify_build_error(
                    self._read_log(build["log"])
                )
            if exe.exists():
                entry["strings"] = self._string_scan(exe, ["trim-paths-probe-panic-marker", "trim_paths_fixture"])
                entry["dwarf"] = self._dwarfdump(exe, "stable-executable")
            result["arms"][arm] = entry
            shutil.rmtree(target, ignore_errors=True)
        baseline = result["arms"]["baseline"]
        trim = result["arms"]["trim"]
        baseline_ok = baseline["build"]["exit_code"] == 0 and baseline["exists"]
        trim_ok = trim["build"]["exit_code"] == 0 and trim["exists"]
        # Stable 1.100.1 is expected to reject trim-paths at the feature gate.
        # That is distinct from an unrelated build failure and only the latter
        # (or a baseline failure) invalidates the stable check.
        feature_gate = trim["error_class"] == "feature-gate"
        result["baseline_ok"] = baseline_ok
        result["trim_ok"] = trim_ok
        result["trim_error_class"] = trim["error_class"]
        result["trim_feature_gate"] = feature_gate
        result["status"] = "ok" if baseline_ok and (trim_ok or feature_gate) else "failed"
        self.data["stable"] = result
        self.step("stable", status=result["status"])
        self.write_reports()
        return result

    def _read_log(self, rel_log: str) -> str:
        try:
            return (self.report_dir / rel_log).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def _log_excerpt(self, rel_log: str, lines: int) -> list[str]:
        try:
            text = (self.report_dir / rel_log).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return [self.redact(line[:300]) for line in text.splitlines()[-lines:]]

    # --------------------------------------------------------------- report
    def _matrix_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                inv = record.get("inventory_summary", {})
                totals = inv.get("totals", {})
                rows.append(
                    [
                        arm,
                        worktree,
                        str(record.get("build", {}).get("exit_code")),
                        f"{record.get('build', {}).get('duration_s', '?')}s",
                        str(totals.get("file_count_logical", "?")),
                        fmt_bytes(totals.get("logical_bytes")),
                        fmt_bytes(totals.get("unique_bytes")),
                        str(inv.get("layout", "?")),
                        str(len(inv.get("units_by_package", {}))),
                    ]
                )
        return rows

    def _comparison_rows(self) -> list[list[str]]:
        rows = []
        for arm, comparison in self.data.get("comparisons", {}).items():
            agg = comparison.get("aggregate", {})
            left_bytes = agg.get("left_bytes")
            right_bytes = agg.get("right_bytes")
            delta = (right_bytes - left_bytes) if isinstance(right_bytes, int) and isinstance(left_bytes, int) else None
            rows.append(
                [
                    arm,
                    fmt_bytes(left_bytes),
                    fmt_bytes(right_bytes),
                    fmt_bytes(delta) if delta is not None else "n/a",
                    str(agg.get("shared_content_files", "?")),
                    fmt_bytes(agg.get("shared_content_bytes")),
                    str(agg.get("same_norm_path_files", "?")),
                    f"{agg.get('left_changed_files', '?')}/{agg.get('right_changed_files', '?')}",
                ]
            )
        return rows

    def _dsymutil_rows(self) -> list[list[str]]:
        rows: list[list[str]] = []

        def dwarf_sample(item: dict) -> tuple[str, str, str, str, str]:
            dwarf = item.get("dwarf") if isinstance(item, dict) else None
            runs = dwarf.get("runs", {}) if dwarf else {}
            info_lines = runs.get("--debug-info", {}).get("line_count", "?")
            line_lines = runs.get("--debug-line", {}).get("line_count", "?")
            comp = ""
            source = ""
            obj = ""
            for key in ("--debug-info", "--debug-line"):
                comp_dirs = runs.get(key, {}).get("comp_dirs") or []
                source_paths = runs.get(key, {}).get("source_paths") or []
                object_paths = runs.get(key, {}).get("object_paths") or []
                if comp_dirs and not comp:
                    comp = comp_dirs[0][:60]
                if source_paths and not source:
                    source = source_paths[0][:60]
                if object_paths and not obj:
                    obj = object_paths[0][:60]
            return str(info_lines), str(line_lines), comp, source, obj

        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                dsymutil = record.get("evidence", {}).get("dsymutil") or {}
                if not dsymutil:
                    continue
                label = f"{arm}/{worktree}"
                if not dsymutil.get("available"):
                    exit_code = dsymutil.get("dsymutil", {}).get("exit_code")
                    reason = dsymutil.get("reason") or ""
                    rows.append(
                        [
                            label,
                            str(exit_code) if exit_code is not None else "?",
                            "-", "-", reason[:60], "-", "-", "no",
                        ]
                    )
                    continue
                info_lines, line_lines, comp, source, obj = dwarf_sample(dsymutil)
                rows.append(
                    [
                        label,
                        str(dsymutil.get("dsymutil", {}).get("exit_code", "?")),
                        info_lines,
                        line_lines,
                        comp,
                        source,
                        obj,
                        "yes",
                    ]
                )
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            dsymutil = fixture.get("dsymutil") or {}
            if not dsymutil:
                continue
            label = f"{arm}/fixture"
            if not dsymutil.get("available"):
                exit_code = dsymutil.get("dsymutil", {}).get("exit_code")
                reason = dsymutil.get("reason") or ""
                rows.append(
                    [
                        label,
                        str(exit_code) if exit_code is not None else "?",
                        "-", "-", reason[:60], "-", "-", "no",
                    ]
                )
            else:
                info_lines, line_lines, comp, source, obj = dwarf_sample(dsymutil)
                rows.append(
                    [
                        label,
                        str(dsymutil.get("dsymutil", {}).get("exit_code", "?")),
                        info_lines,
                        line_lines,
                        comp,
                        source,
                        obj,
                        "yes",
                    ]
                )
        return rows

    def _artifact_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                evidence = record.get("evidence", {})
                for label in ("workspace_rlib", "executable", "dsym"):
                    item = evidence.get(label)
                    if not item:
                        continue
                    if label == "dsym" and not item.get("path"):
                        rows.append([arm, worktree, label, "unavailable", "", "", "", "", "no"])
                        continue
                    scan = item.get("strings", {})
                    counts = scan.get("counts", {})
                    rows.append(
                        [
                            arm,
                            worktree,
                            label,
                            str(scan.get("total_lines", "?")),
                            str(counts.get("absolute_scratch", 0)),
                            str(counts.get("rustc_remap", 0)),
                            str(sum(counts.get(key, 0) for key in ("cargo_registry", "cargo_git", "cargo_deps", "cargo_build_dir"))),
                            str(counts.get("macho_object_path", 0)),
                            "yes" if scan.get("positive_control") else "no",
                        ]
                    )
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            for label, scan_key in (("fixture-exe", "exe_strings"), ("fixture-dsym", "dsym_strings")):
                scan = fixture.get(scan_key)
                if not scan:
                    continue
                counts = scan.get("counts", {})
                rows.append(
                    [
                        arm,
                        "fixture",
                        label,
                        str(scan.get("total_lines", "?")),
                        str(counts.get("absolute_scratch", 0)),
                        str(counts.get("rustc_remap", 0)),
                        str(sum(counts.get(key, 0) for key in ("cargo_registry", "cargo_git", "cargo_deps", "cargo_build_dir"))),
                        str(counts.get("macho_object_path", 0)),
                        "yes" if scan.get("positive_control") else "no",
                    ]
                )
        return rows

    def _dwarf_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                evidence = record.get("evidence", {})
                for label in ("workspace_rlib", "executable", "dsym"):
                    item = evidence.get(label)
                    if not item:
                        continue
                    dwarf = item.get("dwarf")
                    if not dwarf:
                        continue
                    info = dwarf.get("runs", {}).get("--debug-info", {})
                    line = dwarf.get("runs", {}).get("--debug-line", {})
                    comp_dir = (info.get("comp_dirs") or line.get("comp_dirs") or [""])[0][:80]
                    rows.append(
                        [
                            arm,
                            worktree,
                            label,
                            "yes" if dwarf.get("available") else "no",
                            str(info.get("line_count", "?")),
                            str(line.get("line_count", "?")),
                            "yes" if info.get("positive") or line.get("positive") else "no",
                            comp_dir,
                        ]
                    )
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            for label, dwarf_key in (("fixture-exe", "exe_dwarf"), ("fixture-dsym", "dsym_dwarf")):
                dwarf = fixture.get(dwarf_key)
                if not dwarf:
                    continue
                info = dwarf.get("runs", {}).get("--debug-info", {})
                line = dwarf.get("runs", {}).get("--debug-line", {})
                comp_dir = (info.get("comp_dirs") or line.get("comp_dirs") or [""])[0][:80]
                rows.append(
                    [
                        arm,
                        "fixture",
                        label,
                        "yes" if dwarf.get("available") else "no",
                        str(info.get("line_count", "?")),
                        str(line.get("line_count", "?")),
                        "yes" if info.get("positive") or line.get("positive") else "no",
                        comp_dir,
                    ]
                )
        return rows

    def _unremap_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                records = record.get("evidence", {}).get("unremap", [])
                first = ""
                if records and isinstance(records[0], dict):
                    remaps = records[0].get("remaps", [])
                    if remaps and isinstance(remaps[0], dict):
                        first = f"{remaps[0].get('from')} -> {remaps[0].get('to')}"
                rows.append([arm, worktree, str(len(records)), first])
            fixture = self.data.get("fixtures", {}).get(arm, {})
            records = fixture.get("unremap", [])
            first = ""
            if records and isinstance(records[0], dict):
                remaps = records[0].get("remaps", [])
                if remaps and isinstance(remaps[0], dict):
                    first = f"{remaps[0].get('from')} -> {remaps[0].get('to')}"
            rows.append([arm, "fixture", str(len(records)), first])
        return rows

    def _macho_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                evidence = record.get("evidence", {})
                for label in ("executable", "dsym"):
                    item = evidence.get(label)
                    if not item or not item.get("strings"):
                        continue
                    scan = item["strings"]
                    counts = scan.get("counts", {})
                    samples = scan.get("samples", {})
                    object_samples = samples.get("macho_object_path", [])[:2]
                    rows.append(
                        [
                            arm,
                            worktree,
                            label,
                            str(counts.get("macho_object_path", 0)),
                            str(counts.get("control_source_path", 0)),
                            str(counts.get("cargo_build_dir", 0)),
                            str(counts.get("target_dir_a", 0) + counts.get("target_dir_b", 0) + counts.get("fixture_target", 0)),
                            "; ".join(object_samples),
                        ]
                    )
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            for label, scan_key in (("fixture-exe", "exe_strings"), ("fixture-dsym", "dsym_strings")):
                scan = fixture.get(scan_key)
                if not scan:
                    continue
                counts = scan.get("counts", {})
                samples = scan.get("samples", {})
                rows.append(
                    [
                        arm,
                        "fixture",
                        label,
                        str(counts.get("macho_object_path", 0)),
                        str(counts.get("control_source_path", 0)),
                        str(counts.get("cargo_build_dir", 0)),
                        str(counts.get("target_dir_a", 0) + counts.get("target_dir_b", 0) + counts.get("fixture_target", 0)),
                        "; ".join(samples.get("macho_object_path", [])[:2]),
                    ]
                )
        return rows

    def _lldb_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            lldb = fixture.get("lldb")
            if lldb:
                attempts = lldb.get("attempts", [])
                rows.append(
                    [
                        arm,
                        "fixture",
                        "yes" if lldb.get("resolved") else "no",
                        "yes" if lldb.get("hit") else "no",
                        str(len(attempts)),
                        "; ".join(attempt["name"] for attempt in attempts),
                    ]
                )
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if not record:
                    continue
                real = record.get("real_lldb")
                if real:
                    rows.append(
                        [
                            arm,
                            f"rg-{worktree}",
                            "yes" if real.get("resolved") else "no",
                            "yes" if real.get("hit") else "no",
                            str(len(real.get("attempts", []))),
                            real.get("reason", ""),
                        ]
                    )
        return rows

    def _panic_rows(self) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            fixture = self.data.get("fixtures", {}).get(arm, {})
            panic = fixture.get("panic")
            if not panic:
                continue
            counts = panic.get("path_counts", {})
            rows.append(
                [
                    arm,
                    str(panic.get("exit_code")),
                    "yes" if panic.get("marker_present") else "no",
                    "yes" if panic.get("valid") else "no",
                    str(counts.get("absolute_fixture", 0)),
                    str(counts.get("rustc_remap", 0)),
                    str(counts.get("cargo_registry", 0)),
                    str(counts.get("relative_dot_src", 0)),
                ]
            )
        return rows

    def _stable_rows(self) -> list[list[str]]:
        rows = []
        stable = self.data.get("stable", {})
        for arm in ("baseline", "trim"):
            entry = stable.get("arms", {}).get(arm)
            if not entry:
                continue
            counts = entry.get("strings", {}).get("counts", {})
            rows.append(
                [
                    arm,
                    str(entry.get("build", {}).get("exit_code")),
                    "yes" if entry.get("exists") else "no",
                    entry.get("error_class") or "",
                    str(len(entry.get("unremap", []))),
                    str(counts.get("absolute_scratch", 0)),
                    str(counts.get("rustc_remap", 0)),
                    str(counts.get("cargo_build_dir", 0)),
                ]
            )
        return rows

    def _sample_units(self, limit: int = 12) -> list[list[str]]:
        rows = []
        for arm in ("baseline", "trim"):
            record = self.data.get("arms", {}).get(arm, {}).get("a")
            if not record:
                continue
            units = record.get("inventory_summary", {}).get("units_by_package", {})
            workspace = set(self.data.get("metadata", {}).get("workspace_members", []))
            # Show workspace members first, but use actual paths instead of
            # assuming a naming scheme.
            packages = sorted(
                units,
                key=lambda name: (name not in workspace and canonical_pkg(name) not in {canonical_pkg(w) for w in workspace}, name),
            )
            shown = 0
            for package in packages:
                for unit in units[package]:
                    rows.append([arm, package, unit])
                    shown += 1
                    if shown >= limit:
                        break
                if shown >= limit:
                    break
        return rows

    def _top_package_rows(self, limit: int = 12) -> list[list[str]]:
        rows = []
        for arm, comparison in self.data.get("comparisons", {}).items():
            packages = comparison.get("packages", {})
            ranked = sorted(
                packages.items(),
                key=lambda item: item[1]["left"]["bytes"] + item[1]["right"]["bytes"],
                reverse=True,
            )[:limit]
            for package, entry in ranked:
                left = entry["left"]
                right = entry["right"]
                hashes = entry["hashes"]
                files = entry["files"]
                rows.append(
                    [
                        arm,
                        package,
                        f"{left['files']}/{right['files']}",
                        f"{left['bytes']:,}/{right['bytes']:,}",
                        f"{hashes['shared_count']}/{hashes['left_only_count']}/{hashes['right_only_count']}",
                        "yes" if hashes["set_identical"] else "no",
                        str(files["identical_content_files"]),
                        fmt_bytes(files["identical_content_bytes"]),
                    ]
                )
        return rows

    def build_markdown(self, summary_only: bool = False) -> str:
        data = self.data
        lines: list[str] = []
        lines.append(f"# trim-paths probe: `{self.sample}`")
        lines.append("")
        status = data.get("status", "running")
        lines.append(f"**Status:** `{status}`")
        if data.get("error"):
            lines.append("")
            lines.append(f"**Error:** {data['error']}")
        pins = data.get("pins", {})
        lines.append("")
        lines.append("## Pins and environment")
        lines.append("")
        lines.append(f"- Repository: `{pins.get('url')}`")
        lines.append(f"- Ref/tag: `{pins.get('tag')}` (`{pins.get('ref')}`)")
        lines.append(f"- Commit: `{pins.get('commit')}`")
        lines.append(f"- Build: `cargo +beta {' '.join(pins.get('build', []))}`")
        lines.append(f"- Platform: `{data.get('environment', {}).get('machine')}` / `{data.get('environment', {}).get('release')}`")
        tools = data.get("tools", {})
        for name in ("beta", "stable"):
            if name in tools:
                cargo = tools[name].get("cargo_version", {}).get("stdout", "").strip()
                rustc = tools[name].get("rustc_version", {}).get("stdout", "").splitlines()
                rustc_first = rustc[0] if rustc else ""
                lines.append(f"- `{name}`: `{cargo}`; `{rustc_first}`")
        lines.append("")
        lines.append("## Method")
        lines.append("")
        lines.append("- Two linked worktrees at fixed absolute paths per sample; each arm reuses those paths with a freshly removed target directory.")
        lines.append("- Baseline config has only `build.build-dir = \"{workspace-root}/target\"`; treatment adds `[profile.dev] trim-paths = \"all\"` in the job-local `CARGO_HOME/config.toml`.")
        lines.append("- No pervasive remap flags, RUSTFLAGS, wrappers, or custom target directories are set by the probe.")
        lines.append("- Target inventory excludes `incremental/`; bytes are exact and hard links are collapsed for unique content comparisons.")
        lines.append("")
        lines.append("## Build matrix")
        lines.append("")
        lines.append("| arm | wt | exit | duration | files | logical bytes | unique bytes | layout | packages |")
        lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |")
        for row in self._matrix_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._matrix_rows():
            lines.append("| (no completed build yet) | | | | | | | | |")
        lines.append("")
        lines.append("## Paired a↔b target comparison within each arm")
        lines.append("")
        lines.append("Each row compares worktree `a` to worktree `b` for the same arm; cross-treatment pairing is not used as the main comparison.")
        lines.append("")
        lines.append("| arm | a bytes | b bytes | delta | shared-content files | shared-content bytes | same normalized paths | changed a/b |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for row in self._comparison_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._comparison_rows():
            lines.append("| (no paired comparison yet) | | | | | | | |")
        lines.append("")
        lines.append("## Unit layout actually observed")
        lines.append("")
        lines.append("The layout is detected from the built target tree. No layout is assumed.")
        lines.append("")
        lines.append("| arm | package | unit path |")
        lines.append("| --- | --- | --- |")
        for row in self._sample_units():
            lines.append("| " + " | ".join(row) + " |")
        if not self._sample_units():
            lines.append("| (no units yet) | | |")
        layouts = []
        for arm in ("baseline", "trim"):
            for worktree in ("a", "b"):
                record = self.data.get("arms", {}).get(arm, {}).get(worktree)
                if record:
                    layouts.append(f"{arm}/{worktree}={record.get('inventory_summary', {}).get('layout')}")
        if layouts:
            lines.append("")
            lines.append(f"Detected layouts: {', '.join(layouts)}. A v1-flat result is reported as observed, not relabeled as the sharded layout.")
        lines.append("")
        lines.append("## Per-package shared/changed units (top by bytes)")
        lines.append("")
        lines.append("| arm | package | files a/b | bytes a/b | hashes shared/a-only/b-only | identical hash set | identical-content files | identical-content bytes |")
        lines.append("| --- | --- | ---: | ---: | ---: | --- | ---: | ---: |")
        for row in self._top_package_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._top_package_rows():
            lines.append("| (no package comparison yet) | | | | | | | |")
        lines.append("")
        lines.append("Full per-package and per-file data is in the JSON report and `inventory/`.")
        lines.append("")
        lines.append("## `strings` path counts")
        lines.append("")
        lines.append("| arm | wt | artifact | strings lines | absolute scratch | `/rustc/` | `/cargo/*` | object path entries | positive marker |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for row in self._artifact_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._artifact_rows():
            lines.append("| (no artifact scan yet) | | | | | | | | |")
        lines.append("")
        lines.append("## DWARF evidence")
        lines.append("")
        lines.append("| arm | wt | artifact | available | debug-info lines | debug-line lines | positive | comp_dir |")
        lines.append("| --- | --- | --- | --- | ---: | ---: | --- | --- |")
        for row in self._dwarf_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._dwarf_rows():
            lines.append("| (no dwarf evidence yet) | | | | | | |")
        lines.append("")
        lines.append("## trim-paths unremap files")
        lines.append("")
        lines.append("| arm | wt | unremap files | first remap (from -> to) |")
        lines.append("| --- | --- | ---: | --- |")
        for row in self._unremap_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._unremap_rows():
            lines.append("| (no unremap scan yet) | | | |")
        lines.append("")
        lines.append("## dsymutil (stock) DWARF evidence")
        lines.append("")
        lines.append("Each row runs `xcrun dsymutil <exe> -o <scratch/dsymutil/...>` outside the target")
        lines.append("tree, then scans the resulting DWARF file for compilation directories, source paths,")
        lines.append("and absolute object paths.  A missing executable, failed dsymutil, or empty DWARF is")
        lines.append("recorded as unavailable — never claimed as success.")
        lines.append("")
        lines.append("| label | dsymutil exit | DWARF lines (info) | DWARF lines (line) | comp_dir sample | source line-table sample | object path sample | available |")
        lines.append("| --- | ---: | ---: | ---: | --- | --- | --- | --- |")
        for row in self._dsymutil_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._dsymutil_rows():
            lines.append("| (no dsymutil evidence yet) | | | | | | | |")
        lines.append("")
        lines.append("## Mach-O linker/object paths")
        lines.append("")
        lines.append("Object path entries are `strings` lines that are absolute paths ending in `.o`; a bare `.o` substring is not counted. Control source paths are absolute `.rs` paths still pointing into the probe scratch. On macOS the linker can keep absolute OSO object paths even when rustc remaps source paths.")
        lines.append("")
        lines.append("| arm | wt | artifact | object path entries | control source paths | `/cargo/build-dir` | absolute target | sample object string |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | --- |")
        for row in self._macho_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._macho_rows():
            lines.append("| (no Mach-O evidence yet) | | | | | | |")
        lines.append("")
        lines.append("## LLDB file:line breakpoint")
        lines.append("")
        lines.append("| arm | target | resolved | hit | attempts | detail |")
        lines.append("| --- | --- | --- | --- | ---: | --- |")
        for row in self._lldb_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._lldb_rows():
            lines.append("| (no lldb attempt yet) | | | | | |")
        for arm in ("baseline", "trim"):
            lldb = self.data.get("fixtures", {}).get(arm, {}).get("lldb")
            if not lldb:
                continue
            source_line = lldb.get("source_line", {})
            if source_line.get("available"):
                lines.append("")
                lines.append(
                    f"- `{arm}` fixture source line {source_line.get('line')}: "
                    f"`{source_line.get('text')}` (sha256 `{source_line.get('sha256')}`)."
                )
            attempts = lldb.get("attempts", [])
            for attempt in attempts:
                lines.append(
                    f"- `{arm}` attempt `{attempt.get('name')}`: resolved={attempt.get('resolved')}, "
                    f"stopped={attempt.get('stopped')}, displayed_source={attempt.get('displayed_source')}, "
                    f"hit={attempt.get('hit')}, launch_issue={attempt.get('launch_issue')}."
                )
            absent = lldb.get("absent_source_map_destinations") or []
            if absent:
                lines.append(
                    f"- `{arm}` skipped source-map destinations not present on disk: "
                    + ", ".join(f"`{item}`" for item in absent[:8])
                )
        lines.append("")
        lines.append("## Panic with `RUST_BACKTRACE=full`")
        lines.append("")
        lines.append("| arm | exit | marker | valid | absolute fixture | `/rustc/` | `/cargo/registry/` | `./src/` |")
        lines.append("| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |")
        for row in self._panic_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._panic_rows():
            lines.append("| (no panic run yet) | | | | | | |")
        for arm in ("baseline", "trim"):
            panic = self.data.get("fixtures", {}).get(arm, {}).get("panic")
            if panic and panic.get("backtrace"):
                lines.append("")
                lines.append(f"- `{arm}` panic backtrace paths: " + "; ".join(f"`{line}`" for line in panic["backtrace"][:5]))
        lines.append("")
        lines.append("## Stable 1.100.1 config acceptance")
        lines.append("")
        lines.append("| arm | exit | exe | error class | unremap files | absolute scratch | `/rustc/` | `/cargo/build-dir` |")
        lines.append("| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |")
        for row in self._stable_rows():
            lines.append("| " + " | ".join(row) + " |")
        if not self._stable_rows():
            lines.append("| (no stable build yet) | | | | | | |")
        lines.append("")
        lines.append("## Interpretation")
        lines.append("")
        lines.append("- Baseline artifacts should retain absolute job/worktree paths. Treatment artifacts should replace workspace paths with `.` and build/registry paths with `/cargo/...`, if the beta toolchain applies trim-paths as documented.")
        lines.append("- A `strings` positive control requires a known artifact marker; a nonempty dump with no marker is not evidence, and a zero-remap result stays an observed negative.")
        lines.append("- On macOS, linker-generated OSO object paths may remain absolute even when source paths are remapped; absolute `.o` path entries are reported separately from control source paths.")
        lines.append("- LLDB `hit` requires the actual fixture source line to be displayed after the breakpoint stops.")
        lines.append("")
        lines.append("## Limitations")
        lines.append("")
        for limitation in data.get("limitations", []):
            lines.append(f"- {limitation}")
        lines.append("")
        lines.append("## Retained artifacts")
        lines.append("")
        report_json = f"trim-paths-{self.sample}.json"
        lines.append(f"- `{report_json}` (structured data)")
        lines.append("- `inventory/` (full per-file manifests)")
        lines.append("- `logs/` (selected command, build, dwarf, lldb, and panic logs)")
        lines.append("")
        return "\n".join(lines)

    def summary_markdown(self) -> str:
        data = self.data
        lines = [f"## trim-paths probe: `{self.sample}`", ""]
        lines.append(f"- Status: `{data.get('status')}`")
        if data.get("error"):
            lines.append(f"- Error: {data['error']}")
        pins = data.get("pins", {})
        lines.append(f"- Pin: `{pins.get('tag')}` / `{pins.get('commit')}`")
        for row in self._matrix_rows():
            lines.append(
                f"- {row[0]} wt {row[1]}: exit `{row[2]}`, {row[5]} logical, {row[6]} unique, layout `{row[7]}`"
            )
        for row in self._comparison_rows():
            lines.append(
                f"- Paired {row[0]} a↔b: {row[1]} vs {row[2]} (delta {row[3]}), shared content {row[5]}"
            )
        lldb = self._lldb_rows()
        if lldb:
            lines.append("- LLDB: " + "; ".join(f"{row[1]} resolved={row[2]} hit={row[3]}" for row in lldb))
        stable = self.data.get("stable", {})
        if stable:
            lines.append(
                f"- Stable 1.100.1: baseline=`{stable.get('baseline_ok')}`, trim=`{stable.get('trim_ok')}`, "
                f"trim error class=`{stable.get('trim_error_class')}`"
            )
        lines.append(f"- Report: `trim-paths-{self.sample}.md` / `trim-paths-{self.sample}.json`")
        return "\n".join(lines) + "\n"

    def write_reports(self) -> None:
        self.data["artifacts"] = {
            "report_markdown": f"trim-paths-{self.sample}.md",
            "report_json": f"trim-paths-{self.sample}.json",
            "summary": f"summary-{self.sample}.md",
            "inventory_dir": "inventory/",
            "logs_dir": "logs/",
        }
        data = self.redact_obj(self.data)
        json_path = self.report_dir / f"trim-paths-{self.sample}.json"
        md_path = self.report_dir / f"trim-paths-{self.sample}.md"
        summary_path = self.report_dir / f"summary-{self.sample}.md"
        tmp = json_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(json_path)
        markdown = self.build_markdown()
        md_path.write_text(markdown, encoding="utf-8")
        summary = self.summary_markdown()
        summary_path.write_text(summary, encoding="utf-8")
        summary_target = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_target and self.data.get("status") in ("ok", "failed") and not self._summary_written:
            try:
                with open(summary_target, "a", encoding="utf-8") as handle:
                    handle.write(summary)
                    handle.write("\n")
                self._summary_written = True
            except OSError:
                pass

    # ---------------------------------------------------------------- driver
    def run(self) -> None:
        if sys.platform != "darwin":
            raise ProbeError("this probe targets macOS only")
        machine = platform.machine()
        if machine != "x86_64":
            raise ProbeError(f"this probe targets an Intel macOS host (x86_64); got {machine}")
        self.step("environment", machine=machine)
        self.verify_toolchain()
        self.step("prepare-worktrees")
        self.prepare_worktrees()
        self.metadata()
        for arm in ("baseline", "trim"):
            for worktree_name in ("a", "b"):
                record = self.build_workload(arm, worktree_name)
                target = self.worktree_root / worktree_name / "target"
                if self.sample == "ripgrep" and worktree_name == "a":
                    real = self.run_real_lldb(
                        arm, worktree_name, self.worktree_root / worktree_name,
                        target, record.get("evidence", {})
                    )
                    self.data["arms"][arm][worktree_name]["real_lldb"] = real
                    self.write_reports()
                # The target is bulky; its full manifest and evidence are retained.
                shutil.rmtree(target, ignore_errors=True)
        # Pair a↔b within each arm: does the same arm reproduce at both fixed
        # worktree paths?  Cross-treatment comparison is intentionally not used
        # as the main comparison.
        for arm in ("baseline", "trim"):
            comparison = self.compare_inventories(
                self.full_inventories[(arm, "a")],
                self.full_inventories[(arm, "b")],
            )
            comparison["arm"] = arm
            comparison["left_worktree"] = "a"
            comparison["right_worktree"] = "b"
            self.data["comparisons"][arm] = comparison
            self.write_reports()
        for arm in ("baseline", "trim"):
            self.run_fixture(arm)
        stable = self.stable_check()
        if not stable.get("baseline_ok"):
            raise ProbeError(
                "stable 1.100.1 baseline build failed; stable acceptance data is not valid"
            )
        if stable.get("trim_error_class") == "other-error":
            raise ProbeError(
                "stable 1.100.1 trim build failed for a reason other than the trim-paths feature gate"
            )
        self.restore_config()
        self.status = "ok"
        self.data["status"] = self.status
        self.data["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.data["duration_s"] = round(time.time() - self.started, 3)
        self.write_reports()

    def fail(self, error: BaseException) -> None:
        self.status = "failed"
        self.error = f"{type(error).__name__}: {error}"
        try:
            (self.logs / "failure.log").write_text(traceback.format_exc(), encoding="utf-8")
        except OSError:
            pass
        self.data["status"] = self.status
        self.data["error"] = self.redact(self.error)
        self.data["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.data["duration_s"] = round(time.time() - self.started, 3)
        try:
            self.restore_config()
        except OSError:
            pass
        try:
            self.write_reports()
        except Exception:
            eprint("[probe] could not write reports:")
            traceback.print_exc()
        traceback.print_exc()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", choices=sorted(SAMPLES))
    args = parser.parse_args()
    try:
        probe = Probe(args.sample)
    except Exception as exc:
        eprint(f"[probe] cannot initialise: {type(exc).__name__}: {exc}")
        return 2
    try:
        probe.run()
    except BaseException as exc:  # preserve partial evidence, then fail honestly
        probe.fail(exc)
        return 1
    print(
        f"[probe] {args.sample}: {probe.data['status']}; "
        f"report={probe.report_dir / ('trim-paths-' + args.sample + '.md')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())