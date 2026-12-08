"""Origin-bound campaign workload driver for the approved parity matrix.

This module turns an explicit, fresh fixture guest root into the ordered
``campaign``, ``stages`` and ``df -kP`` checkpoints that
:mod:`experiment.parity` validates.  It deliberately does **not** create a
guest, snapshot, installer, apply/seed, scheduler, or formal benchmark.  The
dedicated guest runner supplies the guest lifecycle, the real official
release, a trusted Cargo/rustc pair, the ``df`` callback, and the guard
callback.  The driver supplies the durable, origin-bound Git/Cargo workload
and records actual command returns and timings.

Public interface
----------------
``load_pin_manifest(path=None)`` validates the checked-in public pin manifest.
``pin_for_run(manifest, scenario_id, run_id)`` resolves the exact approved pin
for a parity scenario/run cell and rejects a pin outside that cell.
``run_pinned_run(...)`` resolves and runs a cell from that manifest.
``run_campaign(...)`` runs the campaign for an already-resolved pin.

The returned payload is evidence, never a parity verdict.  A missing guard, a
missing or malformed Cargo result, a changed ``Cargo.lock``, an unverified
commit, or a mismatched toolchain leaves ``status`` non-``ok`` and
``proven == False``.  The parity validator remains the only component that may
decide parity, and it is not called here.

Workloads
---------
* ``nsh``: five new worktrees of one immutable commit, built sequentially.
  The second worktree receives two predetermined source-only appends with a
  build after each, then both edits are reverted with a final build and the
  pristine content digest and state pin must return exactly.
* ``medium-pinned``: one worktree at the one hosted pin used by scenarios 1/2.
* ``secondary-public``: after the exact recorded nsh campaign remains on the
  same disk, a distinct public repository is added and built.  Its
  ``build_sequence`` starts with the same nsh build item, then the distinct
  second build.

The caller must provide a trusted disposable guest and runner, including the
volume label, disk accounting, guards and hook outcomes. The driver checks
selected paths and live file identities; it does not confine Cargo or its build
scripts. Git routing/hooks and Cargo environment redirection are scrubbed.
Nothing here installs, downloads an executable, commits, pushes, or changes
shared settings. Cargo is run offline, with only the pinned Git fetch intended
to contact the network.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import stat
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .parity import (
    ARM_POSITIVE,
    ARMS,
    PINNED_TOOLCHAIN,
    PINNED_TOOLCHAIN_CHANNEL,
    SCENARIOS,
    WORKLOADS,
    scenario_runs,
    scenario_spec,
    workload_contract,
)
from .util import (
    monotonic_ms,
    now_unix_ms,
    sha256_json,
    sha256_bytes,
    sha256_file,
)

PARITY_WORKLOAD_SCHEMA = "ferun.experiment.parity-workload/v1"
PARITY_WORKLOAD_PINS_SCHEMA = "ferun.experiment.parity-workload-pins/v1"

# The small checked-in manifest is next to this package, not inside it.
PIN_MANIFEST_PATH = Path(__file__).resolve().parents[1] / "parity_workloads.json"

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_TOOLCHAIN_RE = re.compile(r"^1\.100(?:\.\d+)?$")
_CARGO_RELEASE_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$")
_REF_RE = re.compile(r"^refs/[A-Za-z0-9._/-]+$")

_STATUS_ORDER = {"blocked": 0, "failed": 1, "unproven": 2, "ok": 3}

_GIT_ROUTING_ENV = (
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
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
)
_CARGO_ROUTING_ENV = (
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTUP_TOOLCHAIN",
    "SCCACHE_DIR",
    "SCCACHE_SERVER_PORT",
    "SCCACHE_IDLE_TIMEOUT",
    "SCCACHE_LOG",
)
_RUSTC_WRAPPER_ENV = (
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
)
_PROTECTED_NAMES = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    "build.rs",
    "config",
    "config.toml",
}
_PIN_NAMES = ("nsh", "medium-pinned", "secondary-public")
_SCENARIO_IDS = tuple(spec["id"] for spec in SCENARIOS)

# The parity workload key for nsh is an opaque contract identity in the
# existing accounting module; derive it from the project rather than repeating
# the literal in two places.
NSH_WORKLOAD = next(
    key for key, value in WORKLOADS.items() if value["project"] == "nsh"
)
MEDIUM_WORKLOAD = next(
    key for key, value in WORKLOADS.items() if value["project"] == "medium-pinned"
)
SECONDARY_WORKLOAD = next(
    key for key, value in WORKLOADS.items() if value["project"] == "secondary-public"
)


def _workload_key(value: Any) -> str:
    if isinstance(value, str) and value in WORKLOADS:
        return value
    if value == "nsh":
        return NSH_WORKLOAD
    raise ParityWorkloadError(f"unknown workload {value!r}")


class ParityWorkloadError(RuntimeError):
    """A pin, root, or evidence contract violation that must fail closed."""


class _Abort(RuntimeError):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and _SHA_RE.fullmatch(value) is not None


def _is_commit(value: Any) -> bool:
    return isinstance(value, str) and _COMMIT_RE.fullmatch(value) is not None


def _is_nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _digest(value: Any) -> str:
    return sha256_json(value)


def _deep(value: Any) -> Any:
    return copy.deepcopy(value)


def _worse(first: Optional[str], second: str) -> str:
    if first is None:
        return second
    return first if _STATUS_ORDER.get(first, 99) <= _STATUS_ORDER.get(second, 99) else second


def _version_matches(value: Any) -> bool:
    return isinstance(value, str) and _TOOLCHAIN_RE.fullmatch(value) is not None


# ---------------------------------------------------------------------------
# Pin manifest
# ---------------------------------------------------------------------------


def load_pin_manifest(
    path: Optional[os.PathLike] = None, *, allow_local_origins: bool = False
) -> Dict[str, Any]:
    """Load and validate the small public parity-workload pin manifest.

    ``allow_local_origins`` exists only for offline fixture tests; the
    checked-in manifest and the default loader accept only immutable public
    HTTPS origins.
    """
    manifest_path = Path(path) if path is not None else PIN_MANIFEST_PATH
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as err:
        raise ParityWorkloadError(f"cannot read pin manifest: {err}") from err
    except json.JSONDecodeError as err:
        raise ParityWorkloadError(f"invalid pin manifest JSON: {err}") from err
    return _validate_manifest(raw, allow_local_origins=allow_local_origins)


def _validate_manifest(
    raw: Any, *, allow_local_origins: bool
) -> Dict[str, Any]:
    if not isinstance(raw, Mapping) or raw.get("schema") != PARITY_WORKLOAD_PINS_SCHEMA:
        raise ParityWorkloadError("pin manifest schema is missing or wrong")
    scenario_map = raw.get("scenarios")
    raw_pins = raw.get("pins")
    if not isinstance(scenario_map, Mapping) or not isinstance(raw_pins, Mapping):
        raise ParityWorkloadError("pin manifest requires scenarios and pins objects")
    if set(scenario_map) != set(_SCENARIO_IDS):
        raise ParityWorkloadError("pin manifest scenarios do not match parity scenarios")
    if set(raw_pins) != set(_PIN_NAMES):
        raise ParityWorkloadError(
            "pin manifest requires exactly nsh, medium-pinned, secondary-public"
        )

    pins: Dict[str, Dict[str, Any]] = {}
    for name in _PIN_NAMES:
        pins[name] = _normalize_pin(
            name,
            raw_pins[name],
            public_only=not allow_local_origins,
        )

    # Every approved run must resolve to the one pin for that project, in run
    # order.  A pin is never silently reused for a run outside its declared
    # scenario/environment set.
    expected_scenarios: Dict[str, List[str]] = {name: [] for name in pins}
    expected_environments: Dict[str, List[str]] = {name: [] for name in pins}
    for spec in SCENARIOS:
        run_pin_names: List[str] = []
        for run in spec["runs"]:
            match = next(
                (name for name, pin in pins.items() if pin["project"] == run["project"]),
                None,
            )
            if match is None:
                raise ParityWorkloadError(
                    f"no pin covers project {run['project']!r}"
                )
            run_pin_names.append(match)
            if match not in scenario_map[spec["id"]]:
                # The declared list is checked below; this catches a pin whose
                # project has no scenario admission before it can run.
                raise ParityWorkloadError(
                    f"pin {match!r} is not admitted to scenario {spec['id']!r}"
                )
            if run["environment"] not in pins[match]["environments"]:
                raise ParityWorkloadError(
                    f"pin {match!r} is not admitted to environment "
                    f"{run['environment']!r}"
                )
            expected_scenarios[match].append(spec["id"])
            expected_environments[match].append(run["environment"])
        if list(scenario_map[spec["id"]]) != run_pin_names:
            raise ParityWorkloadError(
                f"scenario {spec['id']!r} pin order does not match parity runs"
            )

    normalized_scenarios: Dict[str, List[str]] = {}
    for spec in SCENARIOS:
        names = list(scenario_map[spec["id"]])
        if len(names) != len(set(names)):
            raise ParityWorkloadError(
                f"scenario {spec['id']!r} repeats a pin"
            )
        normalized_scenarios[spec["id"]] = names

    for name, pin in pins.items():
        if pin["scenarios"] != expected_scenarios[name]:
            raise ParityWorkloadError(
                f"pin {name!r} scenario list does not match the approved runs"
            )
        if set(pin["environments"]) != set(expected_environments[name]):
            raise ParityWorkloadError(
                f"pin {name!r} environment list does not match the approved runs"
            )

    return {
        "schema": PARITY_WORKLOAD_PINS_SCHEMA,
        "scenarios": normalized_scenarios,
        "pins": pins,
    }


def _normalize_pin(
    name: str, raw: Any, *, public_only: bool
) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ParityWorkloadError(f"pin {name!r} is not an object")
    workload = _workload_key(raw.get("workload", name))
    if workload not in WORKLOADS:
        raise ParityWorkloadError(f"pin {name!r} has unknown workload {workload!r}")
    project = WORKLOADS[workload]["project"]
    if raw.get("project") != project:
        raise ParityWorkloadError(
            f"pin {name!r} project must be {project!r} for workload {workload!r}"
        )

    origin = raw.get("origin")
    if not _is_nonempty(origin):
        raise ParityWorkloadError(f"pin {name!r} origin is missing")
    if public_only:
        if not origin.startswith("https://") or any(ch.isspace() for ch in origin):
            raise ParityWorkloadError(
                f"pin {name!r} origin must be an immutable public HTTPS URL"
            )
        authority = origin.split("://", 1)[1].split("/", 1)[0]
        if "@" in authority:
            raise ParityWorkloadError(
                f"pin {name!r} origin must not embed credentials"
            )
    else:
        if not (
            origin.startswith("https://")
            or origin.startswith("file://")
            or os.path.isabs(origin)
        ):
            raise ParityWorkloadError(f"pin {name!r} origin is not a usable URL/path")

    ref = raw.get("ref")
    if not _is_nonempty(ref) or _REF_RE.fullmatch(ref) is None:
        raise ParityWorkloadError(
            f"pin {name!r} ref must be a full refs/... name, never a branch alias"
        )
    commit = raw.get("commit")
    if not _is_commit(commit):
        raise ParityWorkloadError(
            f"pin {name!r} commit must be a full immutable 40/64-hex id"
        )

    verified_ref = raw.get("verified_ref")
    verified_commit = raw.get("verified_commit")
    if verified_ref is not None:
        if not _is_nonempty(verified_ref):
            raise ParityWorkloadError(f"pin {name!r} verified_ref is invalid")
        if verified_ref != ref:
            raise ParityWorkloadError(
                f"pin {name!r} verified_ref disagrees with ref"
            )
    if verified_commit is not None and verified_commit != commit:
        raise ParityWorkloadError(
            f"pin {name!r} verified_commit disagrees with commit"
        )

    build_args = raw.get("build_args")
    if (
        not isinstance(build_args, (list, tuple))
        or not build_args
        or not all(_is_nonempty(item) for item in build_args)
    ):
        raise ParityWorkloadError(f"pin {name!r} build_args are missing/invalid")
    build_args = [str(item) for item in build_args]
    if build_args[0] != "build" or "--locked" not in build_args:
        raise ParityWorkloadError(
            f"pin {name!r} build_args must be 'build' with --locked"
        )

    scenarios = raw.get("scenarios")
    environments = raw.get("environments")
    if not isinstance(scenarios, (list, tuple)) or not scenarios or not all(
        _is_nonempty(item) and item in _SCENARIO_IDS for item in scenarios
    ):
        raise ParityWorkloadError(f"pin {name!r} scenarios are missing/invalid")
    if not isinstance(environments, (list, tuple)) or not environments or not all(
        item in ("local", "hosted") for item in environments
    ):
        raise ParityWorkloadError(f"pin {name!r} environments are missing/invalid")

    edit = raw.get("edit")
    normalized_edit: Optional[Dict[str, Any]] = None
    if project == "nsh":
        if edit is None:
            raise ParityWorkloadError(
                "nsh pin requires two predetermined source-only edits"
            )
        normalized_edit = _normalize_edit(name, edit)
    elif project == "medium-pinned":
        if edit is not None:
            normalized_edit = _normalize_edit(name, edit)
    elif edit is not None:
        raise ParityWorkloadError(
            f"pin {name!r} must not carry edits outside the nsh/medium-pinned "
            "workloads"
        )

    return {
        "name": name,
        "workload": str(workload),
        "project": project,
        "origin": str(origin),
        "ref": str(ref),
        "commit": str(commit),
        "verified_ref": verified_ref,
        "verified_commit": verified_commit,
        "build_args": build_args,
        "scenarios": list(scenarios),
        "environments": list(environments),
        "edit": normalized_edit,
    }


def _normalize_edit(name: str, raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ParityWorkloadError(f"pin {name!r} edit spec is not an object")
    path = _validate_source_path(raw.get("path"))
    source_sha = raw.get("source_sha256")
    if not _is_sha(source_sha):
        raise ParityWorkloadError(
            f"pin {name!r} edit source_sha256 is missing/invalid"
        )
    edits = raw.get("edits")
    if not isinstance(edits, (list, tuple)) or len(edits) != 2:
        raise ParityWorkloadError(
            f"pin {name!r} requires exactly two predetermined edits"
        )
    normalized: List[Dict[str, str]] = []
    ids: List[str] = []
    appends: List[str] = []
    for index, edit in enumerate(edits):
        if not isinstance(edit, Mapping):
            raise ParityWorkloadError(f"pin {name!r} edit {index} is not an object")
        edit_id = edit.get("edit_id")
        append = edit.get("append")
        if not _is_nonempty(edit_id):
            raise ParityWorkloadError(f"pin {name!r} edit {index} id is missing")
        if not _is_nonempty(append):
            raise ParityWorkloadError(f"pin {name!r} edit {index} append is missing")
        if str(edit_id) in ids:
            raise ParityWorkloadError(f"pin {name!r} edit ids are not distinct")
        if str(append) in appends:
            raise ParityWorkloadError(f"pin {name!r} edit content is not distinct")
        ids.append(str(edit_id))
        appends.append(str(append))
        normalized.append({"edit_id": str(edit_id), "append": str(append)})
    return {"path": path, "source_sha256": str(source_sha), "edits": normalized}


def _validate_source_path(value: Any) -> str:
    if not _is_nonempty(value):
        raise ParityWorkloadError("source edit path is missing")
    text = str(value)
    if "\\" in text or "\x00" in text:
        raise ParityWorkloadError(f"source edit path is unsafe: {text!r}")
    pure = PurePosixPath(text)
    if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts):
        raise ParityWorkloadError(f"source edit path escapes the worktree: {text!r}")
    name = pure.name
    if name in _PROTECTED_NAMES or name.startswith("rust-toolchain"):
        raise ParityWorkloadError(
            f"source edit path is a manifest/config/toolchain file: {text!r}"
        )
    if ".cargo" in pure.parts:
        raise ParityWorkloadError(f"source edit path is in .cargo: {text!r}")
    if pure.suffix != ".rs":
        raise ParityWorkloadError(
            f"source edit path is not a Rust source file: {text!r}"
        )
    return text


def pin_for_run(
    manifest: Mapping[str, Any], scenario_id: str, run_id: str
) -> Dict[str, Any]:
    """Resolve the approved pin for exactly one parity scenario/run cell."""
    if not isinstance(manifest, Mapping) or not isinstance(
        manifest.get("pins"), Mapping
    ):
        raise ParityWorkloadError("pin manifest is not loaded/valid")
    try:
        spec = scenario_spec(scenario_id)
        run = next(run for run in scenario_runs(spec) if run["id"] == run_id)
    except (ValueError, StopIteration) as err:
        raise ParityWorkloadError(
            f"unknown parity cell {scenario_id!r}/{run_id!r}"
        ) from err
    pin = next(
        (
            value
            for value in manifest["pins"].values()
            if isinstance(value, Mapping) and value.get("project") == run["project"]
        ),
        None,
    )
    if pin is None:
        raise ParityWorkloadError(f"no pin covers project {run['project']!r}")
    if scenario_id not in pin.get("scenarios", ()):
        raise ParityWorkloadError(
            f"pin {pin.get('name')!r} is not admitted to scenario {scenario_id!r}"
        )
    if run["environment"] not in pin.get("environments", ()):
        raise ParityWorkloadError(
            f"pin {pin.get('name')!r} is not admitted to environment "
            f"{run['environment']!r}"
        )
    if pin.get("workload") != run["workload"]:
        raise ParityWorkloadError(
            f"pin workload {pin.get('workload')!r} does not match {run['workload']!r}"
        )
    return _deep(pin)


# ---------------------------------------------------------------------------
# Deterministic redaction and state pins
# ---------------------------------------------------------------------------


class _Redactor:
    def __init__(
        self,
        root: Path,
        *,
        origins: Sequence[str] = (),
        executables: Sequence[str] = (),
    ):
        pairs: List[Tuple[str, str]] = []

        def add(value: Optional[str], label: str) -> None:
            if not value:
                return
            text = str(value)
            pairs.append((text, label))
            try:
                pairs.append((str(Path(text).resolve()), label))
            except OSError:
                pass

        add(str(root), "<fixture-root>")
        add(os.environ.get("HOME"), "<home>")
        for origin in origins:
            if origin and not origin.startswith("https://"):
                add(origin, "<origin>")
        for executable in executables:
            if executable and os.path.isabs(executable):
                add(executable, "<executable>")
        self._pairs = sorted(
            {(value, label) for value, label in pairs if value},
            key=lambda item: len(item[0]),
            reverse=True,
        )

    def __call__(self, value: Any) -> str:
        text = str(value)
        for needle, label in self._pairs:
            text = text.replace(needle, label)
        return text

    def argv(self, argv: Sequence[str]) -> List[str]:
        return [self(part) for part in argv]


def _origin_identity(origin: str) -> str:
    if origin.startswith(("https://", "http://", "file://")):
        return origin
    path = Path(origin)
    try:
        resolved = str(path.resolve())
    except OSError:
        resolved = str(path)
    # A local test origin is a path, not evidence.  Hash it so the identity is
    # unique and deterministic without recording the caller's directory.
    return "local:" + sha256_bytes(resolved.encode("utf-8"))


def _origin_display(origin: str) -> str:
    if origin.startswith(("https://", "http://")):
        return origin
    if origin.startswith("file://"):
        return f"file:<origin>/{Path(origin[7:]).name}"
    return f"<origin>/{Path(origin).name}"


def _repo_sha256(pin: Mapping[str, Any]) -> str:
    return _digest(
        {
            "origin": _origin_identity(str(pin["origin"])),
            "ref": pin["ref"],
            "commit": pin["commit"],
        }
    )


def _state_pin(
    head_sha: str, relative_path: str, content_sha256: str, status_text: str
) -> str:
    return _digest(
        {
            "head_sha": head_sha,
            "path": relative_path,
            "content_sha256": content_sha256,
            "status_porcelain": status_text,
        }
    )


def _protected_status_paths(stdout: str) -> List[str]:
    paths: List[str] = []
    for line in stdout.splitlines():
        if len(line) < 4:
            continue
        raw = line[3:]
        if " -> " in raw:
            raw = raw.split(" -> ", 1)[1]
        path = raw.strip()
        if not path:
            continue
        pure = PurePosixPath(path)
        name = pure.name
        if (
            name in _PROTECTED_NAMES
            or name.startswith("rust-toolchain")
            or ".cargo" in pure.parts
        ):
            paths.append(path)
    return sorted(set(paths))


def _excerpt(value: Any, limit: int = 1400) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def _hook_ok(value: Any) -> bool:
    """Return true only for internally consistent affirmative hook evidence.

    An explicit success flag never overrides a contradictory non-zero or
    malformed exit code, a failed/stopped status, or a negative enable/execute
    flag.  Missing explicit evidence is not treated as success.
    """
    if value is True:
        return True
    if not isinstance(value, Mapping):
        return False
    if value.get("error") is not None or any(
        value.get(flag, False) is not False for flag in ("timed_out", "stopped", "failed")
    ):
        return False
    for flag in ("ok", "enabled", "executed"):
        if flag in value and value[flag] is not True:
            return False
    statuses = {
        "ok",
        "success",
        "succeeded",
        "completed",
        "complete",
        "installed",
        "warm",
        "quiesced",
    }
    if "status" in value:
        status = value["status"]
        if not isinstance(status, str) or status.lower() not in statuses:
            return False
    for key in ("exit_code", "returncode"):
        if key in value and (not _is_int(value[key]) or value[key] != 0):
            return False
    return any(key in value for key in ("ok", "status", "exit_code", "returncode"))


def _used_kb(value: Any) -> Optional[int]:
    if _is_int(value) and value >= 0:
        return value
    if isinstance(value, Mapping):
        for key in ("used_kb", "used"):
            candidate = value.get(key)
            if _is_int(candidate) and candidate >= 0:
                return candidate
    return None


def _executable_sha256(command: Sequence[str]) -> Optional[str]:
    first = str(command[0]) if command else ""
    candidate: Optional[Path] = None
    if os.sep in first or (os.altsep is not None and os.altsep in first):
        candidate = Path(first)
    else:
        found = shutil.which(first)
        if found:
            candidate = Path(found)
    if candidate is None or not candidate.is_file():
        return None
    try:
        return sha256_file(candidate)
    except OSError:
        return None


def _exact_executable(
    command: Sequence[str], label: str, *, expected_sha256: str
) -> Tuple[Path, str]:
    """Resolve a trusted command to exactly one executable and verify bytes.

    A command such as ``cargo +1.100.1`` is a rustup proxy/selector, not the
    measured compiler executable.  The driver accepts only a single command
    element, resolves it, and binds every subsequent invocation to that exact
    file and digest.  This is checked again immediately before each build, not
    only by a separate ``-vV`` probe.
    """
    if len(command) != 1 or not _is_nonempty(command[0]):
        raise ParityWorkloadError(
            f"{label} must name exactly one trusted executable, without "
            "rustup selectors or wrapper arguments"
        )
    first = str(command[0])
    candidate = Path(first) if os.sep in first or (
        os.altsep is not None and os.altsep in first
    ) else None
    if candidate is None:
        found = shutil.which(first)
        if not found:
            raise ParityWorkloadError(f"{label} executable cannot be resolved")
        candidate = Path(found)
    try:
        if candidate.is_symlink():
            candidate = candidate.resolve(strict=True)
        else:
            candidate = candidate.resolve(strict=True)
        info = os.stat(candidate)
    except OSError as err:
        raise ParityWorkloadError(f"{label} executable is unreadable: {err}") from err
    if not stat.S_ISREG(info.st_mode):
        raise ParityWorkloadError(f"{label} executable is not an ordinary file")
    actual = sha256_file(candidate)
    if actual != expected_sha256:
        raise ParityWorkloadError(
            f"{label} executable digest {actual} does not match the trusted "
            f"pinned digest {expected_sha256}"
        )
    return candidate, actual


def _approved_cell(workload: str, variant: int) -> Optional[Tuple[str, str]]:
    for spec in SCENARIOS:
        if spec["variant"] != variant:
            continue
        for run in scenario_runs(spec):
            if run["workload"] == workload:
                return str(spec["id"]), str(run["id"])
    return None


def _origin_matches(actual: str, expected: str) -> bool:
    if actual == expected:
        return True
    if expected.startswith(("https://", "http://")):
        return actual.rstrip("/") == expected.rstrip("/")
    actual_path = actual
    if actual_path.startswith("file://"):
        actual_path = actual_path[7:]
    try:
        return Path(actual_path).resolve() == Path(expected).resolve()
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Campaign driver
# ---------------------------------------------------------------------------


def run_campaign(
    root: os.PathLike,
    *,
    workload: str,
    pin: Mapping[str, Any],
    variant: int,
    runner: Callable[[Sequence[str], Path, Mapping[str, str], float], Mapping[str, Any]],
    cargo: Sequence[str],
    rustc: Sequence[str],
    toolchain: Mapping[str, Any],
    df: Callable[[], Any],
    guard: Callable[[str], Any],
    stage_hooks: Optional[Mapping[str, Callable[[], Any]]] = None,
    prior_nsh: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    git: Sequence[str] = ("git",),
    timeout_s: float = 1800.0,
    arm: Optional[str] = None,
    scenario_id: Optional[str] = None,
    run_id: Optional[str] = None,
    run_identity: Optional[str] = None,
    root_identity: Optional[str] = None,
    disk: Optional[Mapping[str, Any]] = None,
    volume: Optional[Mapping[str, Any]] = None,
    routes: Optional[Any] = None,
    build_routes: Optional[Any] = None,
    shared_routes: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run one origin-bound campaign and return deterministic evidence.

    ``runner(argv, cwd, env, timeout_s)`` must execute exactly the given argv
    and return a mapping with at least ``exit_code`` and usually ``stdout`` and
    ``stderr``.  Missing/malformed results are fail-closed.  ``df`` returns
    used KiB (an integer or a mapping with ``used_kb``); ``guard(name)`` returns
    affirmative guard evidence.  ``toolchain`` carries the trusted
    ``version``/``channel``/``arch``/``rustc_sha256``/``cargo_sha256`` and
    optionally the fork's independent ``cargo_version``.  ``cargo``/``rustc``
    must each name exactly one executable; every invocation is bound to the
    recorded digest, not just a separate version probe.  ``stage_hooks``
    supplies the guest-owned external ``install``, ``warm`` and ``quiesce``
    stages; nsh's ``warm`` stage is the five worktrees this driver builds, so
    nsh needs only install/quiesce hooks.  ``prior_nsh`` is required only for
    ``secondary-public`` and must be the exact same-arm result of the nsh
    campaign already present on the same live fixture root and measured volume.
    The official fork also requires runner-observed ``build`` and ``cache``
    routes with native directory IDs; ``cache`` is Cargo home's
    ``targets/shared-deps``. The driver uses that Cargo home and checks the
    actual metadata target/build paths without setting fork route overrides.
    """
    campaign = _CampaignRun(
        root,
        workload=workload,
        pin=pin,
        variant=variant,
        runner=runner,
        cargo=cargo,
        rustc=rustc,
        toolchain=toolchain,
        df=df,
        guard=guard,
        stage_hooks=stage_hooks,
        prior_nsh=prior_nsh,
        env=env,
        git=git,
        timeout_s=timeout_s,
        arm=arm,
        scenario_id=scenario_id,
        run_id=run_id,
        run_identity=run_identity,
        root_identity=root_identity,
        disk=disk if disk is not None else volume,
        routes=routes,
        build_routes=build_routes,
        shared_routes=shared_routes,
    )
    return campaign.execute()


def run_pinned_run(
    root: os.PathLike,
    *,
    scenario_id: str,
    run_id: str,
    pins: Mapping[str, Any],
    runner: Callable[[Sequence[str], Path, Mapping[str, str], float], Mapping[str, Any]],
    cargo: Sequence[str],
    rustc: Sequence[str],
    toolchain: Mapping[str, Any],
    df: Callable[[], Any],
    guard: Callable[[str], Any],
    stage_hooks: Optional[Mapping[str, Callable[[], Any]]] = None,
    prior_nsh: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    git: Sequence[str] = ("git",),
    timeout_s: float = 1800.0,
    arm: Optional[str] = None,
    run_identity: Optional[str] = None,
    root_identity: Optional[str] = None,
    disk: Optional[Mapping[str, Any]] = None,
    volume: Optional[Mapping[str, Any]] = None,
    routes: Optional[Any] = None,
    build_routes: Optional[Any] = None,
    shared_routes: Optional[Any] = None,
) -> Dict[str, Any]:
    """Resolve an approved scenario/run cell and run its pinned campaign."""
    pin = pin_for_run(pins, scenario_id, run_id)
    spec = scenario_spec(scenario_id)
    return run_campaign(
        root,
        workload=pin["workload"],
        pin=pin,
        variant=spec["variant"],
        runner=runner,
        cargo=cargo,
        rustc=rustc,
        toolchain=toolchain,
        df=df,
        guard=guard,
        stage_hooks=stage_hooks,
        prior_nsh=prior_nsh,
        env=env,
        git=git,
        timeout_s=timeout_s,
        arm=arm,
        scenario_id=scenario_id,
        run_id=run_id,
        run_identity=run_identity,
        root_identity=root_identity,
        disk=disk if disk is not None else volume,
        routes=routes,
        build_routes=build_routes,
        shared_routes=shared_routes,
    )


class _CampaignRun:
    def __init__(
        self,
        root: os.PathLike,
        *,
        workload: str,
        pin: Mapping[str, Any],
        variant: int,
        runner: Callable[..., Mapping[str, Any]],
        cargo: Sequence[str],
        rustc: Sequence[str],
        toolchain: Mapping[str, Any],
        df: Callable[[], Any],
        guard: Callable[[str], Any],
        stage_hooks: Optional[Mapping[str, Callable[[], Any]]],
        prior_nsh: Optional[Mapping[str, Any]],
        env: Optional[Mapping[str, str]],
        git: Sequence[str],
        timeout_s: float,
        arm: Optional[str],
        scenario_id: Optional[str],
        run_id: Optional[str],
        run_identity: Optional[str],
        root_identity: Optional[str],
        disk: Optional[Mapping[str, Any]],
        routes: Optional[Any],
        build_routes: Optional[Any],
        shared_routes: Optional[Any],
    ):
        self.requested_root = Path(root)
        self.workload = str(workload)
        self.input_pin = pin
        self.variant = variant
        self.runner = runner
        self.cargo = [str(part) for part in cargo]
        self.rustc = [str(part) for part in rustc]
        self.git = [str(part) for part in git]
        self.toolchain_input = toolchain
        self.df = df
        self.guard = guard
        self.stage_hooks = dict(stage_hooks or {})
        self.prior_input = prior_nsh
        self.env_input = env or {}
        self.timeout_s = timeout_s
        self.arm = str(arm) if _is_nonempty(arm) else None
        self.scenario_input = scenario_id
        self.run_input = run_id
        self.run_identity_input = run_identity
        self.root_identity_input = root_identity
        self.disk_input = disk
        self.routes_input = (
            routes
            if routes is not None
            else (build_routes if build_routes is not None else shared_routes)
        )

        self.root = self.requested_root
        self.scenario_id: Optional[str] = None
        self.run_id: Optional[str] = None
        self.run_identity: Optional[str] = None
        self.root_identity: Optional[str] = None
        self.root_path_sha256: Optional[str] = None
        self.disk: Dict[str, Any] = {}
        self.build_routes: List[Dict[str, Any]] = []
        self.fork_targets: Dict[str, Dict[str, Any]] = {}
        self.fork_cargo_home: Optional[Path] = None
        self.cargo_path: Optional[Path] = None
        self.rustc_path: Optional[Path] = None
        self.pin: Optional[Dict[str, Any]] = None
        self.toolchain: Optional[Dict[str, Any]] = None
        self.redactor: Optional[_Redactor] = None
        self.issues: List[str] = []
        self.commands: List[Dict[str, Any]] = []
        self.guards: List[Dict[str, Any]] = []
        self.stages: List[Dict[str, Any]] = []
        self.checkpoints: List[Dict[str, Any]] = []
        self.campaign: Dict[str, Any] = {
            "variant": variant,
            "pinned_commit": None,
            "worktrees": [],
            "build_sequence": [],
        }
        self.source: Optional[Dict[str, Any]] = None
        self.prior_summary: Optional[Dict[str, Any]] = None
        self.df_baseline: Optional[int] = None
        self.final_used: Optional[int] = None
        self.abort_status: Optional[str] = None
        self._layouts: Dict[str, Dict[str, Path]] = {}
        self._origin_lock_sha256: Optional[str] = None
        self._base_env: Optional[Dict[str, str]] = None
        self._git_argv: List[str] = []
        self._started_unix_ms = now_unix_ms()

    # -- top-level ---------------------------------------------------------

    def execute(self) -> Dict[str, Any]:
        try:
            self._validate_inputs()
            self._build_redactor()
            self._validate_root()
            self._build_git_argv()
            if self.workload == SECONDARY_WORKLOAD:
                self._run_secondary()
            elif self.workload == NSH_WORKLOAD:
                self._run_nsh()
            elif self.workload == MEDIUM_WORKLOAD:
                self._run_medium()
            else:
                self._fail("blocked", f"unsupported workload {self.workload!r}")
            self._check_directory(self.root, "live run root", self.disk["root_directory_id"])
            self._verify_shared_routes()
            for route in self.fork_targets.values():
                self._check_directory(route["path"], "fork target", route["directory_id"])
        except _Abort as err:
            self.abort_status = _worse(self.abort_status, err.status)
        except Exception as err:  # unexpected implementation failure is unproven
            self._add_issue(f"unexpected {type(err).__name__}: {err}")
            self.abort_status = _worse(self.abort_status, "unproven")
        self._finalize_checks()
        return self._result()

    # -- input validation --------------------------------------------------

    def _validate_inputs(self) -> None:
        try:
            self.workload = _workload_key(self.workload)
        except ParityWorkloadError as err:
            self._fail("blocked", str(err))
        if not isinstance(self.input_pin, Mapping):
            self._fail("blocked", "pin is not an object")
        if self.workload not in WORKLOADS:
            self._fail("blocked", f"unknown workload {self.workload!r}")
        try:
            self.pin = _normalize_pin(
                str(self.input_pin.get("name") or self.workload),
                self.input_pin,
                public_only=False,
            )
        except ParityWorkloadError as err:
            self._fail("blocked", str(err))
        if self.pin["workload"] != self.workload:
            self._fail(
                "blocked",
                f"pin workload {self.pin['workload']!r} does not match {self.workload!r}",
            )
        if not _is_int(self.variant) or self.variant < 0:
            self._fail("blocked", "campaign variant is invalid")
        if not callable(self.runner):
            self._fail("unproven", "command runner callback is missing")
        if not callable(self.df):
            self._fail("unproven", "df callback is missing")
        if not callable(self.guard):
            self._fail(
                "unproven", "guard callback is missing; missing guards cannot pass"
            )
        if not self.cargo or not all(_is_nonempty(part) for part in self.cargo):
            self._fail("blocked", "trusted Cargo argv is missing")
        if not self.rustc or not all(_is_nonempty(part) for part in self.rustc):
            self._fail("blocked", "trusted rustc argv is missing")
        if not self.git or not all(_is_nonempty(part) for part in self.git):
            self._fail("blocked", "Git argv is missing")
        if not _is_number(self.timeout_s) or self.timeout_s <= 0:
            self._fail("blocked", "command timeout is invalid")
        if not isinstance(self.env_input, Mapping):
            self._fail("blocked", "environment override is not an object")
        if not isinstance(self.stage_hooks, Mapping):
            self._fail("blocked", "stage hooks are not an object")
        if self.arm is not None and self.arm not in ARMS:
            aliases = {
                "positive": ARM_POSITIVE,
                "positive-reference": ARM_POSITIVE,
                "positive_reference": ARM_POSITIVE,
                "official-fork": ARM_POSITIVE,
                "control": "native",
            }
            self.arm = aliases.get(self.arm.lower(), self.arm)
        if self.arm is not None and self.arm not in ARMS:
            self._fail("blocked", f"unknown parity arm {self.arm!r}")
        if self.disk_input is not None and not isinstance(self.disk_input, Mapping):
            self._fail("blocked", "disk/volume evidence is not an object")
        if self.routes_input is not None and not isinstance(
            self.routes_input, (list, tuple, Mapping)
        ):
            self._fail("blocked", "shared build route evidence is malformed")

        # Resolve the one approved scenario/run cell for this variant.  A pin
        # and a campaign are never allowed to run outside the approved matrix
        # cell, and scenario 3's handoff can then be bound to that exact cell.
        cell = _approved_cell(self.workload, self.variant)
        if cell is None:
            self._fail(
                "blocked",
                f"workload {self.workload!r} is not approved for variant "
                f"{self.variant!r}",
            )
        self.scenario_id, self.run_id = cell
        for provided, expected, label in (
            (self.scenario_input, self.scenario_id, "scenario"),
            (self.run_input, self.run_id, "run"),
        ):
            if provided is None:
                continue
            if not _is_nonempty(provided) or str(provided) != expected:
                self._fail(
                    "blocked",
                    f"provided {label} {provided!r} is not the approved "
                    f"{expected!r} for variant {self.variant!r}",
                )
        self.run_identity = (
            str(self.run_identity_input)
            if _is_nonempty(self.run_identity_input)
            else _digest(
                {
                    "scenario": self.scenario_id,
                    "run": self.run_id,
                    "variant": self.variant,
                    "arm": self.arm,
                    "workload": self.workload,
                }
            )
        )

        raw_toolchain = self.toolchain_input
        if not isinstance(raw_toolchain, Mapping):
            self._fail("blocked", "toolchain identity is missing")
        version = raw_toolchain.get("version")
        channel = raw_toolchain.get("channel")
        arch = raw_toolchain.get("arch")
        rustc_sha = raw_toolchain.get("rustc_sha256")
        cargo_sha = raw_toolchain.get("cargo_sha256")
        cargo_version = raw_toolchain.get("cargo_version")
        if cargo_version is None:
            cargo_version = raw_toolchain.get("cargo_release")
        if not _version_matches(version):
            self._fail(
                "blocked",
                f"toolchain version {version!r} is not pinned {PINNED_TOOLCHAIN}",
            )
        if str(channel or "").lower() != PINNED_TOOLCHAIN_CHANNEL:
            self._fail(
                "blocked",
                f"toolchain channel {channel!r} is not {PINNED_TOOLCHAIN_CHANNEL}",
            )
        if not _is_nonempty(arch):
            self._fail("blocked", "toolchain architecture is missing")
        if not _is_sha(rustc_sha):
            self._fail("blocked", "exact rustc binary digest is missing/invalid")
        if not _is_sha(cargo_sha):
            self._fail(
                "blocked",
                "exact Cargo/fork executable digest is missing/invalid",
            )
        if cargo_version is not None and not (
            isinstance(cargo_version, str)
            and _CARGO_RELEASE_RE.fullmatch(cargo_version)
        ):
            self._fail("blocked", "Cargo release identity is malformed")
        # Bind the exact trusted executables now and again before every build.
        try:
            self.rustc_path, _ = _exact_executable(
                self.rustc, "rustc", expected_sha256=str(rustc_sha)
            )
            self.cargo_path, _ = _exact_executable(
                self.cargo, "Cargo", expected_sha256=str(cargo_sha)
            )
        except ParityWorkloadError as err:
            self._fail("blocked", str(err))
        self.cargo = [str(self.cargo_path)]
        self.rustc = [str(self.rustc_path)]
        self.toolchain = {
            "version": str(version),
            "channel": str(channel).lower(),
            "arch": str(arch),
            "rustc_sha256": str(rustc_sha),
            "cargo_sha256": str(cargo_sha),
            "cargo_version": str(cargo_version) if cargo_version else None,
        }

        if self.workload == SECONDARY_WORKLOAD and not isinstance(
            self.prior_input, Mapping
        ):
            self._fail(
                "blocked",
                "secondary-public requires the exact recorded prior nsh campaign",
            )
        if self.workload != SECONDARY_WORKLOAD and self.prior_input is not None:
            self._fail(
                "blocked",
                "prior nsh evidence is only meaningful for secondary-public",
            )

    def _validate_root(self) -> None:
        root = self.requested_root
        if not str(root):
            self._fail("blocked", "fixture root is missing")
        if root.exists() or root.is_symlink():
            try:
                info = os.lstat(root)
            except OSError as err:
                self._fail("blocked", f"fixture root is unreadable: {err}")
            if stat.S_ISLNK(info.st_mode):
                self._fail("blocked", "fixture root is a symlink")
            if not stat.S_ISDIR(info.st_mode):
                self._fail("blocked", "fixture root is not a directory")
        else:
            try:
                root.mkdir(parents=True, exist_ok=False)
                os.chmod(root, 0o700)
            except OSError as err:
                self._fail("blocked", f"cannot create fresh fixture root: {err}")
        try:
            resolved = root.resolve(strict=True)
        except OSError as err:
            self._fail("blocked", f"fixture root does not resolve: {err}")
        if resolved == Path("/") or resolved == Path.home():
            self._fail("blocked", "fixture root must be a dedicated disposable root")
        # macOS pre-creates /var -> /private/var.  The root itself was required
        # above not to be a symlink; using its resolved real path keeps every
        # subsequent containment check exact without rejecting the caller's
        # ordinary temp path spelling.
        self.root = resolved
        try:
            root_info = os.stat(self.root)
        except OSError as err:
            self._fail("blocked", f"fixture root cannot be measured: {err}")
        self.root_path_sha256 = sha256_bytes(str(self.root).encode("utf-8"))
        self.disk = self._measured_disk(root_info)
        if self.root_identity_input is not None:
            if not _is_nonempty(self.root_identity_input):
                self._fail("blocked", "provided root identity is malformed")
            self.root_identity = str(self.root_identity_input)
        else:
            self.root_identity = self.disk["root_directory_id"]
        self._normalize_routes(root_info)
        if self.workload != SECONDARY_WORKLOAD:
            try:
                entries = list(self.root.iterdir())
            except OSError as err:
                self._fail("blocked", f"fixture root is unreadable: {err}")
            declared_route_paths = [
                Path(str(route["path"])) for route in self.build_routes
            ]
            unexpected: List[Path] = []
            for entry in entries:
                if any(
                    route_path == entry or route_path.is_relative_to(entry)
                    for route_path in declared_route_paths
                ):
                    continue
                unexpected.append(entry)
            if unexpected:
                self._fail("blocked", "fixture root is not fresh/empty")
        else:
            nsh_dir = self.root / "nsh"
            if not nsh_dir.is_dir() or nsh_dir.is_symlink():
                self._fail(
                    "blocked",
                    "secondary-public requires the same disk's recorded nsh campaign",
                )

    def _measured_disk(self, root_info: os.stat_result) -> Dict[str, Any]:
        raw = self.disk_input or {}
        if not isinstance(raw, Mapping):
            self._fail("blocked", "disk/volume evidence is not an object")
        explicit_volume = raw.get("volume_id")
        if explicit_volume is None:
            explicit_volume = raw.get("volume_identity")
        if explicit_volume is None:
            explicit_volume = raw.get("volume")
        if isinstance(explicit_volume, Mapping):
            explicit_volume = explicit_volume.get("id")
        if explicit_volume is not None and not _is_nonempty(explicit_volume):
            self._fail("blocked", "disk volume identity is malformed")
        volume_id = (
            str(explicit_volume)
            if _is_nonempty(explicit_volume)
            else f"device:{root_info.st_dev}"
        )
        mount_path = raw.get("mount_path")
        measured_mount: Optional[Path] = None
        if mount_path is not None:
            if not _is_nonempty(mount_path):
                self._fail("blocked", "disk mount path is malformed")
            candidate = Path(str(mount_path))
            if not candidate.is_absolute():
                self._fail("blocked", "disk mount path is not absolute")
            try:
                candidate = candidate.resolve(strict=True)
                stat_info = os.stat(candidate)
            except OSError as err:
                self._fail("blocked", f"disk mount path is unreadable: {err}")
            if not stat.S_ISDIR(stat_info.st_mode):
                self._fail("blocked", "disk mount path is not a directory")
            if stat_info.st_dev != root_info.st_dev or not self.root.is_relative_to(candidate):
                self._fail(
                    "blocked",
                    "fixture root is not on the supplied measured mount/device",
                )
            measured_mount = candidate
        if raw.get("dedicated") is not True:
            self._fail(
                "blocked",
                "dedicated measured volume evidence is missing/not affirmative",
            )
        if raw.get("measured") is not True and raw.get("all_writes_measured") is not True:
            self._fail(
                "blocked",
                "dedicated measured volume evidence is missing/not affirmative",
            )
        return {
            "volume_id": volume_id,
            "device": int(root_info.st_dev),
            "root_directory_id": f"{root_info.st_dev}:{root_info.st_ino}",
            "dedicated": True,
            "measured": True,
            "mount_path": str(measured_mount) if measured_mount is not None else None,
        }

    def _normalize_routes(self, root_info: os.stat_result) -> None:
        raw = self.routes_input
        if raw is None:
            if self.arm == ARM_POSITIVE:
                self._fail("blocked", "official fork requires shared build and cache route evidence")
            return
        if isinstance(raw, Mapping):
            entries = raw.get("entries")
            if entries is None:
                entries = raw.get("routes")
            if entries is None:
                entries = [raw]
            controlled_container = (
                raw.get("controlled_by_runner") is True
                or raw.get("runner_controlled") is True
                or raw.get("controlled") is True
                or str(raw.get("evidence_source") or "").lower()
                in {"runner", "controlled-runner", "ci-runner"}
                or (
                    isinstance(self.disk_input, Mapping)
                    and (
                        self.disk_input.get("controlled_by_runner") is True
                        or self.disk_input.get("runner_controlled") is True
                        or self.disk_input.get("controlled") is True
                    )
                )
            )
            measured_container = (
                raw.get("measured") is True
                or raw.get("on_measured_volume") is True
            )
            volume_container = raw.get("volume_id")
            if isinstance(volume_container, Mapping):
                volume_container = volume_container.get("id")
        elif isinstance(raw, (list, tuple)):
            entries = list(raw)
            controlled_container = False
            measured_container = False
            volume_container = None
        else:
            self._fail("blocked", "shared build route evidence is malformed")
        if not isinstance(entries, (list, tuple)) or not entries:
            self._fail("blocked", "shared build route evidence is empty")
        if self.arm != ARM_POSITIVE and any(
            isinstance(entry, Mapping) and entry.get("shared") is True
            for entry in entries
        ):
            self._fail(
                "blocked",
                "shared build/cache routes are only permitted for the official "
                "fork arm; stock route restrictions still apply",
            )
        seen_kinds: List[str] = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, Mapping):
                self._fail("blocked", f"shared route {index} is not an object")
            kind = str(entry.get("kind") or "").strip()
            if kind not in {"target", "build", "cache"}:
                self._fail("blocked", f"shared route {index} kind is invalid")
            if kind in seen_kinds:
                self._fail("blocked", f"shared route kind {kind!r} is repeated")
            seen_kinds.append(kind)
            if self.arm == ARM_POSITIVE and (
                kind not in {"build", "cache"} or entry.get("shared") is not True
            ):
                self._fail("blocked", "fork requires shared build/cache and per-worktree targets")
            if (entry.get("arm", self.arm) != self.arm
                or not isinstance(entry.get("shared"), bool)):
                self._fail("blocked", f"shared route {kind!r} arm or shared flag is invalid")
            controlled = (
                entry.get("controlled_by_runner") is True
                or entry.get("runner_controlled") is True
                or entry.get("controlled") is True
                or str(entry.get("evidence_source") or "").lower()
                in {"runner", "controlled-runner", "ci-runner"}
                or controlled_container
            )
            if not controlled or entry.get("controlled_by_runner", True) is not True:
                self._fail(
                    "blocked",
                    f"shared route {kind!r} lacks controlled runner evidence",
                )
            measured = (
                entry.get("measured") is True
                or entry.get("on_measured_volume") is True
                or entry.get("inside_measured_volume") is True
                or entry.get("inside_dedicated_volume") is True
                or measured_container
            )
            if not measured or entry.get("measured", True) is not True:
                self._fail(
                    "blocked",
                    f"shared route {kind!r} is not proven on the measured volume",
                )
            path_value = (
                entry.get("path")
                or entry.get("directory")
                or entry.get("dir")
            )
            if not _is_nonempty(path_value):
                self._fail("blocked", f"shared route {kind!r} path is missing")
            candidate = Path(str(path_value))
            if not candidate.is_absolute():
                self._fail("blocked", f"shared route {kind!r} path is not absolute")
            if candidate.is_symlink():
                self._fail("blocked", f"shared route {kind!r} path is a symlink")
            try:
                candidate = candidate.resolve(strict=True)
                info = os.stat(candidate)
            except OSError as err:
                self._fail(
                    "blocked", f"shared route {kind!r} path is unreadable: {err}"
                )
            if not stat.S_ISDIR(info.st_mode):
                self._fail("blocked", f"shared route {kind!r} is not a directory")
            allowed_roots = [self.root]
            if self.disk.get("mount_path"):
                allowed_roots.append(Path(str(self.disk["mount_path"])))
            if not any(candidate.is_relative_to(root_path) for root_path in allowed_roots):
                self._fail(
                    "blocked",
                    f"shared route {kind!r} is outside the dedicated measured volume",
                )
            if info.st_dev != root_info.st_dev:
                self._fail(
                    "blocked",
                    f"shared route {kind!r} is on a different volume/device",
                )
            route_volume = entry.get("volume_id")
            if isinstance(route_volume, Mapping):
                route_volume = route_volume.get("id")
            if route_volume is None:
                route_volume = volume_container
            if not _is_nonempty(route_volume):
                self._fail(
                    "blocked", f"shared route {kind!r} volume identity is missing"
                )
            if str(route_volume) != self.disk["volume_id"]:
                self._fail(
                    "blocked",
                    f"shared route {kind!r} volume identity does not match the "
                    "measured disk volume",
                )
            if volume_container is not None and route_volume != volume_container:
                self._fail("blocked", f"shared route {kind!r} contradicts its container volume")
            directory_id = (
                entry.get("directory_id")
                or entry.get("directory_identity")
                or entry.get("dir_id")
            )
            if not _is_nonempty(directory_id):
                self._fail(
                    "blocked", f"shared route {kind!r} directory identity is missing"
                )
            actual_directory_id = f"{info.st_dev}:{info.st_ino}"
            if str(directory_id) != actual_directory_id:
                self._fail(
                    "blocked",
                    f"shared route {kind!r} directory identity does not match "
                    "the measured directory",
                )
            if entry.get("shared") is True:
                self.build_routes.append(
                    {
                        "kind": kind,
                        "shared": True,
                        "path": candidate,
                        "volume_id": self.disk["volume_id"],
                        "directory_id": actual_directory_id,
                        "controlled_by_runner": True,
                        "measured": True,
                    }
                )
        if self.arm == ARM_POSITIVE:
            build = self._route_path("build")
            cache = self._route_path("cache")
            if build is None or cache is None:
                self._fail("blocked", "official fork requires shared build and cache route evidence")
            if (cache.name != "shared-deps" or cache.parent.name != "targets"
                or build.parent != cache.parent or build == cache):
                self._fail("blocked", "fork project build and shared-deps cache routes must be distinct under Cargo home's targets")
            self.fork_cargo_home = cache.parent.parent
            configured_home = self.env_input.get("CARGO_HOME")
            if configured_home is not None and (
                not _is_nonempty(configured_home)
                or not Path(configured_home).is_absolute()
                or Path(configured_home).resolve() != self.fork_cargo_home
            ):
                self._fail("blocked", "runner Cargo home disagrees with the shared-deps cache route")
            self._check_directory(self.fork_cargo_home, "fork Cargo home")
            self._verify_shared_routes()

    def _check_directory(self, path: Path, label: str, expected_id: Optional[str] = None) -> str:
        try:
            info = path.lstat()
            canonical = path.resolve(strict=True)
        except (OSError, ValueError, RuntimeError) as err:
            self._fail("blocked", f"{label} directory is unreadable: {err}")
        actual_id = f"{info.st_dev}:{info.st_ino}"
        if (not stat.S_ISDIR(info.st_mode) or canonical != path
            or info.st_dev != self.disk["device"]
            or (expected_id is not None and actual_id != expected_id)):
            self._fail("blocked", f"{label} directory identity or measured device disagrees")
        return actual_id

    def _verify_shared_routes(self) -> None:
        for route in self.build_routes:
            self._check_directory(route["path"], f"fork {route['kind']}", route["directory_id"])

    def _build_redactor(self) -> None:
        assert self.pin is not None
        self.redactor = _Redactor(
            self.root,
            origins=[str(self.pin["origin"])],
            executables=[self.cargo[0], self.rustc[0], self.git[0]],
        )

    def _build_git_argv(self) -> None:
        # Never let a caller hook or routing setting decide what the fixture
        # reads or writes.
        self._git_argv = [
            self.git[0],
            "-c",
            f"core.hooksPath={os.devnull}",
            *self.git[1:],
        ]

    # -- issues and status -------------------------------------------------

    def _add_issue(self, message: Any) -> None:
        text = self.redactor(message) if self.redactor else str(message)
        self.issues.append(text)

    def _fail(self, status: str, message: Any) -> None:
        self._add_issue(message)
        self.abort_status = _worse(self.abort_status, status)
        raise _Abort(status, str(message))

    def _require(self, condition: bool, message: str) -> None:
        if not condition:
            self._add_issue(message)

    def _finalize_checks(self) -> None:
        if self.pin is None or self.abort_status is not None:
            # A fail-closed abort keeps the partial evidence and its root-cause
            # issue; structural completeness is checked only for a run that did
            # not terminate early.
            return
        workload_contract_spec = workload_contract(self.workload, self.variant)
        expected_worktrees = int(workload_contract_spec["worktrees"])
        self._require(
            len(self.campaign["worktrees"]) == expected_worktrees,
            f"campaign requires exactly {expected_worktrees} worktrees",
        )
        ids = [entry.get("id") for entry in self.campaign["worktrees"]]
        self._require(
            len(ids) == len(set(ids)),
            "campaign worktrees are not distinct",
        )
        for entry in self.campaign["worktrees"]:
            self._require(
                _is_commit(entry.get("head_sha")),
                f"worktree {entry.get('id')!r} head is not a full commit",
            )
            self._require(
                entry.get("built") is True,
                f"worktree {entry.get('id')!r} build is not recorded",
            )
            self._require(
                _is_number(entry.get("build_elapsed_ms"))
                and entry["build_elapsed_ms"] >= 0,
                f"worktree {entry.get('id')!r} elapsed is invalid",
            )
            self._require(
                _is_sha(entry.get("lock_sha256")),
                f"worktree {entry.get('id')!r} locked dependency digest is invalid",
            )
            if _is_commit(self.pin["commit"]) and entry.get("head_sha") != self.pin["commit"]:
                self._add_issue(
                    f"worktree {entry.get('id')!r} does not build the same pinned commit"
                )
        if "second_worktree_index" in workload_contract_spec:
            self._finalize_second_worktree()
        else:
            self._require(
                "second_worktree" not in self.campaign,
                "non-nsh campaign must not carry second-worktree edits",
            )

        expected_sequence = tuple(workload_contract_spec["build_sequence"])
        self._require(
            len(self.campaign["build_sequence"]) == len(expected_sequence),
            f"ordered build sequence must contain {expected_sequence}",
        )
        for index, item in enumerate(self.campaign["build_sequence"]):
            if index >= len(expected_sequence):
                break
            self._require(
                item.get("project") == expected_sequence[index],
                f"build sequence position {index} must be {expected_sequence[index]!r}",
            )
            self._require(
                _is_sha(item.get("repo_sha256")),
                f"build sequence item {index} repository id is invalid",
            )
            self._require(
                _is_commit(item.get("commit")),
                f"build sequence item {index} commit is invalid",
            )
            self._require(
                _is_int(item.get("started_unix_ms"))
                and _is_int(item.get("ended_unix_ms"))
                and item["ended_unix_ms"] >= item["started_unix_ms"],
                f"build sequence item {index} timestamps are invalid",
            )
            self._require(
                _is_number(item.get("elapsed_ms")) and item["elapsed_ms"] >= 0,
                f"build sequence item {index} elapsed is invalid",
            )
        if workload_contract_spec.get("requires_distinct_repos"):
            sequence = self.campaign["build_sequence"]
            if len(sequence) >= 2:
                first, second = sequence[0], sequence[1]
                self._require(
                    first.get("repo_sha256") != second.get("repo_sha256"),
                    "nsh and the second public project are not distinct repositories",
                )
                self._require(
                    first.get("commit") != second.get("commit"),
                    "nsh and the second public project do not build distinct commits",
                )
                if _is_commit(self.pin["commit"]):
                    self._require(
                        second.get("commit") == self.pin["commit"],
                        "second public build commit does not match its pinned commit",
                    )
                if _is_int(first.get("ended_unix_ms")) and _is_int(
                    second.get("started_unix_ms")
                ):
                    self._require(
                        first["ended_unix_ms"] <= second["started_unix_ms"],
                        "nsh build did not complete before the second public project build",
                    )

        expected_stages = tuple(workload_contract_spec["stage_keys"])
        names = tuple(stage.get("name") for stage in self.stages)
        self._require(
            names == expected_stages,
            f"stage keys must be {expected_stages} in order; got {names}",
        )
        for stage in self.stages:
            self._require(
                _is_nonempty(stage.get("name"))
                and _is_number(stage.get("elapsed_ms"))
                and stage["elapsed_ms"] >= 0,
                "stage entry has an invalid name or elapsed_ms",
            )

        expected_checkpoints = tuple(workload_contract_spec["checkpoint_keys"])
        checkpoint_names = tuple(item.get("name") for item in self.checkpoints)
        self._require(
            checkpoint_names == expected_checkpoints,
            f"checkpoint keys must be {expected_checkpoints} in order; "
            f"got {checkpoint_names}",
        )
        for item in self.checkpoints:
            self._require(
                _is_int(item.get("used_kb")) and item["used_kb"] >= 0,
                f"checkpoint {item.get('name')!r} used KiB is invalid",
            )
        if self.checkpoints and _is_int(self.checkpoints[0].get("used_kb")):
            self._require(
                self.checkpoints[0]["used_kb"] == self.df_baseline,
                "pre-install checkpoint does not match the baseline df used",
            )
        if self.checkpoints and _is_int(self.checkpoints[-1].get("used_kb")):
            self._require(
                self.checkpoints[-1]["used_kb"] == self.final_used,
                "final-quiescence checkpoint does not match actual final df used",
            )

    def _finalize_second_worktree(self) -> None:
        second = self.campaign.get("second_worktree")
        if not isinstance(second, Mapping):
            self._add_issue("second-worktree edit evidence is missing")
            return
        worktrees = self.campaign["worktrees"]
        if len(worktrees) >= 2:
            self._require(
                second.get("worktree_id") == worktrees[1].get("id"),
                "second-worktree identity does not match the second of five worktrees",
            )
        original = second.get("original_content_sha256")
        original_pin = second.get("original_state_pin")
        self._require(_is_sha(original), "second-worktree pristine content digest is invalid")
        self._require(_is_nonempty(original_pin), "second-worktree pristine state pin is missing")
        edits = second.get("edits")
        if not isinstance(edits, (list, tuple)) or len(edits) != 2:
            self._add_issue("second-worktree requires exactly two distinct core edits")
            edits = []
        previous_after = original
        seen_ids: List[str] = []
        seen_after: List[str] = []
        seen_pins: List[str] = []
        for index, edit in enumerate(edits):
            if not isinstance(edit, Mapping):
                self._add_issue(f"core edit {index} is not an object")
                continue
            edit_id = edit.get("edit_id")
            self._require(_is_nonempty(edit_id), f"core edit {index} identity is missing")
            if _is_nonempty(edit_id):
                self._require(edit_id not in seen_ids, f"core edit {edit_id!r} is not distinct")
                seen_ids.append(str(edit_id))
            self._require(edit.get("core") is True, f"core edit {index} is not a core edit")
            before = edit.get("before_sha256")
            after = edit.get("after_sha256")
            state_pin = edit.get("state_pin_after")
            self._require(
                _is_sha(before) and _is_sha(after),
                f"core edit {index} content digests are invalid",
            )
            if _is_sha(before) and _is_sha(after):
                self._require(before != after, f"core edit {index} does not change content")
                if _is_sha(previous_after):
                    self._require(
                        before == previous_after,
                        f"core edit {index} does not apply to the preceding content state",
                    )
                self._require(after not in seen_after, f"core edit {index} is not distinct")
                seen_after.append(after)
            self._require(_is_nonempty(state_pin), f"core edit {index} state pin is missing")
            if _is_nonempty(state_pin):
                self._require(
                    state_pin != original_pin and state_pin not in seen_pins,
                    f"core edit {index} state pin does not prove a changed state",
                )
                seen_pins.append(str(state_pin))
            self._require(edit.get("built") is True, f"core edit {index} build is not recorded")
            self._require(
                _is_number(edit.get("build_elapsed_ms"))
                and edit["build_elapsed_ms"] >= 0,
                f"core edit {index} build elapsed is invalid",
            )
            previous_after = after
        revert = second.get("revert")
        if not isinstance(revert, Mapping):
            self._add_issue("second-worktree revert evidence is missing")
            revert = {}
        self._require(revert.get("reverted") is True, "second-worktree revert is not recorded")
        restored = revert.get("restored_content_sha256")
        restored_pin = revert.get("restored_state_pin")
        self._require(_is_sha(restored), "second-worktree restored content digest is invalid")
        if _is_sha(restored) and _is_sha(original):
            self._require(
                restored == original,
                "second-worktree restored content does not match the pristine state",
            )
        self._require(_is_nonempty(restored_pin), "second-worktree restored state pin is missing")
        if _is_nonempty(restored_pin) and _is_nonempty(original_pin):
            self._require(
                restored_pin == original_pin,
                "second-worktree restored state pin does not match the pristine state",
            )
        self._require(
            _is_number(revert.get("build_elapsed_ms"))
            and revert["build_elapsed_ms"] >= 0,
            "second-worktree revert build elapsed is invalid",
        )

    # -- environment and commands -----------------------------------------

    def _base_environment(self) -> Dict[str, str]:
        if self._base_env is not None:
            return dict(self._base_env)
        env = dict(os.environ)
        env.update(
            {
                str(key): str(value)
                for key, value in self.env_input.items()
                if value is not None
            }
        )
        for key in _GIT_ROUTING_ENV + _CARGO_ROUTING_ENV:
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
                "CARGO_TERM_COLOR": "never",
                "CARGO_TERM_PROGRESS_WHEN": "never",
                "CARGO_NET_RETRY": "0",
                "NO_COLOR": "1",
                "RUST_BACKTRACE": "1",
                "RUSTUP_AUTO_INSTALL": "0",
                "RUSTC": str(self.rustc_path),
                "CARGO_BUILD_RUSTC": str(self.rustc_path),
            }
        )
        # Empty direct variables override both Cargo configuration wrappers.
        env.update(dict.fromkeys(_RUSTC_WRAPPER_ENV, ""))
        if self.arm == ARM_POSITIVE:
            for key in ("CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL", "CARGO_SHARED_DEPS",
                        "CARGO_SHARE_WORKSPACE_UNITS", "__CARGO_FORK_DEFAULTS_OPT_OUT",
                        "__CARGO_FORK_SELF_UPDATE"):
                env.pop(key, None)
            env["CARGO_FORK_AUTO_UPDATE"] = "0"
            env["CARGO_HOME"] = str(self.fork_cargo_home)
        else:
            env["CARGO_INCREMENTAL"] = "0"
        # This driver performs no Cargo network I/O: the dedicated runner must
        # pre-populate the trusted Cargo cache/toolchain.  The only network
        # action is the explicit read-only public git fetch below.
        env["CARGO_NET_OFFLINE"] = "true"
        self._base_env = env
        return dict(env)

    def _route_path(self, kind: str) -> Optional[Path]:
        for route in self.build_routes:
            if route.get("kind") == kind:
                return Path(str(route["path"]))
        return None

    def _target_for(self, worktree: Mapping[str, Any]) -> Path:
        return Path(worktree["path"]) / "target"

    def _cargo_environment(self, worktree: Mapping[str, Any]) -> Dict[str, str]:
        env = self._base_environment()
        if self.arm == ARM_POSITIVE:
            return env  # Setting target-dir/build-dir can turn off fork sharing.
        target = self._target_for(worktree)
        env.update(
            {
                "CARGO_TARGET_DIR": str(target),
                "CARGO_BUILD_BUILD_DIR": str(target),
            }
        )
        return env

    def _cwd_label(self, cwd: Path) -> str:
        try:
            relative = cwd.resolve().relative_to(self.root)
        except (OSError, ValueError):
            return "<external>"
        text = str(relative)
        return "." if text in ("", ".") else text

    def _run_command(
        self,
        argv: Sequence[str],
        cwd: Path,
        purpose: str,
        *,
        env: Optional[Mapping[str, str]] = None,
        need_stdout: bool = False,
        cargo_build: bool = False,
    ) -> Dict[str, Any]:
        redactor = self.redactor or _Redactor(self.root)
        command_env = dict(env or self._base_environment())
        for key in _RUSTC_WRAPPER_ENV:
            if command_env.get(key) != "":
                self._fail(
                    "blocked",
                    f"wrapper substitution {key!r} is present in the build environment",
                )
        expected_executable_sha: Optional[str] = None
        executable_sha: Optional[str] = None
        if argv:
            first = str(argv[0])
            if first == str(self.cargo_path):
                expected_executable_sha = str(self.toolchain["cargo_sha256"])
            elif first == str(self.rustc_path):
                expected_executable_sha = str(self.toolchain["rustc_sha256"])
        if expected_executable_sha is not None:
            try:
                actual_executable_sha = sha256_file(Path(str(argv[0])))
            except OSError as err:
                self._fail(
                    "blocked",
                    f"{purpose} trusted executable is unreadable: {err}",
                )
            if actual_executable_sha != expected_executable_sha:
                self._fail(
                    "blocked",
                    f"{purpose} executable digest {actual_executable_sha} does "
                    f"not match the trusted pinned digest {expected_executable_sha}",
                )
            executable_sha = actual_executable_sha
        rustc_sha = None
        if cargo_build:
            if any(command_env.get(key) != str(self.rustc_path) for key in ("RUSTC", "CARGO_BUILD_RUSTC")):
                self._fail("blocked", "Cargo build environment does not select the exact pinned rustc")
            try:
                rustc_path, rustc_sha = _exact_executable(
                    self.rustc, "rustc", expected_sha256=self.toolchain["rustc_sha256"]
                )
            except (ParityWorkloadError, OSError) as err:
                self._fail("blocked", str(err))
            if rustc_path != self.rustc_path:
                self._fail("blocked", "pinned rustc executable path is redirected")
        started_wall = now_unix_ms()
        started_mono = monotonic_ms()
        try:
            result = self.runner(
                [str(part) for part in argv],
                Path(cwd),
                command_env,
                float(self.timeout_s),
            )
        except Exception as err:
            elapsed = max(0.0, monotonic_ms() - started_mono)
            record = {
                "purpose": purpose,
                "argv": redactor.argv(argv),
                "cwd": self._cwd_label(Path(cwd)),
                "exit_code": None,
                "timed_out": False,
                "error": redactor(f"runner raised {type(err).__name__}: {err}"),
                "elapsed_ms": round(elapsed, 3),
                "started_unix_ms": started_wall,
                "ended_unix_ms": now_unix_ms(),
                "stdout_sha256": None,
                "stderr_sha256": None,
            }
            self.commands.append(record)
            self._fail("failed", f"{purpose} could not be executed: {err}")
        ended_wall = now_unix_ms()
        elapsed = max(0.0, monotonic_ms() - started_mono)
        if not isinstance(result, Mapping):
            record = {
                "purpose": purpose,
                "argv": redactor.argv(argv),
                "cwd": self._cwd_label(Path(cwd)),
                "exit_code": None,
                "timed_out": False,
                "error": "runner returned no result object",
                "elapsed_ms": round(elapsed, 3),
                "started_unix_ms": started_wall,
                "ended_unix_ms": ended_wall,
                "stdout_sha256": None,
                "stderr_sha256": None,
            }
            self.commands.append(record)
            self._fail("unproven", f"{purpose} returned no result object")

        stdout_raw = result.get("stdout", "")
        stderr_raw = result.get("stderr", "")
        if isinstance(stdout_raw, bytes):
            stdout = stdout_raw.decode("utf-8", "replace")
        else:
            stdout = str(stdout_raw or "")
        if isinstance(stderr_raw, bytes):
            stderr = stderr_raw.decode("utf-8", "replace")
        else:
            stderr = str(stderr_raw or "")
        exit_code = result.get("exit_code")
        timed_out = bool(result.get("timed_out"))
        error = result.get("error")
        record = {
            "purpose": purpose,
            "argv": redactor.argv(argv),
            "cwd": self._cwd_label(Path(cwd)),
            "exit_code": exit_code if _is_int(exit_code) else None,
            "timed_out": timed_out,
            "error": redactor(error) if error else None,
            "elapsed_ms": round(elapsed, 3),
            "started_unix_ms": started_wall,
            "ended_unix_ms": ended_wall,
            "stdout_sha256": sha256_bytes(stdout.encode("utf-8")),
            "stderr_sha256": sha256_bytes(stderr.encode("utf-8")),
            "executable_sha256": executable_sha,
            "rustc_sha256": rustc_sha,
        }
        self.commands.append(record)
        if timed_out:
            self._fail(
                "failed",
                f"{purpose} timed out: {_excerpt(redactor(stderr or stdout))}",
            )
        if error:
            self._fail(
                "failed",
                f"{purpose} reported an error: {_excerpt(redactor(error))}",
            )
        if not _is_int(exit_code):
            self._fail(
                "unproven",
                f"{purpose} returned no integer exit code; missing results cannot pass",
            )
        if exit_code != 0:
            self._fail(
                "failed",
                f"{purpose} exited {exit_code}: "
                f"{_excerpt(redactor(stderr or stdout))}",
            )
        if need_stdout and not stdout.strip():
            self._fail("unproven", f"{purpose} returned no required stdout")
        return {
            "stdout": stdout,
            "stderr": stderr,
            "record": record,
            "started_unix_ms": started_wall,
            "ended_unix_ms": ended_wall,
            "elapsed_ms": round(elapsed, 3),
        }

    def _git_run(
        self,
        args: Sequence[str],
        cwd: Path,
        purpose: str,
        *,
        need_stdout: bool = False,
    ) -> Dict[str, Any]:
        return self._run_command(
            [*self._git_argv, *args],
            cwd,
            purpose,
            env=self._base_environment(),
            need_stdout=need_stdout,
        )

    # -- guards, stages, checkpoints ---------------------------------------

    def _guard(self, name: str) -> None:
        try:
            value = self.guard(name)
        except Exception as err:
            self._fail("failed", f"guard {name!r} failed: {err}")
        if not isinstance(value, Mapping):
            self.guards.append(
                {
                    "name": name,
                    "enabled": False,
                    "executed": False,
                    "status": "error",
                }
            )
            self._fail("failed", f"guard {name!r} returned no evidence object")
        redactor = self.redactor or _Redactor(self.root)
        record = {
            "name": redactor(value.get("name") or name),
            "enabled": value.get("enabled") is True,
            "executed": value.get("executed") is True,
            "status": redactor(value.get("status") or "error"),
        }
        self.guards.append(record)
        if not record["enabled"]:
            self._fail("failed", f"guard {record['name']!r} is not enabled")
        if not record["executed"]:
            self._fail("failed", f"guard {record['name']!r} was not executed")
        if record["status"].lower() != "ok":
            self._fail(
                "failed",
                f"guard {record['name']!r} status {record['status']!r} is not ok",
            )

    def _stage(self, name: str, elapsed_ms: Optional[float]) -> None:
        if elapsed_ms is not None and (
            not _is_number(elapsed_ms) or elapsed_ms < 0
        ):
            self._add_issue(f"stage {name!r} elapsed is invalid")
            elapsed_ms = None
        self.stages.append(
            {
                "name": name,
                "elapsed_ms": round(float(elapsed_ms), 3)
                if _is_number(elapsed_ms) and elapsed_ms >= 0
                else None,
            }
        )

    def _run_hook(self, name: str) -> Optional[float]:
        """Run one guest-owned external stage; a missing result stays unproven."""
        hook = self.stage_hooks.get(name)
        if hook is None:
            self._add_issue(
                f"required {name} stage callback is missing; external evidence "
                "cannot be proven"
            )
            return None
        if not callable(hook):
            self._add_issue(f"{name} stage callback is not callable")
            return None
        started = monotonic_ms()
        try:
            value = hook()
        except Exception as err:
            self._fail("failed", f"{name} stage callback failed: {err}")
        elapsed = max(0.0, monotonic_ms() - started)
        if not _hook_ok(value):
            self._fail(
                "failed",
                f"{name} stage callback did not return affirmative evidence",
            )
        return elapsed

    def _checkpoint(self, name: str) -> Optional[int]:
        try:
            value = self.df()
        except Exception as err:
            if name != "pre-install" or not self.checkpoints:
                self.checkpoints.append(
                    {
                        "name": name,
                        "used_kb": None,
                        "baseline_used_kb": self.df_baseline,
                        "delta_kb": None,
                    }
                )
            self._fail("unproven", f"df checkpoint {name!r} could not be read: {err}")
        used = _used_kb(value)
        if used is None:
            self.checkpoints.append(
                {
                    "name": name,
                    "used_kb": None,
                    "baseline_used_kb": self.df_baseline,
                    "delta_kb": None,
                }
            )
            self._fail(
                "unproven",
                f"df checkpoint {name!r} returned no non-negative integer used KiB",
            )
        if name == "pre-install":
            if self.df_baseline is not None:
                self._add_issue("pre-install checkpoint was recorded more than once")
            self.df_baseline = used
        if self.df_baseline is None:
            self._fail(
                "unproven",
                f"df checkpoint {name!r} has no pre-install baseline",
            )
        checkpoint = {
            "name": name,
            "used_kb": used,
            "baseline_used_kb": self.df_baseline,
            "delta_kb": used - self.df_baseline,
        }
        self.checkpoints.append(checkpoint)
        if name == "final-quiescence":
            self.final_used = used
        return used

    # -- toolchain verification -------------------------------------------

    def _verify_toolchain(self) -> None:
        assert self.toolchain is not None
        cargo_vv = self._run_command(
            [*self.cargo, "-vV"],
            self.root,
            "toolchain:cargo",
            env=self._base_environment(),
            need_stdout=True,
        )
        rustc_vv = self._run_command(
            [*self.rustc, "-vV"],
            self.root,
            "toolchain:rustc",
            env=self._base_environment(),
            need_stdout=True,
        )
        cargo_fields = _version_fields(cargo_vv["stdout"])
        rustc_fields = _version_fields(rustc_vv["stdout"])
        if cargo_fields is None or rustc_fields is None:
            self._fail(
                "unproven",
                "Cargo/rustc version output did not expose release and host",
            )
        cargo_release, cargo_host = cargo_fields
        rustc_release, rustc_host = rustc_fields
        if _CARGO_RELEASE_RE.fullmatch(cargo_release) is None:
            self._fail(
                "unproven",
                f"Cargo release {cargo_release!r} is not a full release identity",
            )
        recorded_cargo_release = self.toolchain.get("cargo_version")
        if recorded_cargo_release is not None and (
            cargo_release != recorded_cargo_release
        ):
            self._fail(
                "blocked",
                f"Cargo release {cargo_release!r} does not match recorded "
                f"{recorded_cargo_release!r}",
            )
        # The official fork is based on a newer Cargo release while the
        # measured stable compiler remains the pinned 1.100.x.  Do not force
        # the fork Cargo release to equal the rustc release.  Stock native and
        # Ferun arms still require the pinned stock Cargo release.
        if (
            self.arm != ARM_POSITIVE
            and cargo_release != rustc_release
        ):
            self._fail(
                "blocked",
                f"Cargo release {cargo_release!r} does not match stable rustc "
                f"release {rustc_release!r} for a stock Cargo arm",
            )
        if rustc_release != self.toolchain["version"]:
            self._fail(
                "blocked",
                f"rustc release {rustc_release!r} does not match recorded "
                f"{self.toolchain['version']!r}",
            )
        if cargo_host != self.toolchain["arch"] or rustc_host != self.toolchain["arch"]:
            self._fail(
                "blocked",
                "Cargo/rustc host architecture does not match the recorded toolchain",
            )
        self.toolchain["cargo_version"] = cargo_release

    # -- source and worktrees ---------------------------------------------

    def _layout(self, pin: Mapping[str, Any]) -> Dict[str, Path]:
        key = str(pin["project"])
        if key in self._layouts:
            return self._layouts[key]
        project_dir = self.root / key
        if project_dir.exists() or project_dir.is_symlink():
            self._fail("blocked", f"project fixture already exists: {key}")
        try:
            project_dir.mkdir(mode=0o700, exist_ok=False)
            worktrees = project_dir / "worktrees"
            worktrees.mkdir(mode=0o700, exist_ok=False)
        except OSError as err:
            self._fail("blocked", f"cannot create project fixture {key!r}: {err}")
        layout = {
            "project": project_dir,
            "repo": project_dir / "repo",
            "worktrees": worktrees,
        }
        self._layouts[key] = layout
        return layout

    def _fetch_source(self, repo_dir: Path, pin: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            repo_dir.relative_to(self.root)
        except ValueError:
            self._fail("blocked", "repository path escapes the fixture root")
        self._git_run(
            ["init", "-q", str(repo_dir)],
            self.root,
            f"git-init:{pin['project']}",
        )
        self._git_run(
            ["remote", "add", "origin", str(pin["origin"])],
            repo_dir,
            f"git-remote:{pin['project']}",
        )
        self._git_run(
            [
                "fetch",
                "--quiet",
                "--depth",
                "1",
                "--no-tags",
                "origin",
                str(pin["ref"]),
            ],
            repo_dir,
            f"git-fetch:{pin['project']}",
        )
        fetched = self._git_run(
            ["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
            repo_dir,
            f"git-fetch-head:{pin['project']}",
            need_stdout=True,
        )["stdout"].strip()
        if fetched != pin["commit"]:
            self._fail(
                "blocked",
                f"fetched commit {fetched!r} does not match pinned commit "
                f"{pin['commit']!r}",
            )
        self._git_run(
            ["update-ref", "refs/parity/pinned", str(pin["commit"])],
            repo_dir,
            f"git-pin:{pin['project']}",
        )
        self._git_run(
            ["symbolic-ref", "HEAD", "refs/parity/pinned"],
            repo_dir,
            f"git-head:{pin['project']}",
        )
        head = self._git_run(
            ["rev-parse", "HEAD"],
            repo_dir,
            f"git-head-check:{pin['project']}",
            need_stdout=True,
        )["stdout"].strip()
        if head != pin["commit"]:
            self._fail(
                "blocked",
                f"repository HEAD {head!r} does not match pinned commit",
            )
        actual_origin = self._git_run(
            ["remote", "get-url", "origin"],
            repo_dir,
            f"git-origin-check:{pin['project']}",
            need_stdout=True,
        )["stdout"].strip()
        if not _origin_matches(actual_origin, str(pin["origin"])):
            self._fail("blocked", "repository origin does not match the approved pin")
        show = self._git_run(
            ["show", "-s", "--format=%H%n%T%n%ct%n%s", "HEAD"],
            repo_dir,
            f"git-commit:{pin['project']}",
            need_stdout=True,
        )["stdout"]
        lines = show.splitlines()
        if len(lines) < 4:
            self._fail("unproven", "Git commit metadata did not return four lines")
        tree_sha, committed_s, subject = lines[1].strip(), lines[2].strip(), lines[3]
        if not _is_commit(tree_sha):
            self._fail("unproven", "Git tree id is not a full immutable id")
        try:
            committed = int(committed_s)
        except (TypeError, ValueError):
            self._fail("unproven", "Git commit timestamp is not an integer")
        redactor = self.redactor or _Redactor(self.root)
        return {
            "origin": _origin_display(str(pin["origin"])),
            "origin_sha256": _repo_sha256(pin),
            "ref": pin["ref"],
            "commit": str(pin["commit"]),
            "tree_sha": tree_sha,
            "commit_unix_s": committed,
            "subject": redactor(subject),
        }

    def _create_worktree(
        self,
        layout: Mapping[str, Path],
        pin: Mapping[str, Any],
        index: int,
        *,
        expected_lock_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        identifier = f"{pin['project']}-wt-{index:02d}"
        path = Path(layout["worktrees"]) / identifier
        if path.exists() or path.is_symlink():
            self._fail("blocked", f"worktree fixture already exists: {identifier}")
        try:
            path.relative_to(self.root)
        except ValueError:
            self._fail("blocked", "worktree path escapes the fixture root")
        self._git_run(
            [
                "worktree",
                "add",
                "--quiet",
                "--detach",
                str(path),
                str(pin["commit"]),
            ],
            Path(layout["repo"]),
            f"worktree-add:{identifier}",
        )
        if not path.is_dir() or path.is_symlink():
            self._fail("blocked", f"worktree {identifier!r} is not an ordinary directory")
        resolved = path.resolve(strict=True)
        if resolved != path or not resolved.is_relative_to(self.root):
            self._fail("blocked", f"worktree {identifier!r} escapes the fixture root")
        head = self._git_run(
            ["rev-parse", "HEAD"],
            path,
            f"worktree-head:{identifier}",
            need_stdout=True,
        )["stdout"].strip()
        if head != pin["commit"]:
            self._fail(
                "blocked",
                f"worktree {identifier!r} HEAD does not match the pinned commit",
            )
        lock_path = path / "Cargo.lock"
        if not lock_path.is_file() or lock_path.is_symlink():
            self._fail("blocked", f"worktree {identifier!r} has no pinned Cargo.lock")
        lock_sha = sha256_file(lock_path)
        if expected_lock_sha256 is not None and lock_sha != expected_lock_sha256:
            self._fail(
                "blocked",
                f"worktree {identifier!r} dependency graph differs from the first worktree",
            )
        return {
            "id": identifier,
            "path": path,
            "head_sha": head,
            "lock_sha256": lock_sha,
            "builds": [],
        }

    def _verify_no_protected_changes(
        self, worktree: Mapping[str, Any], purpose: str
    ) -> None:
        result = self._git_run(
            ["status", "--porcelain=v1", "--untracked-files=no"],
            Path(worktree["path"]),
            purpose,
        )["stdout"]
        protected = _protected_status_paths(result)
        if protected:
            self._fail(
                "failed",
                "build/content action changed protected project files: "
                + ", ".join(protected),
            )

    def _verify_initial_worktree(self, worktree: Mapping[str, Any]) -> None:
        result = self._git_run(
            ["status", "--porcelain=v1", "--untracked-files=no"],
            Path(worktree["path"]),
            f"worktree-status:{worktree['id']}",
        )["stdout"]
        if result.strip():
            self._fail(
                "blocked",
                f"fresh worktree {worktree['id']!r} is not clean",
            )
        self._verify_no_protected_changes(worktree, f"worktree-protected:{worktree['id']}")

    def _cargo_metadata(self, worktree: Dict[str, Any], pin: Mapping[str, Any]) -> None:
        env = self._cargo_environment(worktree)
        result = self._run_command(
            [
                *self.cargo,
                "metadata",
                "--no-deps",
                "--format-version=1",
                "--locked",
            ],
            Path(worktree["path"]),
            f"metadata:{worktree['id']}",
            env=env,
            need_stdout=True,
        )
        try:
            metadata = json.loads(result["stdout"])
        except json.JSONDecodeError as err:
            self._fail("unproven", f"Cargo metadata is not valid JSON: {err}")
        if not isinstance(metadata, Mapping):
            self._fail("unproven", "Cargo metadata is not an object")
        expected_target = self._target_for(worktree)
        fork = self.arm == ARM_POSITIVE
        expected_build = self._route_path("build") if fork else expected_target
        observed = {}
        for key, expected in (("workspace_root", worktree["path"]),
                              ("target_directory", expected_target),
                              ("build_directory", expected_build)):
            value = metadata.get(key)
            if key == "build_directory" and value is None and not fork:
                continue  # Older stock Cargo omits this field.
            try:
                if not _is_nonempty(value) or not Path(value).is_absolute():
                    raise ValueError("missing or non-absolute path")
                actual = Path(value).resolve()
            except (OSError, ValueError, RuntimeError) as err:
                self._fail("blocked", f"Cargo metadata {key} is invalid: {err}")
            if actual != expected:
                self._fail("blocked", f"Cargo metadata {key} disagrees with expected route: {actual} != {expected}")
            observed[key] = sha256_bytes(str(actual).encode("utf-8"))
        if fork:
            self._verify_shared_routes()
            for route in self.build_routes:
                # Metadata exposes the build path, not the shared-deps cache.
                # The latter is checked against the fork's Cargo-home convention.
                route["observed_path_sha256"] = (
                    observed["build_directory"] if route["kind"] == "build"
                    else sha256_bytes(str(self.fork_cargo_home / "targets" / "shared-deps").encode("utf-8"))
                )
        worktree["env"] = env
        worktree["metadata"] = observed
        self._verify_no_protected_changes(worktree, f"metadata-protected:{worktree['id']}")

    def _cargo_build(
        self, worktree: Dict[str, Any], pin: Mapping[str, Any], purpose: str
    ) -> Dict[str, Any]:
        env = worktree.get("env") or self._cargo_environment(worktree)
        target = self._target_for(worktree)
        old_target = self.fork_targets.get(worktree["id"])
        if old_target or target.exists() or target.is_symlink():
            self._check_directory(target, purpose + " target", old_target and old_target["directory_id"])
        self._verify_shared_routes()
        before_lock = sha256_file(Path(worktree["path"]) / "Cargo.lock")
        result = self._run_command(
            [*self.cargo, *pin["build_args"]],
            Path(worktree["path"]),
            purpose,
            env=env,
            cargo_build=True,
        )
        lock_path = Path(worktree["path"]) / "Cargo.lock"
        try:
            lock_info = os.lstat(lock_path)
        except OSError as err:
            self._fail("failed", f"{purpose} removed Cargo.lock: {err}")
        if stat.S_ISLNK(lock_info.st_mode) or not stat.S_ISREG(lock_info.st_mode):
            self._fail("failed", f"{purpose} replaced Cargo.lock with a special file")
        after_lock = sha256_file(lock_path)
        if after_lock != before_lock:
            self._fail(
                "failed",
                f"{purpose} changed the locked dependency graph (Cargo.lock)",
            )
        if after_lock != worktree["lock_sha256"]:
            self._fail(
                "failed",
                f"{purpose} no longer matches the origin Cargo.lock digest",
            )
        head = self._git_run(
            ["rev-parse", "HEAD"],
            Path(worktree["path"]),
            f"build-head:{worktree['id']}",
            need_stdout=True,
        )["stdout"].strip()
        if head != worktree["head_sha"]:
            self._fail(
                "failed",
                f"{purpose} changed the worktree Git commit/order",
            )
        target_id = self._check_directory(target, purpose + " target", old_target and old_target["directory_id"])
        self._verify_shared_routes()
        if self.arm == ARM_POSITIVE:
            self.fork_targets[worktree["id"]] = {
                "kind": "target", "shared": False, "path": target,
                "volume_id": self.disk["volume_id"], "directory_id": target_id,
                "measured": True, "controlled_by_runner": False,
                "worktree_id": worktree["id"],
                "observed_path_sha256": worktree["metadata"]["target_directory"],
            }
        self._verify_no_protected_changes(worktree, f"build-protected:{worktree['id']}")
        build = {
            "purpose": purpose,
            "elapsed_ms": result["elapsed_ms"],
            "started_unix_ms": result["started_unix_ms"],
            "ended_unix_ms": result["ended_unix_ms"],
            "exit_code": result["record"]["exit_code"],
            "argv": result["record"]["argv"],
        }
        worktree["builds"].append(build)
        return build

    def _last_command(self, purpose: str) -> Optional[Dict[str, Any]]:
        for command in reversed(self.commands):
            if command.get("purpose") == purpose:
                return command
        return None

    def _campaign_worktree(
        self, worktree: Mapping[str, Any], build: Optional[Mapping[str, Any]]
    ) -> Dict[str, Any]:
        succeeded = (
            build is not None
            and build.get("exit_code") == 0
            and build.get("built") is not False
        )
        return {
            "id": str(worktree["id"]),
            "head_sha": str(worktree["head_sha"]),
            "built": succeeded,
            "build_elapsed_ms": round(float(build["elapsed_ms"]), 3)
            if build is not None and _is_number(build.get("elapsed_ms"))
            else None,
            "lock_sha256": str(worktree["lock_sha256"]),
        }

    # -- edits -------------------------------------------------------------

    def _prepare_edit_target(
        self, worktree: Dict[str, Any], pin: Mapping[str, Any]
    ) -> Dict[str, Any]:
        edit = pin.get("edit")
        if not isinstance(edit, Mapping):
            self._fail("blocked", "nsh pin has no source edit contract")
        relative = _validate_source_path(edit.get("path"))
        path = Path(worktree["path"]) / relative
        try:
            info = os.lstat(path)
        except OSError as err:
            self._fail("blocked", f"source edit target is missing: {err}")
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            self._fail("blocked", "source edit target is not an ordinary regular file")
        if info.st_nlink != 1:
            self._fail("blocked", "source edit target is a hardlinked file")
        resolved = path.resolve(strict=True)
        if resolved != path or not resolved.is_relative_to(Path(worktree["path"])):
            self._fail("blocked", "source edit target escapes the worktree")
        original = path.read_bytes()
        original_sha = sha256_bytes(original)
        expected = str(edit.get("source_sha256"))
        if original_sha != expected:
            self._fail(
                "blocked",
                "worktree source content does not match the pinned source digest",
            )
        status = self._git_run(
            ["status", "--porcelain=v1", "--untracked-files=no", "--", relative],
            Path(worktree["path"]),
            f"edit-pristine-status:{worktree['id']}",
            need_stdout=False,
        )["stdout"]
        if status.strip():
            self._fail(
                "blocked",
                "worktree source edit target is not pristine before the campaign",
            )
        target = {
            "relative": relative,
            "path": path,
            "original_bytes": original,
            "original_sha256": original_sha,
        }
        worktree["edit_target"] = target
        return target

    def _edit_status(self, worktree: Mapping[str, Any], relative: str, purpose: str) -> str:
        return self._git_run(
            ["status", "--porcelain=v1", "--untracked-files=no", "--", relative],
            Path(worktree["path"]),
            purpose,
            need_stdout=False,
        )["stdout"]

    def _apply_edit(
        self,
        worktree: Dict[str, Any],
        target: Mapping[str, Any],
        edit: Mapping[str, Any],
        *,
        expected_before: str,
        purpose: str,
    ) -> str:
        path = Path(target["path"])
        before = sha256_file(path)
        if before != expected_before:
            self._fail(
                "failed",
                f"{purpose} does not start from the expected content state",
            )
        append = str(edit.get("append") or "")
        if not append:
            self._fail("blocked", f"{purpose} append content is missing")
        try:
            with path.open("ab") as handle:
                handle.write(append.encode("utf-8"))
        except OSError as err:
            self._fail("failed", f"{purpose} could not write the source edit: {err}")
        after = sha256_file(path)
        if after == before:
            self._fail("failed", f"{purpose} did not change source content")
        status = self._edit_status(
            worktree, str(target["relative"]), f"{purpose}:status"
        )
        if not status.strip():
            self._fail("failed", f"{purpose} was not visible as a source change")
        self._verify_no_protected_changes(worktree, f"{purpose}:protected")
        return after

    def _revert_edit(
        self,
        worktree: Dict[str, Any],
        target: Mapping[str, Any],
        *,
        expected_before: str,
        purpose: str,
    ) -> str:
        path = Path(target["path"])
        before = sha256_file(path)
        if before != expected_before:
            self._fail(
                "failed",
                f"{purpose} does not start from the expected edited content",
            )
        try:
            Path(target["path"]).write_bytes(target["original_bytes"])
        except OSError as err:
            self._fail("failed", f"{purpose} could not restore original source: {err}")
        restored = sha256_file(path)
        if restored != target["original_sha256"]:
            self._fail("failed", f"{purpose} did not restore the pristine content")
        status = self._edit_status(
            worktree, str(target["relative"]), f"{purpose}:status"
        )
        if status.strip():
            self._fail("failed", f"{purpose} did not leave the source path clean")
        self._verify_no_protected_changes(worktree, f"{purpose}:protected")
        return restored

    def _edit_state_pin(
        self, worktree: Mapping[str, Any], relative: str, content_sha: str, purpose: str
    ) -> str:
        status = self._edit_status(worktree, relative, purpose)
        return _state_pin(
            str(worktree["head_sha"]), relative, content_sha, status
        )

    # -- workload bodies ---------------------------------------------------

    def _build_worktree_set(
        self, layout: Mapping[str, Path], contract: Mapping[str, Any]
    ) -> Tuple[List[Dict[str, Any]], int, int]:
        worktrees: List[Dict[str, Any]] = []
        first_build_started: Optional[int] = None
        last_build_ended: Optional[int] = None
        expected_lock: Optional[str] = None
        second_index = contract.get("second_worktree_index")
        for index in range(1, int(contract["worktrees"]) + 1):
            worktree = self._create_worktree(
                layout,
                self.pin,
                index,
                expected_lock_sha256=expected_lock,
            )
            expected_lock = worktree["lock_sha256"]
            if expected_lock is None:
                self._fail("unproven", "worktree dependency graph is missing")
            self._verify_initial_worktree(worktree)
            if second_index is not None and index == int(second_index) + 1:
                self._prepare_edit_target(worktree, self.pin)
            worktrees.append(worktree)
            purpose = f"build:{worktree['id']}"
            try:
                self._guard(purpose)
                self._cargo_metadata(worktree, self.pin)
                build = self._cargo_build(worktree, self.pin, purpose)
            except _Abort:
                entry = self._campaign_worktree(
                    worktree, self._last_command(purpose)
                )
                self.campaign["worktrees"].append(entry)
                raise
            self.campaign["worktrees"].append(
                self._campaign_worktree(worktree, build)
            )
            if first_build_started is None:
                first_build_started = build["started_unix_ms"]
            last_build_ended = build["ended_unix_ms"]
        if first_build_started is None or last_build_ended is None:
            self._fail("unproven", "worktree set has no recorded build")
        self._origin_lock_sha256 = worktrees[0]["lock_sha256"]
        for worktree in worktrees:
            self._require(
                worktree["lock_sha256"] == self._origin_lock_sha256,
                "worktrees do not share the same locked dependency graph",
            )
        return worktrees, first_build_started, last_build_ended

    def _run_second_worktree_edits(
        self, worktrees: Sequence[Dict[str, Any]], contract: Mapping[str, Any]
    ) -> None:
        assert self.pin is not None
        second = worktrees[int(contract["second_worktree_index"])]
        target = second.get("edit_target")
        if not isinstance(target, Mapping):
            self._fail("blocked", "second worktree has no prepared source edit target")
        original_content = str(target["original_sha256"])
        original_pin = self._edit_state_pin(
            second,
            str(target["relative"]),
            original_content,
            f"original-state:{second['id']}",
        )
        edits = self.pin["edit"]["edits"]
        edit_records: List[Dict[str, Any]] = []
        previous_after = original_content
        for index, edit in enumerate(edits):
            name = f"core-edit-{index + 1}"
            if name not in contract["stage_keys"]:
                self._fail(
                    "blocked",
                    f"approved stage contract has no {name!r} stage",
                )
            purpose = f"edit:{edit['edit_id']}"
            self._guard(name)
            started = monotonic_ms()
            after = self._apply_edit(
                second,
                target,
                edit,
                expected_before=previous_after,
                purpose=purpose,
            )
            build = self._cargo_build(
                second, self.pin, f"build:{edit['edit_id']}"
            )
            content_after_build = sha256_file(Path(target["path"]))
            if content_after_build != after:
                self._fail(
                    "failed",
                    f"{purpose} build changed the edited source content",
                )
            state = self._edit_state_pin(
                second,
                str(target["relative"]),
                after,
                f"edited-state:{edit['edit_id']}",
            )
            self._stage(name, max(0.0, monotonic_ms() - started))
            self._checkpoint(f"after-edit-{index + 1}")
            edit_records.append(
                {
                    "edit_id": str(edit["edit_id"]),
                    "core": True,
                    "before_sha256": previous_after,
                    "after_sha256": after,
                    "state_pin_after": state,
                    "built": True,
                    "build_elapsed_ms": round(float(build["elapsed_ms"]), 3),
                }
            )
            previous_after = after

        self._guard("revert")
        revert_started = monotonic_ms()
        restored = self._revert_edit(
            second,
            target,
            expected_before=previous_after,
            purpose="revert",
        )
        revert_build = self._cargo_build(second, self.pin, "build:revert")
        restored_after_build = sha256_file(Path(target["path"]))
        if restored_after_build != restored:
            self._fail("failed", "revert build changed the restored source content")
        restored_pin = self._edit_state_pin(
            second,
            str(target["relative"]),
            restored,
            "restored-state",
        )
        if restored_pin != original_pin or restored != original_content:
            self._fail(
                "failed",
                "revert did not restore the pristine content digest and state pin",
            )
        self._stage("revert", max(0.0, monotonic_ms() - revert_started))
        self._checkpoint("after-revert")
        self.campaign["second_worktree"] = {
            "worktree_id": str(second["id"]),
            "original_content_sha256": original_content,
            "original_state_pin": original_pin,
            "edits": edit_records,
            "revert": {
                "reverted": True,
                "restored_content_sha256": restored,
                "restored_state_pin": restored_pin,
                "build_elapsed_ms": round(float(revert_build["elapsed_ms"]), 3),
            },
        }

    def _run_nsh(self) -> None:
        assert self.pin is not None
        contract = workload_contract(self.workload, self.variant)
        self._guard("campaign")
        self._checkpoint("pre-install")
        self._verify_toolchain()

        self._guard("install")
        install_elapsed = self._run_hook("install")
        self._stage("install", install_elapsed)
        self._checkpoint("after-install")

        self._guard("warm")
        warm_started = monotonic_ms()
        layout = self._layout(self.pin)
        self.source = self._fetch_source(Path(layout["repo"]), self.pin)
        self.campaign["pinned_commit"] = self.source["commit"]

        worktrees, first_build_started, last_build_ended = (
            self._build_worktree_set(layout, contract)
        )
        self._stage("warm", monotonic_ms() - warm_started)
        self._checkpoint("after-warm")

        self._run_second_worktree_edits(worktrees, contract)
        self.campaign["build_sequence"].append(
            {
                "project": "nsh",
                "repo_sha256": self.source["origin_sha256"],
                "commit": self.source["commit"],
                "started_unix_ms": first_build_started,
                "ended_unix_ms": last_build_ended,
                "elapsed_ms": round(
                    float(last_build_ended - first_build_started), 3
                ),
            }
        )

        self._guard("quiesce")
        quiesce_elapsed = self._run_hook("quiesce")
        self._stage("quiesce", quiesce_elapsed)
        self._checkpoint("final-quiescence")

    def _run_medium(self) -> None:
        assert self.pin is not None
        contract = workload_contract(self.workload, self.variant)
        self._guard("campaign")
        self._checkpoint("pre-install")
        self._verify_toolchain()

        self._guard("install")
        install_elapsed = self._run_hook("install")
        self._stage("install", install_elapsed)
        self._checkpoint("after-install")

        self._guard("warm")
        warm_started = monotonic_ms()
        warm_elapsed = self._run_hook("warm")
        layout = self._layout(self.pin)
        self.source = self._fetch_source(Path(layout["repo"]), self.pin)
        self.campaign["pinned_commit"] = self.source["commit"]
        self._stage(
            "warm",
            (monotonic_ms() - warm_started) if warm_elapsed is not None else None,
        )
        self._checkpoint("after-warm")

        self._guard("build")
        build_started = monotonic_ms()
        worktrees, first_build_started, last_build_ended = (
            self._build_worktree_set(layout, contract)
        )
        self.campaign["build_sequence"].append(
            {
                "project": str(self.pin["project"]),
                "repo_sha256": self.source["origin_sha256"],
                "commit": self.source["commit"],
                "started_unix_ms": first_build_started,
                "ended_unix_ms": last_build_ended,
                "elapsed_ms": round(
                    float(last_build_ended - first_build_started), 3
                ),
            }
        )
        self._stage("build", max(0.0, monotonic_ms() - build_started))
        if "second_worktree_index" in contract:
            self._checkpoint("after-build")
            self._run_second_worktree_edits(worktrees, contract)

        self._guard("quiesce")
        quiesce_elapsed = self._run_hook("quiesce")
        self._stage("quiesce", quiesce_elapsed)
        self._checkpoint("final-quiescence")

    def _run_secondary(self) -> None:
        assert self.pin is not None
        self._verify_toolchain()
        self._preload_prior_nsh(self.prior_input)

        self._guard("campaign")
        layout = self._layout(self.pin)
        build_started = monotonic_ms()
        self.source = self._fetch_source(Path(layout["repo"]), self.pin)
        self.campaign["pinned_commit"] = self.source["commit"]
        worktree = self._create_worktree(layout, self.pin, 1)
        self._verify_initial_worktree(worktree)
        self._guard(f"build:{worktree['id']}")
        self._cargo_metadata(worktree, self.pin)
        build = self._cargo_build(worktree, self.pin, f"build:{worktree['id']}")
        self.campaign["worktrees"].append(self._campaign_worktree(worktree, build))
        self._origin_lock_sha256 = worktree["lock_sha256"]
        sequence = self.campaign["build_sequence"]
        prior_item = sequence[0]
        self._require(
            _is_int(prior_item.get("ended_unix_ms"))
            and prior_item["ended_unix_ms"] <= build["started_unix_ms"],
            "nsh build did not complete before the second public project build",
        )
        sequence.append(
            {
                "project": str(self.pin["project"]),
                "repo_sha256": self.source["origin_sha256"],
                "commit": self.source["commit"],
                "started_unix_ms": build["started_unix_ms"],
                "ended_unix_ms": build["ended_unix_ms"],
                "elapsed_ms": round(
                    float(build["ended_unix_ms"] - build["started_unix_ms"]), 3
                ),
            }
        )
        self._stage("build", max(0.0, monotonic_ms() - build_started))

        self._guard("quiesce")
        quiesce_elapsed = self._run_hook("quiesce")
        self._stage("quiesce", quiesce_elapsed)
        self._checkpoint("final-quiescence")

    # -- prior nsh continuity ---------------------------------------------

    def _preload_prior_nsh(self, prior: Optional[Mapping[str, Any]]) -> None:
        if not isinstance(prior, Mapping):
            self._fail("blocked", "prior nsh evidence is missing")
        if prior.get("status") != "ok" or prior.get("proven") is not True:
            self._fail("blocked", "prior nsh campaign is not proven/ok")
        if prior.get("workload") != NSH_WORKLOAD:
            self._fail("blocked", "prior campaign is not the nsh workload")
        if not _is_nonempty(self.arm) or prior.get("arm") != self.arm:
            self._fail(
                "blocked",
                "prior nsh record is not the exact same-arm record",
            )
        if prior.get("scenario") != self.scenario_id:
            self._fail(
                "blocked",
                "prior nsh scenario identity is not the approved scenario",
            )
        if prior.get("run") != "local-nsh":
            self._fail(
                "blocked",
                "prior nsh run identity is not the approved local-nsh run",
            )
        if prior.get("variant") != self.variant:
            self._fail(
                "blocked",
                "prior nsh record is not the approved scenario variant",
            )
        prior_run_identity = prior.get("run_identity")
        if not _is_nonempty(prior_run_identity):
            self._fail("blocked", "prior nsh run identity is missing")
        if prior_run_identity == self.run_identity:
            self._fail(
                "blocked",
                "prior nsh run identity is not distinct from the secondary run",
            )
        prior_disk = prior.get("disk")
        if not isinstance(prior_disk, Mapping) or (
            prior_disk.get("volume_id") != self.disk.get("volume_id")
            or not _is_int(prior_disk.get("device"))
            or prior_disk.get("device") != self.disk.get("device")
            or prior_disk.get("dedicated") is not True
            or prior_disk.get("measured") is not True
        ):
            self._fail(
                "blocked",
                "prior nsh record is not on the same dedicated measured volume",
            )
        live_root_id = self._check_directory(self.root, "live run root", self.disk["root_directory_id"])
        if prior_disk.get("root_directory_id") != live_root_id or prior.get("root_identity") != self.root_identity:
            self._fail("blocked", "prior nsh record does not match the live run root directory identity")
        prior_toolchain = prior.get("toolchain")
        if not isinstance(prior_toolchain, Mapping) or _digest(
            _toolchain_digest(prior_toolchain)
        ) != _digest(_toolchain_digest(self.toolchain or {})):
            self._fail("blocked", "nsh and secondary toolchain identities differ")
        campaign = prior.get("campaign")
        if not isinstance(campaign, Mapping):
            self._fail("blocked", "prior nsh campaign is missing")
        commit = campaign.get("pinned_commit")
        if not _is_commit(commit):
            self._fail("blocked", "prior nsh pinned commit is invalid")
        worktrees = campaign.get("worktrees")
        if not isinstance(worktrees, (list, tuple)) or len(worktrees) != 5:
            self._fail("blocked", "prior nsh campaign does not contain five worktrees")
        if not isinstance(campaign.get("second_worktree"), Mapping):
            self._fail("blocked", "prior nsh campaign lacks second-worktree evidence")
        sequence = campaign.get("build_sequence")
        if not isinstance(sequence, (list, tuple)) or len(sequence) != 1:
            self._fail("blocked", "prior nsh campaign build sequence is invalid")
        prior_item = sequence[0]
        if not isinstance(prior_item, Mapping) or prior_item.get("project") != "nsh":
            self._fail("blocked", "prior nsh build sequence item is invalid")
        stages = prior.get("stages")
        if not isinstance(stages, (list, tuple)) or [
            stage.get("name") if isinstance(stage, Mapping) else None
            for stage in stages
        ] != list(WORKLOADS[NSH_WORKLOAD]["stage_keys"]):
            self._fail("blocked", "prior nsh stage keys are incomplete")
        checkpoints = prior.get("checkpoints")
        if not isinstance(checkpoints, (list, tuple)) or [
            item.get("name") if isinstance(item, Mapping) else None
            for item in checkpoints
        ] != list(WORKLOADS[NSH_WORKLOAD]["checkpoint_keys"]):
            self._fail("blocked", "prior nsh checkpoint keys are incomplete")
        if not checkpoints or not _is_int(checkpoints[0].get("used_kb")):
            self._fail("blocked", "prior nsh pre-install checkpoint is missing")
        if not checkpoints or not _is_int(checkpoints[-1].get("used_kb")):
            self._fail("blocked", "prior nsh final checkpoint is missing")
        guards = prior.get("guards")
        if not isinstance(guards, (list, tuple)) or not guards:
            self._fail("blocked", "prior nsh guard evidence is missing")
        for guard in guards:
            if not isinstance(guard, Mapping):
                self._fail("blocked", "prior nsh guard entry is not an object")
            if (
                guard.get("enabled") is not True
                or guard.get("executed") is not True
                or str(guard.get("status") or "").lower() != "ok"
            ):
                self._fail("blocked", "prior nsh guard evidence is not affirmative")
        pins = prior.get("pins")
        if not isinstance(pins, Mapping) or not _is_sha(
            pins.get("dependency_graph_sha256")
        ):
            self._fail("blocked", "prior nsh dependency graph pin is missing")
        if (
            pins.get("workload_id") != NSH_WORKLOAD
            or pins.get("sample_commit") != commit
            or not _is_sha(pins.get("repo_sha256"))
        ):
            self._fail("blocked", "prior nsh pins are inconsistent")
        source = prior.get("source")
        if not isinstance(source, Mapping):
            self._fail("blocked", "prior nsh source identity is missing")
        if (
            source.get("commit") != commit
            or source.get("origin_sha256") != pins.get("repo_sha256")
            or not _is_commit(source.get("tree_sha"))
        ):
            self._fail("blocked", "prior nsh source identity is inconsistent")
        if (
            not _is_sha(prior_item.get("repo_sha256"))
            or prior_item.get("repo_sha256") != source.get("origin_sha256")
            or prior_item.get("commit") != commit
            or not _is_int(prior_item.get("started_unix_ms"))
            or not _is_int(prior_item.get("ended_unix_ms"))
        ):
            self._fail("blocked", "prior nsh build sequence item is inconsistent")

        nsh_dir = self.root / "nsh"
        repo = nsh_dir / "repo"
        worktrees_dir = nsh_dir / "worktrees"
        for path, label in (
            (nsh_dir, "prior nsh directory"),
            (repo, "prior nsh repository"),
            (worktrees_dir, "prior nsh worktrees directory"),
        ):
            if not path.is_dir() or path.is_symlink():
                self._fail("blocked", f"{label} is missing or redirected")
            if path.resolve(strict=True) != path:
                self._fail("blocked", f"{label} is not canonical")
        head = self._git_run(
            ["rev-parse", "HEAD"],
            repo,
            "prior-nsh:head",
            need_stdout=True,
        )["stdout"].strip()
        if head != commit:
            self._fail("blocked", "prior nsh repository HEAD does not match its pinned commit")
        seen_ids: List[str] = []
        for worktree in worktrees:
            if not isinstance(worktree, Mapping):
                self._fail("blocked", "prior nsh worktree entry is not an object")
            identifier = worktree.get("id")
            if not _is_nonempty(identifier) or "/" in str(identifier) or ".." in str(identifier):
                self._fail("blocked", "prior nsh worktree identity is unsafe")
            if identifier in seen_ids:
                self._fail("blocked", "prior nsh worktree identities are not distinct")
            seen_ids.append(str(identifier))
            path = worktrees_dir / str(identifier)
            if not path.is_dir() or path.is_symlink():
                self._fail("blocked", f"prior nsh worktree {identifier!r} is missing")
            if path.resolve(strict=True) != path:
                self._fail("blocked", f"prior nsh worktree {identifier!r} is not canonical")
            actual_head = self._git_run(
                ["rev-parse", "HEAD"],
                path,
                f"prior-nsh:head:{identifier}",
                need_stdout=True,
            )["stdout"].strip()
            if actual_head != commit or worktree.get("head_sha") != commit:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} no longer matches the pinned commit",
                )
            lock_path = path / "Cargo.lock"
            if not lock_path.is_file() or lock_path.is_symlink():
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} has no pinned Cargo.lock",
                )
            if sha256_file(lock_path) != pins["dependency_graph_sha256"]:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} locked dependencies changed",
                )
            if (
                worktree.get("built") is not True
                or not _is_number(worktree.get("build_elapsed_ms"))
                or worktree["build_elapsed_ms"] < 0
            ):
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} has no successful build evidence",
                )
            target = path / "target"
            if not target.is_dir() or target.is_symlink():
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} build artifacts are missing",
                )
            if target.resolve(strict=True) != target:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} build artifacts are redirected",
                )
            self._check_directory(target, f"prior nsh worktree {identifier!r} target")
            try:
                entries = list(target.iterdir())
            except OSError as err:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} build artifacts are unreadable: {err}",
                )
            if not entries:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} retained no live build artifacts",
                )
            if worktree.get("lock_sha256") != pins["dependency_graph_sha256"]:
                self._fail(
                    "blocked",
                    f"prior nsh worktree {identifier!r} locked graph identity is inconsistent",
                )
        # The second worktree must still retain the exact pristine source that
        # the prior record claims, not just a matching digest string.
        prior_pin = prior.get("pin")
        if not isinstance(prior_pin, Mapping) or not isinstance(
            prior_pin.get("edit"), Mapping
        ):
            self._fail("blocked", "prior nsh source edit identity is missing")
        relative = _validate_source_path(prior_pin["edit"].get("path"))
        second_id = str(campaign.get("second_worktree", {}).get("worktree_id") or "")
        if not _is_nonempty(second_id) or "/" in second_id or ".." in second_id:
            self._fail("blocked", "prior nsh second worktree identity is unsafe")
        source_path = worktrees_dir / second_id / relative
        if not source_path.is_file() or source_path.is_symlink():
            self._fail("blocked", "prior nsh pristine source is missing/redirected")
        if sha256_file(source_path) != campaign.get("second_worktree", {}).get(
            "original_content_sha256"
        ):
            self._fail(
                "blocked",
                "prior nsh pristine source no longer matches its content digest",
            )
        status = self._git_run(
            ["status", "--porcelain=v1", "--untracked-files=no", "--", relative],
            worktrees_dir / second_id,
            "prior-nsh:pristine-status",
            need_stdout=False,
        )["stdout"]
        if status.strip():
            self._fail("blocked", "prior nsh pristine source is no longer clean")
        if (self.root / "secondary-public").exists() or (
            self.root / "secondary-public"
        ).is_symlink():
            self._fail("blocked", "secondary-public fixture already exists")

        self.df_baseline = int(checkpoints[0]["used_kb"])
        self.checkpoints.extend(_deep(list(checkpoints[:3])))
        self.stages.extend(_deep([stages[0], stages[1]]))
        self.guards.extend(_deep(list(guards)))
        self.campaign["build_sequence"] = [_deep(dict(prior_item))]
        self.prior_summary = {
            "commit": commit,
            "repo_sha256": prior_item.get("repo_sha256"),
            "dependency_graph_sha256": pins.get("dependency_graph_sha256"),
            "build_item": _deep(dict(prior_item)),
            "stages": _deep([stages[0], stages[1]]),
            "checkpoints": _deep(list(checkpoints[:3])),
        }

    # -- result -----------------------------------------------------------

    def _evidence_routes(self) -> List[Dict[str, Any]]:
        routes: List[Dict[str, Any]] = []
        if self.arm == ARM_POSITIVE:
            return [
                {**route, "path": self._cwd_label(route["path"]),
                 "path_sha256": sha256_bytes(str(route["path"]).encode("utf-8"))}
                for route in (*self.build_routes, *self.fork_targets.values())
            ]
        # Stock builds use the isolated per-worktree target that this driver
        # itself checked.  Record the measured directory/volume identities so
        # the accounting surface can verify the stock route restriction.
        for worktree in self._layouts.values():
            for path in sorted(Path(worktree["worktrees"]).glob("*/target")):
                try:
                    if path.is_symlink() or not path.is_dir():
                        continue
                    info = os.stat(path)
                except OSError:
                    continue
                routes.append(
                    {
                        "kind": "target",
                        "shared": False,
                        "path": self._cwd_label(path),
                        "volume_id": self.disk.get("volume_id"),
                        "directory_id": f"{info.st_dev}:{info.st_ino}",
                        "controlled_by_runner": True,
                        "measured": True,
                    }
                )
        return routes

    def _result(self) -> Dict[str, Any]:
        status = self.abort_status or ("ok" if not self.issues else "unproven")
        if status == "ok" and self.issues:
            status = "unproven"
        if not self.checkpoints:
            df_kp: Dict[str, Any] = {}
        else:
            df_kp = {
                "pre_install_used_kb": self.checkpoints[0].get("used_kb")
                if self.checkpoints
                else None,
                "final_quiescence_used_kb": self.final_used,
                "checkpoints": list(self.checkpoints),
            }
        pins: Dict[str, Any] = {
            "sample_commit": str(self.pin["commit"]) if self.pin else None,
            "dependency_graph_sha256": self._origin_lock_sha256,
            "workload_id": self.workload,
            "repo_sha256": _repo_sha256(self.pin) if self.pin else None,
            "starting_bytes": self.df_baseline * 1024
            if _is_int(self.df_baseline)
            else None,
        }
        if self.prior_summary is not None:
            pins["prior_nsh_dependency_graph_sha256"] = self.prior_summary.get(
                "dependency_graph_sha256"
            )
        result: Dict[str, Any] = {
            "schema": PARITY_WORKLOAD_SCHEMA,
            "status": status,
            "proven": status == "ok",
            "workload": self.workload,
            "project": self.pin["project"] if self.pin else None,
            "variant": self.variant,
            "scenario": self.scenario_id,
            "run": self.run_id,
            "arm": self.arm,
            "run_identity": self.run_identity,
            "root_identity": self.root_identity,
            "root_path_sha256": self.root_path_sha256,
            "disk": {
                "volume_id": self.disk.get("volume_id"),
                "device": self.disk.get("device"),
                "root_directory_id": self.disk.get("root_directory_id"),
                "dedicated": self.disk.get("dedicated"),
                "measured": self.disk.get("measured"),
                "mount_path": self._cwd_label(Path(str(self.disk["mount_path"])))
                if self.disk.get("mount_path")
                else None,
            },
            "routes": self._evidence_routes(),
            "pin": {
                "name": self.pin.get("name") if self.pin else None,
                "origin": _origin_display(str(self.pin["origin"]))
                if self.pin
                else None,
                "ref": self.pin["ref"] if self.pin else None,
                "commit": self.pin["commit"] if self.pin else None,
                "build_args": list(self.pin["build_args"]) if self.pin else [],
                "edit": _deep(self.pin["edit"]) if self.pin else None,
            },
            "toolchain": _deep(self.toolchain),
            "pins": pins,
            "source": _deep(self.source),
            "campaign": _deep(self.campaign),
            "stages": list(self.stages),
            "checkpoints": list(self.checkpoints),
            "df_kp": df_kp,
            "guards": list(self.guards),
            "commands": list(self.commands),
            "prior_nsh": _deep(self.prior_summary),
            "issues": list(self.issues),
            "scope": {
                "executes_guest": False,
                "installs": False,
                "applies_or_seeds": False,
                "scheduler": False,
                "formal_benchmark": False,
                "network": "read-only pinned public git refs only",
                "claims_parity": False,
                "evidence_only": True,
            },
            "note": (
                "Origin-bound campaign evidence only. Missing guards, Cargo "
                "results, external stage results, or changed pins are not a pass; "
                "only experiment.parity decides parity."
            ),
        }
        result["evidence_sha256"] = _digest(
            {key: value for key, value in result.items() if key != "evidence_sha256"}
        )
        return result


def _version_fields(stdout: str) -> Optional[Tuple[str, str]]:
    release = None
    host = None
    for line in stdout.splitlines():
        if line.startswith("release:"):
            release = line.split(":", 1)[1].strip()
        elif line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
    if not release or not host:
        return None
    return release, host


def _toolchain_digest(toolchain: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "version": toolchain.get("version"),
        "channel": toolchain.get("channel"),
        "arch": toolchain.get("arch"),
        "rustc_sha256": toolchain.get("rustc_sha256"),
        "cargo_sha256": toolchain.get("cargo_sha256"),
        "cargo_version": toolchain.get("cargo_version"),
    }
