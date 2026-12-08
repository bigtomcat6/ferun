"""Tests for the disposable Cargo/Git poisoning oracle (:mod:`seed_cases`).

Every test uses generated temporary Git worktrees and real local Cargo builds.
No user project, no Ferun worktree, and no live ``ferun seed`` is touched: the
``seed <dest-worktree>`` candidate is always an injected test double.

The suite is written to fail closed.  A candidate that refuses, is missing, or
merely prints a success report is never ``ok``.  A naive copy that leaves Cargo
believing poisoned units are fresh must be rejected by the strict oracle, and
the same oracle must accept a fingerprint-clearing seed while requiring a warm
baseline (``fresh: true``) as the control that makes ``fresh: false``
non-vacuous.
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment import seed_cases
from experiment.seed_cases import CASE_NAMES, run_seed_cases


def _script(root: Path, name: str, body: str) -> list:
    path = root / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return [sys.executable, str(path)]


def _git_env() -> dict:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("GIT_"):
            env.pop(key, None)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "seed-case-test",
            "GIT_AUTHOR_EMAIL": "seed-case-test@ferun.invalid",
            "GIT_COMMITTER_NAME": "seed-case-test",
            "GIT_COMMITTER_EMAIL": "seed-case-test@ferun.invalid",
        }
    )
    return env


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=str(root),
        env=_git_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _git_out(root: Path, *args: str) -> str:
    completed = _git(root, *args)
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed.stdout.strip()


# A correct seed: copy the donor target, then drop the workspace member's
# fingerprints and build-script output so every member unit is rebuilt.
SAFE_SEED = r'''
import json
import shutil
import sys
import tomllib
from pathlib import Path

args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
dst_target = dest / "target"
if dst_target.exists():
    shutil.rmtree(dst_target)
shutil.copytree(source / "target", dst_target, symlinks=True)
with (dest / "Cargo.toml").open("rb") as handle:
    package = tomllib.load(handle)["package"]["name"]
for sub in ("debug/.fingerprint", "debug/build"):
    parent = dst_target / sub
    if parent.is_dir():
        for child in list(parent.iterdir()):
            if child.name == package or child.name.startswith(package + "-"):
                shutil.rmtree(child)
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# The poisoning seed: copy the donor target and do nothing else, so Cargo can
# treat the destination's unsafe units as fresh.
NAIVE_SEED = r'''
import json
import shutil
import sys
from pathlib import Path

args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
shutil.copytree(source / "target", dest / "target", symlinks=True)
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# A stub that claims success (even forging Cargo's own JSON shape) without
# seeding anything.  Candidate output must never be accepted as evidence.
NOOP_CLAIM = r'''
import json
import sys

if sys.argv[1:] == ["--version"]:
    print("ferun-stub 0.0.0")
    raise SystemExit(0)
report = {
    "schema": "ferun.seed/v1",
    "status": "ok",
    "seeded": True,
    "units": [{"name": "forged", "kind": ["lib"], "fresh": False}],
}
print(json.dumps(report))
'''

REFUSE = r'''
import sys

print("ferun: seed refuses to touch this worktree", file=sys.stderr)
raise SystemExit(3)
'''

# A malicious seed: copy the donor target, then backdate every destination
# source so Cargo is even likelier to call changed units fresh.
BACKDATING_SEED = r'''
import json
import os
import shutil
import sys
import time
from pathlib import Path

args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
shutil.copytree(source / "target", dest / "target", symlinks=True)
old = int((time.time() - 10 * 365 * 24 * 3600) * 1e9)
for dirpath, dirnames, filenames in os.walk(dest):
    dirnames[:] = [name for name in dirnames if name not in (".git", "target")]
    for name in filenames:
        os.utime(Path(dirpath) / name, ns=(old, old))
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# A safe copy stub that also records the Git routing variables visible to the
# seed child.  Fixture setup and the child must not inherit a caller's GIT_DIR.
RECORD_SAFE_SEED = r'''
import json
import os
import shutil
import sys
import tomllib
from pathlib import Path

args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
dst_target = dest / "target"
if dst_target.exists():
    shutil.rmtree(dst_target)
shutil.copytree(source / "target", dst_target, symlinks=True)
with (dest / "Cargo.toml").open("rb") as handle:
    package = tomllib.load(handle)["package"]["name"]
for sub in ("debug/.fingerprint", "debug/build"):
    parent = dst_target / sub
    if parent.is_dir():
        for child in list(parent.iterdir()):
            if child.name == package or child.name.startswith(package + "-"):
                shutil.rmtree(child)
keys = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
)
record = {key: os.environ.get(key) for key in keys}
(dest.parent / "child-env.json").write_text(json.dumps(record))
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# A malicious seed that leaves an ordinary-looking target redirect behind.
REDIRECT_SEED = r'''
import json
import os
import shutil
import sys
import tomllib
from pathlib import Path

args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
external = dest.parent.parent / ("external-target-" + dest.parent.name)
if external.exists():
    shutil.rmtree(external)
shutil.copytree(source / "target", external, symlinks=True)
with (dest / "Cargo.toml").open("rb") as handle:
    package = tomllib.load(handle)["package"]["name"]
for sub in ("debug/.fingerprint", "debug/build"):
    parent = external / sub
    if parent.is_dir():
        for child in list(parent.iterdir()):
            if child.name == package or child.name.startswith(package + "-"):
                shutil.rmtree(child)
target = dest / "target"
if target.exists() or target.is_symlink():
    shutil.rmtree(target)
os.symlink(external, target)
git_file = dest / ".git"
git_file.unlink()
os.symlink(source / ".git", git_file)
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# A seeding stub whose donor artifact is a hardlink or symlink, not an
# independent destination data artifact.
LINK_SEED = r'''
import json
import os
import shutil
import sys
import tomllib
from pathlib import Path

MODE = "__MODE__"
args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
shutil.copytree(source / "target", dest / "target", symlinks=True)
with (dest / "Cargo.toml").open("rb") as handle:
    package = tomllib.load(handle)["package"]["name"]
for sub in ("debug/.fingerprint", "debug/build"):
    parent = dest / "target" / sub
    if parent.is_dir():
        for child in list(parent.iterdir()):
            if child.name == package or child.name.startswith(package + "-"):
                shutil.rmtree(child)
if MODE != "copy":
    source_target = source / "target"
    for donor in source_target.rglob("*"):
        if not donor.is_file():
            continue
        target = dest / "target" / donor.relative_to(source_target)
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_dir() and not target.is_symlink():
            continue
        if target.exists() or target.is_symlink():
            target.unlink()
        if MODE == "hardlink":
            os.link(donor, target)
        else:
            os.symlink(donor, target)
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''

# A correct copy that nevertheless rewrites destination inputs (mtime or bytes)
# before Cargo, destroying the backdated-source trap or changing test data.
TOUCH_SEED = r'''
import json
import os
import shutil
import sys
import tomllib
from pathlib import Path

MODE = "__MODE__"
args = sys.argv[1:]
if len(args) != 2 or args[0] != "seed":
    print("usage: seed <dest-worktree>", file=sys.stderr)
    raise SystemExit(2)
dest = Path(args[1]).resolve()
source = dest.parent / "src"
dst_target = dest / "target"
if dst_target.exists():
    shutil.rmtree(dst_target)
shutil.copytree(source / "target", dst_target, symlinks=True)
with (dest / "Cargo.toml").open("rb") as handle:
    package = tomllib.load(handle)["package"]["name"]
for sub in ("debug/.fingerprint", "debug/build"):
    parent = dst_target / sub
    if parent.is_dir():
        for child in list(parent.iterdir()):
            if child.name == package or child.name.startswith(package + "-"):
                shutil.rmtree(child)
if MODE == "touch":
    for name in ("src/lib.rs", "expect.txt"):
        os.utime(dest / name, None)
else:
    path = dest / "expect.txt"
    before = path.stat()
    data = path.read_bytes()
    path.write_bytes(data + b"\n")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
print(json.dumps({"schema": "ferun.seed.test/v1", "status": "seeded"}))
'''


class SeedCasesOracleTests(unittest.TestCase):
    def _run(self, root: Path, candidate, *, cases=None, timeout_s=300.0):
        return run_seed_cases(
            candidate,
            work_root=root / "run",
            cases=cases,
            timeout_s=timeout_s,
        )

    def test_missing_candidate_is_blocked_and_never_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self._run(root, root / "missing-ferun")
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(result["verified"])
            self.assertNotIn(result["status"], ("ok",))
            self.assertIn("does not exist", result.get("reason", ""))

    def test_refusing_candidate_is_blocked_and_never_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "refuse.py", REFUSE)
            result = self._run(root, candidate, cases=("sibling_changed_source",))
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(result["verified"])
            case = result["cases"][0]
            self.assertEqual(case["status"], "blocked")
            self.assertIn(case["candidate"]["exit_code"], (3,))
            self.assertNotEqual(case["status"], "ok")

    def test_stub_claiming_success_without_seeding_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "noop.py", NOOP_CLAIM)
            result = self._run(root, candidate, cases=("sibling_changed_source",))
            self.assertNotEqual(result["status"], "ok")
            self.assertFalse(result["verified"])
            case = result["cases"][0]
            self.assertEqual(case["status"], "failed")
            self.assertFalse(case["candidate"]["seed_observed"])
            self.assertTrue(
                any("no observable seeded artifact" in issue for issue in case["issues"]),
                case["issues"],
            )
            # The forged success report is retained but never used as evidence.
            self.assertIn("seeded", case["candidate"]["stdout_tail"])

    def test_naive_copy_is_rejected_by_actual_cargo_json_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "naive.py", NAIVE_SEED)
            result = self._run(root, candidate)
            self.assertEqual(result["status"], "failed")
            self.assertFalse(result["verified"])
            self.assertEqual(len(result["cases"]), len(CASE_NAMES))
            for case in result["cases"]:
                self.assertEqual(case["status"], "failed", case)
                self.assertTrue(case["candidate"]["seed_observed"], case)
                units = case["checked"]["required_units"]
                self.assertTrue(units, case)
                # The strict oracle observed a poisoned unit, from real Cargo
                # JSON, that it expected to be rebuilt.
                self.assertTrue(
                    any(unit["fresh"] is True for unit in units),
                    units,
                )
                self.assertTrue(
                    any(unit["expected_fresh"] is False for unit in units), units
                )
                self.assertTrue(case["issues"], case)
            build_case = next(
                case for case in result["cases"] if case["name"] == "build_script_output"
            )
            self.assertTrue(
                any(
                    unit["kind"] and "custom-build" in unit["kind"] and unit["fresh"] is True
                    for unit in build_case["checked"]["required_units"]
                ),
                build_case["checked"]["required_units"],
            )
            backdated = next(
                case for case in result["cases"] if case["name"] == "backdated_sources"
            )
            fixture = backdated["fixture"]
            self.assertTrue(fixture["backdated"])
            self.assertLess(
                fixture["destination_source_mtime_ns"],
                fixture["destination_artifact_mtime_ns"],
            )

    def test_backdating_candidate_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "backdate.py", BACKDATING_SEED)
            result = self._run(root, candidate, cases=("backdated_sources",), timeout_s=300.0)
            self.assertNotEqual(result["status"], "ok")
            self.assertFalse(result["verified"])
            case = result["cases"][0]
            self.assertEqual(case["status"], "failed")
            # Input mutation is rejected before evidence/Cargo: no Cargo run
            # may follow a poisoned destination.
            self.assertEqual(case["checked"], {}, case)
            self.assertFalse(case["fixture"]["inputs_untouched"])
            self.assertTrue(
                any(
                    word in issue
                    for issue in case["issues"]
                    for word in ("input", "mtime", "bytes", "untouched")
                ),
                case["issues"],
            )

    def test_inherited_git_routing_cannot_redirect_fixture_or_seed_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sentinel = root / "external-sentinel"
            sentinel.mkdir()
            created = _git(sentinel, "init", "-q", "-b", "main")
            self.assertEqual(created.returncode, 0, created.stderr)
            (sentinel / "tracked.txt").write_text("sentinel-owned\n", encoding="utf-8")
            added = _git(sentinel, "add", "-A")
            self.assertEqual(added.returncode, 0, added.stderr)
            committed = _git(sentinel, "commit", "-q", "-m", "feat: sentinel")
            self.assertEqual(committed.returncode, 0, committed.stderr)
            head_before = _git_out(sentinel, "rev-parse", "HEAD")
            tracked_before = (sentinel / "tracked.txt").read_bytes()
            index_before = (sentinel / ".git" / "index").read_bytes()

            hostile_hooks = root / "hostile-hooks"
            hostile_hooks.mkdir()
            hook = hostile_hooks / "pre-commit"
            hook.write_text(
                "#!/bin/sh\nprintf tampered > \"$SENTINEL_TOUCH\"\n",
                encoding="utf-8",
            )
            hook.chmod(0o755)
            hostile_template = root / "hostile-template"
            (hostile_template / "hooks").mkdir(parents=True)

            candidate = _script(root, "record-safe.py", RECORD_SAFE_SEED)
            hostile = {
                "GIT_DIR": str(sentinel / ".git"),
                "GIT_WORK_TREE": str(sentinel),
                "GIT_COMMON_DIR": str(sentinel / ".git"),
                "GIT_INDEX_FILE": str(sentinel / ".git" / "index"),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.hooksPath",
                "GIT_CONFIG_VALUE_0": str(hostile_hooks),
                "GIT_CONFIG_PARAMETERS": f"'core.hooksPath={hostile_hooks}'",
                "GIT_TEMPLATE_DIR": str(hostile_template),
                "SENTINEL_TOUCH": str(root / "hook-fired"),
            }
            with patch.dict(os.environ, hostile, clear=False):
                result = self._run(root, candidate, cases=("sibling_changed_source",))
            self.assertEqual(result["status"], "ok", result.get("reason"))
            head_after = _git_out(sentinel, "rev-parse", "HEAD")
            self.assertEqual(head_after, head_before)
            self.assertEqual((sentinel / "tracked.txt").read_bytes(), tracked_before)
            self.assertEqual((sentinel / ".git" / "index").read_bytes(), index_before)
            self.assertFalse((root / "hook-fired").exists())
            status = _git(sentinel, "status", "--porcelain")
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertEqual(status.stdout.strip(), "")

            child_env = json.loads(
                (root / "run" / "sibling_changed_source" / "child-env.json").read_text()
            )
            for key in (
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_COMMON_DIR",
                "GIT_INDEX_FILE",
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_PARAMETERS",
                "GIT_TEMPLATE_DIR",
            ):
                self.assertIsNone(child_env[key], child_env)
            self.assertEqual(child_env["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertEqual(child_env["GIT_CONFIG_NOSYSTEM"], "1")

    def test_linked_or_replaced_worktree_target_is_rejected_before_cargo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "redirect.py", REDIRECT_SEED)
            result = self._run(root, candidate, cases=("sibling_changed_source",))
            self.assertNotEqual(result["status"], "ok")
            case = result["cases"][0]
            self.assertEqual(case["status"], "failed", case)
            self.assertEqual(case["checked"], {}, case)
            self.assertFalse(
                (root / "run" / "sibling_changed_source" / "logs" / "checked.jsonl").exists()
            )
            self.assertTrue(
                any(
                    word in issue
                    for issue in case["issues"]
                    for word in ("worktree", "target", "symlink", "binding", "containment")
                ),
                case["issues"],
            )

    def test_cargo_config_routes_are_refused_before_first_cargo_write(self):
        for location in ("ancestor", "cargo-home"):
            for filename, key in (("config", "target-dir"), ("config.toml", "build-dir")):
                with self.subTest(location=location, key=key), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    external = root / "external"
                    external.mkdir()
                    (external / "canary").write_bytes(b"unchanged")
                    config = f"[build]\n{key} = {json.dumps(str(external))}\n"
                    cargo_env = seed_cases._cargo_env

                    def with_config(home):
                        env = cargo_env(home)
                        directory = root / ".cargo" if location == "ancestor" else home
                        directory.mkdir(exist_ok=True)
                        (directory / filename).write_text(config, encoding="utf-8")
                        return env

                    candidate = _script(root, "safe.py", SAFE_SEED)
                    with patch.object(seed_cases, "_cargo_env", with_config):
                        result = self._run(root, candidate, cases=("sibling_changed_source",))
                    case = result["cases"][0]
                    self.assertEqual(sorted(p.name for p in external.iterdir()), ["canary"])
                    self.assertEqual((external / "canary").read_bytes(), b"unchanged")
                    self.assertFalse(list((root / "run").rglob("Cargo.lock")), case)
                    self.assertEqual(case["status"], "failed", case)
                    self.assertEqual(case["source"], {}, case)
                    self.assertIn("Cargo config", result["reason"])

    def test_cargo_config_added_by_seed_is_refused_before_evidence(self):
        for location in ("ancestor", "cargo-home"):
            for filename, key in (("config", "target-dir"), ("config.toml", "build-dir")):
                with self.subTest(location=location, key=key), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    external = root / "external"
                    external.mkdir()
                    (external / "canary").write_bytes(b"unchanged")
                    directory = (
                        repr(str(root / ".cargo")) if location == "ancestor"
                        else "os.environ['CARGO_HOME']"
                    )
                    config = f"[build]\n{key} = {json.dumps(str(external))}\n"
                    candidate = _script(root, "config.py", SAFE_SEED + f'''
import os
config_dir = Path({directory})
config_dir.mkdir(exist_ok=True)
(config_dir / {filename!r}).write_text({config!r}, encoding="utf-8")
''')
                    result = self._run(root, candidate, cases=("sibling_changed_source",))
                    case = result["cases"][0]
                    self.assertEqual(sorted(p.name for p in external.iterdir()), ["canary"])
                    self.assertEqual((external / "canary").read_bytes(), b"unchanged")
                    self.assertTrue(case["source"], case)
                    self.assertEqual(case["status"], "failed", case)
                    self.assertNotIn("seed_evidence", case["candidate"])
                    self.assertEqual(case["checked"], {}, case)
                    self.assertIn("Cargo config", result["reason"])

    def test_preexisting_or_replaced_output_paths_never_get_written(self):
        scenarios = (
            ("seed.stdout", "symlink"),
            ("seed.stderr", "hardlink"),
            ("checked.jsonl", "regular"),
            ("baseline.stderr", "fifo"),
            ("logs", "directory"),
            ("seed-cases.json", "symlink"),
        )
        for name, kind in scenarios:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                external = root / "external"
                external.mkdir()
                for canary in ("canary", "seed.stdout", "seed.stderr"):
                    (external / canary).write_bytes(b"unchanged")
                candidate = _script(root, "output.py", SAFE_SEED + f'''
import os
external = Path({str(external)!r})
name, kind = {name!r}, {kind!r}
logs = dest.parent / "logs"
path = logs / name
if name == "seed-cases.json":
    path = dest.parent.parent / name
if kind == "directory":
    logs.rename(dest.parent / "original-logs")
    logs.symlink_to(external, target_is_directory=True)
elif kind == "symlink":
    path.symlink_to(external / "canary")
elif kind == "hardlink":
    os.link(external / "canary", path)
elif kind == "fifo":
    os.mkfifo(path)
else:
    path.write_bytes(b"occupied")
''')
                # The pre-fix writer blocks on a FIFO. Test that case via a
                # watchdog subprocess rather than hanging the suite.
                if kind == "fifo":
                    command = (
                        "import json, sys; from experiment.seed_cases import run_seed_cases; "
                        "print(json.dumps(run_seed_cases(sys.argv[2:], work_root=sys.argv[1], "
                        "cases=('sibling_changed_source',))))"
                    )
                    try:
                        completed = subprocess.run(
                            [sys.executable, "-c", command, str(root / "run"), *candidate],
                            cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                    except subprocess.TimeoutExpired:
                        self.fail("harness opened an occupied FIFO")
                    result = json.loads(completed.stdout)
                else:
                    result = self._run(root, candidate, cases=("sibling_changed_source",))
                for canary in ("canary", "seed.stdout", "seed.stderr"):
                    self.assertEqual((external / canary).read_bytes(), b"unchanged")
                if kind == "regular":
                    occupied = root / "run" / "sibling_changed_source" / "logs" / name
                    self.assertEqual(occupied.read_bytes(), b"occupied")
                self.assertEqual(result["status"], "failed", result)
                self.assertFalse(result["verified"])
                if name == "seed-cases.json":
                    self.assertIsNone(result["evidence_path"])

    def test_linked_worktree_admin_directory_and_references_are_bound(self):
        for change in ("directory", "gitdir", "commondir"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                candidate = _script(root, "admin.py", SAFE_SEED + f'''
admin = Path((dest / ".git").read_text().strip().removeprefix("gitdir: "))
change = {change!r}
if change == "directory":
    old = admin.with_name("retained-admin")
    admin.rename(old)
    shutil.copytree(old, admin)
elif change == "gitdir":
    (admin / "gitdir").write_text(str(source / ".git") + "\\n")
else:
    (admin / "commondir").write_text("..\\n")
''')
                result = self._run(root, candidate, cases=("sibling_changed_source",))
                case = result["cases"][0]
                self.assertEqual(case["status"], "failed", case)
                self.assertNotIn("seed_evidence", case["candidate"])
                self.assertEqual(case["checked"], {}, case)
                self.assertIn(".git binding", result["reason"])

    def test_independent_donor_copy_does_not_mask_other_hardlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            canary = root / "canary"
            canary.write_bytes(b"unchanged")
            candidate = _script(root, "mixed.py", SAFE_SEED + f'''
import os
os.link({str(canary)!r}, dst_target / "debug" / "unlisted-artifact")
''')
            result = self._run(root, candidate, cases=("sibling_changed_source",))
            case = result["cases"][0]
            self.assertEqual(case["status"], "failed", case)
            self.assertNotIn("seed_evidence", case["candidate"])
            self.assertEqual(case["checked"], {}, case)
            self.assertIn("hardlink", result["reason"])
            self.assertEqual(canary.read_bytes(), b"unchanged")

    def test_seed_evidence_rejects_hardlink_and_symlink_artifacts(self):
        for mode in ("copy", "hardlink", "symlink"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                candidate = _script(
                    root,
                    f"{mode}.py",
                    LINK_SEED.replace("__MODE__", mode),
                )
                result = self._run(root, candidate, cases=("sibling_changed_source",))
                case = result["cases"][0]
                if mode == "copy":
                    # The independent copy stub is the positive control; only
                    # links are treated as non-artifacts.
                    self.assertEqual(result["status"], "ok", case)
                    self.assertTrue(case["candidate"]["seed_observed"])
                    continue
                self.assertNotEqual(result["status"], "ok")
                self.assertEqual(case["status"], "failed", case)
                self.assertEqual(case["checked"], {}, case)
                self.assertFalse(
                    (
                        root
                        / "run"
                        / "sibling_changed_source"
                        / "logs"
                        / "checked.jsonl"
                    ).exists()
                )
                self.assertTrue(
                    any(
                        word in issue
                        for issue in case["issues"]
                        for word in ("link", "symlink", "identity", "regular")
                    ),
                    case["issues"],
                )

    def test_destination_input_bytes_and_mtimes_must_survive_seed(self):
        for mode in ("touch", "rewrite"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                candidate = _script(
                    root,
                    f"{mode}.py",
                    TOUCH_SEED.replace("__MODE__", mode),
                )
                result = self._run(root, candidate, cases=("backdated_sources",))
                self.assertNotEqual(result["status"], "ok")
                case = result["cases"][0]
                self.assertEqual(case["status"], "failed", case)
                self.assertEqual(case["checked"], {}, case)
                self.assertFalse(
                    (root / "run" / "backdated_sources" / "logs" / "checked.jsonl").exists()
                )
                self.assertTrue(
                    any(
                        word in issue
                        for issue in case["issues"]
                        for word in ("input", "mtime", "bytes", "untouched", "snapshot")
                    ),
                    case["issues"],
                )

    def test_safe_seed_passes_all_four_cases_with_a_warm_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "safe.py", SAFE_SEED + r'''
import os
import subprocess

assert Path.cwd() == dest.parent
for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"):
    assert key not in os.environ, key
for worktree in (source, dest):
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version=1"], cwd=worktree,
    ))
    for key in ("target_directory", "build_directory"):
        assert metadata[key] == str(worktree / "target"), (key, metadata[key])
''')
            result = self._run(root, candidate)
            self.assertEqual(result["status"], "ok", json.dumps(result, indent=2)[:4000])
            self.assertTrue(result["verified"])
            self.assertTrue(result["all_cases_run"])
            self.assertEqual(
                [case["name"] for case in result["cases"]], list(CASE_NAMES)
            )
            for case in result["cases"]:
                self.assertEqual(case["status"], "ok", case)
                self.assertTrue(case["candidate"]["seed_observed"], case)
                required = case["checked"]["required_units"]
                self.assertTrue(required, case)
                for unit in required:
                    self.assertIs(unit["fresh"], False, unit)
                    self.assertIs(unit["expected_fresh"], False, unit)
                baseline = case["baseline"]["required_units"]
                self.assertTrue(baseline, case)
                for unit in baseline:
                    self.assertIs(unit["fresh"], True, unit)
                    self.assertIs(unit["expected_fresh"], True, unit)
                test = case["checked"]["test"]
                self.assertGreaterEqual(test["passed"], 1, test)
                self.assertEqual(test["failed"], 0, test)
                self.assertIn(case["fixture"]["expected_marker"], test["markers"].values())
                # Evidence came from real Cargo JSON captured on disk.
                self.assertTrue(Path(case["evidence"]["checked_json"]).is_file())
                self.assertTrue(Path(case["evidence"]["baseline_json"]).is_file())
                self.assertGreater(
                    Path(case["evidence"]["checked_json"]).stat().st_size, 0
                )

    def test_case_selection_is_bounded_and_unknown_case_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = _script(root, "safe.py", SAFE_SEED)
            result = self._run(root, candidate, cases=("sibling_changed_source",))
            self.assertEqual(len(result["cases"]), 1)
            self.assertEqual(result["status"], "ok")
            self.assertFalse(result["all_cases_run"])
            self.assertFalse(result["verified"])
            with self.assertRaises(Exception):
                self._run(root, candidate, cases=("not_a_case",))


if __name__ == "__main__":
    unittest.main()
