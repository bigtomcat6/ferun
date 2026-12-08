"""Genuine formal-run artifact replay for the PR #5 hook and du seams.

Unlike the synthetic regressions in ``test_scenario_one_install_hook.py``, this
module feeds unmodified bytes from public GitHub Actions artifact
``47956854960`` attempt 1 to the production seams extracted from
``scenario-one-apfs.sh``:

* the full ``FERUN_HOOK_SEED_EVIDENCE`` stderr line from the passing
  ``ferun-members`` formal cell, whose ``before_df`` and ``after_df`` objects
  each carry three equal readings and zero drift, through ``HOOK_EVIDENCE_PY``;
* the direct ``du -sk`` stdout of the fork cell's shared Cargo target directory
  through the ``du_kib`` shell helper;
* the genuine install/uninstall stdout streams through the production
  ``experiment.ferun_cli.extract_json`` parser.

The install and uninstall stdout are public command output, not
``ferun.install.receipt/v1`` durable receipts, and are never replayed as
receipts.  No Ferun install, seed, maintain, ``--apply``, mount, network, or
launchctl mutation is performed.  The only transformation is the explicit
disposable-root prefix substitution documented at its call site so the
filesystem contract can run on a static runner.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXPERIMENT = ROOT / "tools" / "experiment"
SCRIPT = EXPERIMENT / "scripts" / "scenario-one-apfs.sh"
FIXTURES = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "hosted-raw"
    / "formal-47956854960"
)
MANIFEST = FIXTURES / "manifest.json"
SCHEMA = "ferun.formal-artifact-replay/v1"
RUN_ID = "47956854960"
HEAD_SHA = "39528135b3fa31a5f5493b8e199538e53158d890"
MEMBERS_PREFIX = "/Users/runner/work/_temp/scenario-one/ferun-members"
HOOK_PREFIX = "FERUN_HOOK_SEED_EVIDENCE "
PROFILE_PIN = "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24"
TAG = b"Signature: 8a477f597d28d172789f06886806bc55\n"

KNOWN_KINDS = {
    "du.sk",
    "ferun.install.stdout",
    "ferun.uninstall.stdout",
    "scenario.hook-evidence",
}

# The two task-mandated streams keep their exact public SHA-256 values even if
# the manifest itself is accidentally edited; the remaining two are pinned the
# same way for consistency.
MANDATED = {
    "formal.hook-seed-evidence": (
        8119,
        "87c9c03f4db40d0638a78b9d05c856db99846f30a69d82adbaef2b4e5870c6ca",
    ),
    "formal.du-cargo-targets-shared": (
        99,
        "8a1c8f2d367bb1ce8bbc63db4f9dfe59cc604fd2e0d7504db4a85595127cdfff",
    ),
    "formal.install.stdout": (
        5075,
        "654e4a141e92b0d602c3da34dc02b8b74f3b82d8f7778e789e79376621ec3b33",
    ),
    "formal.uninstall.stdout": (
        1586,
        "485d4e9c7ff706b13b0da04580cc9486664b2dea5009642a6d0ce67a204f7981",
    ),
}

sys.path.insert(0, str(EXPERIMENT))

from experiment.ferun_cli import extract_json  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _embedded(name: str, path: Path = SCRIPT) -> str:
    text = path.read_text(encoding="utf-8")
    marker = f'{name}="$(cat <<\'PY\'\n'
    start = text.index(marker) + len(marker)
    end = text.index("\nPY\n)\"", start)
    return text[start:end]


def _shell_function_body(name: str, path: Path = SCRIPT) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        start = next(
            index for index, line in enumerate(lines)
            if line.startswith(f"{name}() {{")
        )
    except StopIteration as error:
        raise AssertionError(f"shell function is missing: {name}") from error
    end = start
    while not lines[end].rstrip().endswith("}"):
        end += 1
        if end >= len(lines):
            raise AssertionError(f"shell function is unterminated: {name}")
    return "\n".join(lines[start:end + 1])


def _module(body: str, name: str) -> dict:
    namespace = {"__name__": f"formal_replay_{name}"}
    exec(compile(body, f"<formal-replay-{name}>", "exec"), namespace)
    return namespace


def _run_main(module: dict, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    rc = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            value = module["main"](argv)
            rc = int(value) if isinstance(value, int) else 0
        except SystemExit as error:
            rc = int(error.code) if isinstance(error.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


@dataclass(frozen=True)
class Sample:
    id: str
    record: dict
    data: bytes

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", "strict")


def _load_manifest() -> tuple[dict, dict[str, Sample], dict[str, dict]]:
    try:
        document = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except OSError as error:
        raise AssertionError(f"formal replay manifest is unreadable: {error}") from error
    if document.get("schema") != SCHEMA:
        raise AssertionError(
            f"manifest schema {document.get('schema')!r} != {SCHEMA!r}"
        )
    samples: dict[str, Sample] = {}
    for record in document.get("samples") or []:
        sample_id = record.get("id")
        if not isinstance(sample_id, str) or not sample_id:
            raise AssertionError("manifest sample has no id")
        if sample_id in samples:
            raise AssertionError(f"duplicate manifest sample: {sample_id}")
        if record.get("kind") not in KNOWN_KINDS:
            raise AssertionError(f"unknown sample kind: {record.get('kind')!r}")
        relative = Path(record.get("path", ""))
        if relative.is_absolute() or ".." in relative.parts:
            raise AssertionError(f"sample path escapes the fixture: {relative}")
        data = (FIXTURES / relative).read_bytes()
        if len(data) != record.get("bytes"):
            raise AssertionError(
                f"{sample_id} byte count changed: {len(data)} != "
                f"{record.get('bytes')!r}"
            )
        if _sha256(data) != record.get("sha256"):
            raise AssertionError(
                f"{sample_id} sha256 changed: {_sha256(data)} != "
                f"{record.get('sha256')!r}"
            )
        samples[sample_id] = Sample(sample_id, record, data)

    replays: dict[str, dict] = {}
    for record in document.get("replays") or []:
        replay_id = record.get("id")
        if not isinstance(replay_id, str) or not replay_id:
            raise AssertionError("manifest replay has no id")
        if replay_id in replays:
            raise AssertionError(f"duplicate manifest replay: {replay_id}")
        if record.get("kind") not in KNOWN_KINDS:
            raise AssertionError(f"unknown replay kind: {record.get('kind')!r}")
        referenced = record.get("samples")
        if (not isinstance(referenced, list) or not referenced
                or any(item not in samples for item in referenced)):
            raise AssertionError(f"{replay_id} references an absent sample")
        replays[replay_id] = record
    return document, samples, replays


class FormalArtifactReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document, cls.samples, cls.replays = _load_manifest()

    def sample(self, sample_id: str) -> Sample:
        try:
            return self.samples[sample_id]
        except KeyError:
            self.fail(f"replay sample is missing: {sample_id}")

    def replay(self, replay_id: str) -> dict:
        try:
            return self.replays[replay_id]
        except KeyError:
            self.fail(f"replay binding is missing: {replay_id}")

    def test_manifest_and_mandated_bytes_are_fail_closed(self) -> None:
        capture = self.document.get("capture") or {}
        run = capture.get("run") or {}
        self.assertEqual(run.get("id"), RUN_ID)
        self.assertEqual(run.get("attempt"), 1)
        self.assertEqual(run.get("workflow"), "experiment")
        self.assertEqual(run.get("head_sha"), HEAD_SHA)
        self.assertEqual(
            capture.get("artifacts"),
            {
                "ci_fork": "scenario-one-formal-ci-fork-47956854960-1",
                "on_ferun_members": (
                    "scenario-one-formal-on-ferun-members-47956854960-1"
                ),
            },
        )
        for sample_id, (expected_bytes, expected_sha) in MANDATED.items():
            sample = self.sample(sample_id)
            self.assertEqual(sample.record["bytes"], expected_bytes, sample_id)
            self.assertEqual(_sha256(sample.data), expected_sha, sample_id)
        self.assertEqual(set(self.samples), set(MANDATED))

        # install/uninstall stdout is never relabeled as a durable receipt.
        for sample_id in ("formal.install.stdout", "formal.uninstall.stdout"):
            record = self.sample(sample_id).record
            self.assertIs(record["durable_receipt"], False)
            self.assertNotIn("receipt/v1", record["description"])
            self.assertNotIn("install-receipt", record["path"])
        self.assertFalse(
            any("receipt" in path.name for path in (FIXTURES / "raw").iterdir())
        )

    def _hook_fixture(self, tmp: str) -> tuple[Path, dict, Path, Path, Path]:
        """Substitute only the disposable members root and materialize the tree.

        The raw bytes are checked against the manifest before this helper is
        called.  Every replacement below maps the genuine hosted path prefix to
        one temporary root; no field value or verdict is changed.
        """
        sample = self.sample("formal.hook-seed-evidence")
        self.assertIn(MEMBERS_PREFIX.encode(), sample.data)
        root = Path(tmp).resolve()
        substituted = sample.data.replace(
            MEMBERS_PREFIX.encode(), str(root).encode()
        )
        self.assertNotIn(MEMBERS_PREFIX.encode(), substituted)
        stderr = root / "worktree-add-1.stderr"
        stderr.write_bytes(substituted)
        lines = substituted.decode("utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith(HOOK_PREFIX))
        evidence = json.loads(lines[0][len(HOOK_PREFIX):])

        recipient = Path(evidence["worktree"])
        donor = Path(evidence["donor"])
        target = recipient / "target"
        donor_target = donor / "target"
        target.mkdir(parents=True)
        donor_target.mkdir(parents=True)
        (target / "CACHEDIR.TAG").write_bytes(TAG)
        (donor_target / "CACHEDIR.TAG").write_bytes(TAG)
        (target / "artifact.bin").write_bytes(b"authentic seed target placeholder\n")
        cargo_home = Path(evidence["effective_cargo_home"])
        cargo_home.mkdir(parents=True, exist_ok=True)
        return stderr, evidence, recipient, donor, cargo_home

    def _verify_hook(
        self,
        stderr: Path,
        recipient: Path,
        donor: Path,
        cargo_home: Path,
        out: Path,
        seed_out: Path,
    ) -> tuple[int, str, str]:
        expect = self.replay("formal.hook-seed-evidence")["expect"]
        module = _module(_embedded("HOOK_EVIDENCE_PY"), "hook-evidence")
        return _run_main(module, [
            "--stderr", str(stderr),
            "--recipient", str(recipient),
            "--donor", str(donor),
            "--before-git", str(expect["before_git_kib"]),
            "--after-git", str(expect["after_git_kib"]),
            "--mode", "members",
            "--index", "1",
            "--profile-pin", PROFILE_PIN,
            "--cargo-home", str(cargo_home),
            "--out", str(out),
            "--seed-out", str(seed_out),
        ])

    def test_hook_seed_evidence_replays_through_production_parser(self) -> None:
        record = self.replay("formal.hook-seed-evidence")
        expect = record["expect"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stderr, evidence, recipient, donor, cargo_home = self._hook_fixture(tmp)
            out = root / "hook-accounting.json"
            seed_out = root / "seed-record.json"
            rc, stdout, stderr_text = self._verify_hook(
                stderr, recipient, donor, cargo_home, out, seed_out
            )
            payload = json.loads(stdout)
            self.assertEqual(rc, 0, (stderr_text, payload["errors"]))
            self.assertTrue(payload["ok"], payload["errors"])
            self.assertEqual(payload["mode"], "members")
            self.assertEqual(payload["index"], 1)
            self.assertEqual(payload["used_before_kib"], expect["before_used_kib"])
            self.assertEqual(payload["used_after_kib"], expect["after_used_kib"])
            self.assertEqual(
                payload["before_df"]["samples_used_kib"],
                expect["before_samples_used_kib"],
            )
            self.assertEqual(
                payload["after_df"]["samples_used_kib"],
                expect["after_samples_used_kib"],
            )
            self.assertEqual(
                payload["before_df"]["drift_kib"], expect["before_drift_kib"]
            )
            self.assertEqual(
                payload["after_df"]["drift_kib"], expect["after_drift_kib"]
            )
            self.assertEqual(payload["seed_delta_kib"], expect["seed_delta_kib"])
            self.assertEqual(payload["worktree_delta_kib"], expect["worktree_delta_kib"])
            self.assertEqual(payload["git_delta_kib"], expect["git_delta_kib"])
            self.assertEqual(payload["overhead_kib"], expect["overhead_kib"])
            self.assertEqual(payload["seed"]["schema"], expect["seed_schema"])
            self.assertEqual(payload["seed"]["mode"], expect["seed_mode"])
            self.assertEqual(payload["seed"]["admitted"], expect["seed_admitted"])
            self.assertEqual(payload["seed"]["excluded"], expect["seed_excluded"])
            self.assertTrue(payload["tag_verified"])
            self.assertGreater(payload["seeded_regular_files"], 0)
            self.assertEqual(json.loads(out.read_text()), payload)
            seed_record = json.loads(seed_out.read_text())
            self.assertEqual(seed_record["schema"], "ferun.scenario-one.seed/v1")
            self.assertEqual(seed_record["growth_kib"], expect["seed_delta_kib"])
            self.assertEqual(seed_record["hook_evidence"], evidence)

    def test_hook_seed_evidence_missing_df_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stderr, evidence, recipient, donor, cargo_home = self._hook_fixture(tmp)
            altered = dict(evidence)
            altered.pop("before_df")
            stderr.write_text(
                HOOK_PREFIX + json.dumps(altered, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            rc, _stdout, stderr_text = self._verify_hook(
                stderr, recipient, donor, cargo_home,
                root / "hook-accounting.json", root / "seed-record.json",
            )
            self.assertEqual(rc, 3)
            self.assertIn("before_df", stderr_text)

    def test_du_kib_replays_direct_cargo_targets_shared_stream(self) -> None:
        record = self.replay("formal.du-cargo-targets-shared")
        sample = self.sample(record["samples"][0])
        expect = record["expect"]
        lines = sample.text.splitlines()
        self.assertEqual(len(lines), 1)
        fields = lines[0].split("\t")
        self.assertEqual(len(fields), 2)
        self.assertEqual(int(fields[0]), expect["kib"])
        self.assertEqual(fields[1], expect["path"])
        du_kib = _shell_function_body("du_kib")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fixture = root / "du.txt"
            fixture.write_bytes(sample.data)
            target = root / "targets"
            target.mkdir()
            args_log = root / "du.args"
            (bin_dir / "du").write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" > {shlex.quote(str(args_log))}\n"
                f"cat {shlex.quote(str(fixture))}\n",
                encoding="utf-8",
            )
            (bin_dir / "du").chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")

            run = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{du_kib}\ndu_kib {shlex.quote(str(target))}"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(
                run.returncode, 0,
                f"du_kib failed: stdout={run.stdout!r} stderr={run.stderr!r}",
            )
            self.assertEqual(run.stdout.strip(), str(expect["kib"]))
            self.assertEqual(
                args_log.read_text().splitlines(), ["-sk", str(target)]
            )

            absent = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{du_kib}\ndu_kib /nonexistent"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(absent.returncode, 0)
            self.assertEqual(absent.stdout.strip(), "0")

    def test_install_and_uninstall_stdout_parse_with_production_extractor(self) -> None:
        for replay_id, schema in (
            ("formal.install.stdout", "ferun.install/v1"),
            ("formal.uninstall.stdout", "ferun.uninstall/v1"),
        ):
            with self.subTest(replay=replay_id):
                record = self.replay(replay_id)
                sample = self.sample(record["samples"][0])
                payload = extract_json(sample.text)
                self.assertEqual(payload, json.loads(sample.text))
                self.assertEqual(payload["schema"], schema)
                self.assertEqual(payload["action"], record["expect"]["action"])
                self.assertNotEqual(payload["schema"], "ferun.install.receipt/v1")
                self.assertIs(record["expect"]["durable_receipt"], False)
                self.assertIs(self.sample(record["samples"][0]).record["durable_receipt"], False)
                if schema == "ferun.install/v1":
                    self.assertIs(payload["changed"], record["expect"]["changed"])
                else:
                    self.assertIs(payload["removed"], record["expect"]["removed"])


if __name__ == "__main__":
    unittest.main()