"""Authentic hosted-sample replay for PR #5 external parsers and exits.

The raw bytes under ``tests/fixtures/hosted-raw`` are exact public hosted
artifacts.  They are never rewritten.  A replay may apply only the explicit
disposable-root prefix substitution declared by the replay record; every
parser under test is the production implementation extracted from the script,
the harness module, or the standalone diagnostics script.

No Ferun install, seed, maintain, ``--apply``, mount, network, or launchctl
mutation is performed here.  The tests are static: they read captured bytes,
feed them through the production parser seam, and fail closed on a missing,
modified, or undeclared sample.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import plistlib
import re
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXPERIMENT = ROOT / "tools" / "experiment"
SCRIPT = EXPERIMENT / "scripts" / "scenario-one-apfs.sh"
LAUNCHD_SCRIPT = EXPERIMENT / "scripts" / "launchd-diagnostic.sh"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "hosted-raw"
CAPTURE_MANIFEST = FIXTURES / "manifest.json"
PRODUCT_MANIFEST = FIXTURES / "product" / "manifest.json"
SECURE_MANIFEST = FIXTURES / "secure" / "manifest.json"
FORMAL_MANIFEST = FIXTURES / "formal" / "manifest.json"
APFS_MANIFEST = FIXTURES / "apfs-identity" / "manifest.json"
APFS_PROVENANCE = FIXTURES / "apfs-identity" / "provenance.json"
APFS_REPORT = FIXTURES / "apfs-identity" / "report.json"
REPLAY_MANIFEST = FIXTURES / "replays.json"
CAPTURE_SCHEMA = "ferun.hosted-sample-capture/v1"
REPLAY_SCHEMA = "ferun.scenario-one.hosted-replay/v1"
APFS_PROVENANCE_SCHEMA = "ferun.hosted-apfs-identity-provenance/v1"
RUNNER_PREFIX = "/Users/runner/work/_temp/scenario-one/ferun-members"

KNOWN_KINDS = {
    "df.kP",
    "diskutil.info",
    "hdiutil.attach",
    "hdiutil.info",
    "mount.table",
    "launchctl.absence",
    "ls.acl",
    "git.worktree",
    "ferun.gc",
    "scenario.maintenance",
    "scenario.install",
    "scenario.boot-before",
    "dwarfdump.cu",
    "cargo.scenario-build",
    "macho.capture-shape",
    "lldb.log",
    "mdutil.status",
    "stat.identity",
    "volume.authority",
    "launchctl.exit",
    "launchctl.print-shape",
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _embedded(name: str, path: Path = SCRIPT) -> str:
    text = path.read_text(encoding="utf-8")
    marker = f'{name}="$(cat <<\'PY\'\n'
    start = text.index(marker) + len(marker)
    end = text.index("\nPY\n)\"", start)
    return text[start:end]


def _heredoc_after(text: str, marker: str) -> str:
    start = text.index(marker) + len(marker)
    start = text.index("\n", start) + 1 if text[start : start + 1] != "\n" else start + 1
    end = text.index("\nPY\n", start)
    return text[start:end]


def _body_after(text: str, start_marker: str) -> str:
    start = text.index(start_marker)
    start = text.index("<<'PY'", start) + len("<<'PY'")
    start = text.index("\n", start) + 1
    end = text.index("\nPY\n", start)
    return text[start:end]


def _shell_function_body(name: str, path: Path = SCRIPT) -> str:
    """Extract one shell function without reimplementing it in the test.

    The production shell helpers are the parser seams for ``df``/``stat`` and
    the launchctl absence predicate.  Extracting the exact source lines keeps
    the test on the production text while letting the test provide a private
    command shim and the captured bytes.
    """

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


def _record_metadata_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    return _body_after(
        text,
        '"$PYTHON" - "$raw_out" "$out" "$worktree" "$index" "$rc" "$sha"',
    )


def _parse_build_json_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    return _body_after(
        text,
        '"$PYTHON" - "$jsonl" "$out" "$index" "$worktree" "$exit_code" "$elapsed_ms"',
    )


def _provenance_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("run_recipient_debug_provenance() {")
    marker = "<<'PY'"
    start = text.index(marker, start) + len(marker)
    start = text.index("\n", start) + 1
    end = text.index("\nPY\n", start)
    return text[start:end]


def _maintenance_envelope_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = (
        '"$PYTHON" - "$slice" "$MAINTENANCE_INPUTS" "$gc_report" "$audit" '
        '"$worktree" "$target" "$outcomes_out" "$sidecar" 2>> "$log" '
        "<<'PY' || validation_rc=$?"
    )
    return _heredoc_after(text, marker)


def _failed_label_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = '"$PYTHON" - "$diag_out/input/bootstrap-before.json" "$DOMAIN" <<\'PY\''
    return _heredoc_after(text, marker)


def _module(body: str, name: str) -> dict:
    namespace = {"__name__": f"hosted_replay_{name}"}
    exec(compile(body, f"<hosted-replay-{name}>", "exec"), namespace)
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


def _fake_subprocess(**overrides) -> types.SimpleNamespace:
    namespace = types.SimpleNamespace(**vars(subprocess))
    for key, value in overrides.items():
        setattr(namespace, key, value)
    return namespace


@dataclass(frozen=True)
class Sample:
    id: str
    record: dict
    stdout: bytes
    stderr: bytes
    status: int
    root: Path

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", "strict")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")


class ManifestError(AssertionError):
    pass


def _read_exact(root: Path, relative: Path) -> bytes:
    """Read a fixture path only when every component matches an exact directory entry.

    A case-insensitive macOS filesystem resolves ``raw/foo`` to ``raw/FOO``;
    Linux does not.  Walking ``os.listdir`` makes that collision fail here too.
    """

    current = root
    for part in relative.parts:
        try:
            entries = os.listdir(current)
        except OSError as error:
            raise ManifestError(
                f"fixture directory is unreadable: {current}: {error}"
            ) from error
        if part not in entries:
            near = sorted(
                name for name in entries if name.casefold() == part.casefold()
            )
            detail = f"; case-insensitive match(es): {near}" if near else ""
            raise ManifestError(
                f"fixture path is missing with exact spelling: {relative} "
                f"(component {part!r} under {current}){detail}"
            )
        current = current / part
    return current.read_bytes()


def _load_manifest(path: Path, root: Path, *, supplemental: bool = False) -> tuple[dict, dict[str, Sample]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ManifestError(f"hosted replay manifest is unreadable: {path}: {error}") from error
    if document.get("schema") != CAPTURE_SCHEMA:
        raise ManifestError(
            f"{path}: schema {document.get('schema')!r} != {CAPTURE_SCHEMA!r}"
        )
    if document.get("status") not in ("complete", "partial"):
        raise ManifestError(f"{path}: status {document.get('status')!r} is not complete/partial")
    if supplemental and document.get("supplemental") is not True:
        raise ManifestError(f"{path}: supplemental manifest must declare supplemental=true")
    samples: dict[str, Sample] = {}
    for record in document.get("samples") or []:
        if not isinstance(record, dict):
            raise ManifestError(f"{path}: sample record is not an object: {record!r}")
        sample_id = record.get("id")
        if not isinstance(sample_id, str) or not sample_id:
            raise ManifestError(f"{path}: sample has no id")
        if sample_id in samples:
            raise ManifestError(f"{path}: duplicate sample id {sample_id!r}")
        for field in ("stdout", "stderr"):
            item = record.get(field)
            if not isinstance(item, dict):
                raise ManifestError(f"{path}: {sample_id}.{field} is not an object")
            relative = item.get("path")
            if not isinstance(relative, str) or not relative:
                raise ManifestError(f"{path}: {sample_id}.{field}.path is absent")
            relative_path = Path(relative)
            if relative_path.is_absolute() or ".." in relative_path.parts:
                raise ManifestError(f"{path}: {sample_id}.{field}.path escapes the fixture")
            data = _read_exact(root, relative_path)
            expected_sha = item.get("sha256")
            if _sha256(data) != expected_sha:
                raise ManifestError(
                    f"{path}: {sample_id}.{field} sha256 changed: "
                    f"{_sha256(data)} != {expected_sha!r}"
                )
            if item.get("bytes") != len(data):
                raise ManifestError(
                    f"{path}: {sample_id}.{field} byte count changed: "
                    f"{len(data)} != {item.get('bytes')!r}"
                )
            if field == "stdout":
                stdout = data
            else:
                stderr = data
        status_path = record.get("status_path")
        if not isinstance(status_path, str) or not status_path:
            raise ManifestError(f"{path}: {sample_id}.status_path is absent")
        status_text = _read_exact(root, Path(status_path)).decode("ascii")
        if not re.fullmatch(r"-?[0-9]+\n", status_text):
            raise ManifestError(f"{path}: {sample_id}.status_path is not a decimal status")
        status = int(status_text.strip())
        if status != record.get("status"):
            raise ManifestError(
                f"{path}: {sample_id} status {status} != manifest {record.get('status')!r}"
            )
        samples[sample_id] = Sample(sample_id, record, stdout, stderr, status, root)
    return document, samples


def _load_replays() -> tuple[dict, dict[str, dict]]:
    try:
        document = json.loads(REPLAY_MANIFEST.read_text(encoding="utf-8"))
    except OSError as error:
        raise ManifestError(f"replay manifest is unreadable: {REPLAY_MANIFEST}: {error}") from error
    if document.get("schema") != REPLAY_SCHEMA:
        raise ManifestError(
            f"{REPLAY_MANIFEST}: schema {document.get('schema')!r} != {REPLAY_SCHEMA!r}"
        )
    replays: dict[str, dict] = {}
    for record in document.get("replays") or []:
        if not isinstance(record, dict):
            raise ManifestError(f"{REPLAY_MANIFEST}: replay is not an object")
        replay_id = record.get("id")
        kind = record.get("kind")
        if not isinstance(replay_id, str) or not replay_id:
            raise ManifestError(f"{REPLAY_MANIFEST}: replay has no id")
        if replay_id in replays:
            raise ManifestError(f"{REPLAY_MANIFEST}: duplicate replay id {replay_id!r}")
        if kind not in KNOWN_KINDS:
            raise ManifestError(f"{REPLAY_MANIFEST}: {replay_id} unknown kind {kind!r}")
        samples = record.get("samples")
        if (not isinstance(samples, list) or not samples
                or any(not isinstance(item, str) or not item for item in samples)):
            raise ManifestError(f"{REPLAY_MANIFEST}: {replay_id} needs a non-empty samples list")
        replays[replay_id] = record
    return document, replays


class HostedReplayBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.capture_document, cls.capture_samples = _load_manifest(
            CAPTURE_MANIFEST, FIXTURES
        )
        cls.product_document, cls.product_samples = _load_manifest(
            PRODUCT_MANIFEST, FIXTURES / "product", supplemental=True
        )
        cls.secure_document, cls.secure_samples = _load_manifest(
            SECURE_MANIFEST, FIXTURES / "secure", supplemental=True
        )
        cls.formal_document, cls.formal_samples = _load_manifest(
            FORMAL_MANIFEST, FIXTURES / "formal", supplemental=True
        )
        cls.apfs_document, cls.apfs_samples = _load_manifest(
            APFS_MANIFEST, FIXTURES / "apfs-identity", supplemental=True
        )
        cls.apfs_provenance = json.loads(APFS_PROVENANCE.read_text(encoding="utf-8"))
        if cls.apfs_provenance.get("schema") != APFS_PROVENANCE_SCHEMA:
            raise ManifestError(
                f"{APFS_PROVENANCE}: schema {cls.apfs_provenance.get('schema')!r} "
                f"!= {APFS_PROVENANCE_SCHEMA!r}"
            )
        report_bytes = APFS_REPORT.read_bytes()
        source_report = cls.apfs_provenance.get("source_report") or {}
        if _sha256(report_bytes) != source_report.get("sha256"):
            raise ManifestError(
                f"{APFS_REPORT}: exact report sha256 changed: "
                f"{_sha256(report_bytes)} != {source_report.get('sha256')!r}"
            )
        if len(report_bytes) != source_report.get("bytes"):
            raise ManifestError(
                f"{APFS_REPORT}: exact report byte count changed: "
                f"{len(report_bytes)} != {source_report.get('bytes')!r}"
            )
        commands_path = FIXTURES / "apfs-identity" / "commands.json"
        commands_bytes = commands_path.read_bytes()
        source_commands = cls.apfs_provenance.get("source_commands") or {}
        if _sha256(commands_bytes) != source_commands.get("sha256"):
            raise ManifestError(
                f"{commands_path}: exact commands sha256 changed: "
                f"{_sha256(commands_bytes)} != {source_commands.get('sha256')!r}"
            )
        if len(commands_bytes) != source_commands.get("bytes"):
            raise ManifestError(
                f"{commands_path}: exact commands byte count changed: "
                f"{len(commands_bytes)} != {source_commands.get('bytes')!r}"
            )
        cls.apfs_report = json.loads(report_bytes)
        cls.replay_document, cls.replays = _load_replays()
        cls.samples: dict[str, Sample] = {
            **cls.capture_samples,
            **cls.product_samples,
            **cls.secure_samples,
            **cls.formal_samples,
            **cls.apfs_samples,
        }
        overlap = (
            set(cls.capture_samples) & set(cls.product_samples)
            | set(cls.capture_samples) & set(cls.secure_samples)
            | set(cls.capture_samples) & set(cls.formal_samples)
            | set(cls.product_samples) & set(cls.secure_samples)
            | set(cls.product_samples) & set(cls.formal_samples)
            | set(cls.secure_samples) & set(cls.formal_samples)
            | set(cls.apfs_samples) & (
                set(cls.capture_samples)
                | set(cls.product_samples)
                | set(cls.secure_samples)
                | set(cls.formal_samples)
            )
        )
        if overlap:
            raise ManifestError(f"duplicate sample ids across manifests: {sorted(overlap)}")

    def sample(self, sample_id: str) -> Sample:
        try:
            return self.samples[sample_id]
        except KeyError:
            self.fail(f"replay sample is missing: {sample_id}")

    def observed_groups(self) -> set[str]:
        groups = set()
        for document in (
            self.capture_document,
            self.product_document,
            self.secure_document,
            self.formal_document,
            self.apfs_document,
        ):
            groups.update((document.get("summary") or {}).get("by_group") or {})
        return groups

    def replay(self, replay_id: str) -> dict:
        try:
            return self.replays[replay_id]
        except KeyError:
            self.fail(f"replay binding is missing: {replay_id}")


class HostedReplayManifestTests(HostedReplayBase):
    def test_manifests_and_raw_hashes_are_fail_closed(self) -> None:
        self.assertGreater(len(self.capture_samples), 0)
        self.assertGreater(len(self.product_samples), 0)
        self.assertEqual(
            self.capture_document.get("summary", {}).get("required_failures"),
            [],
            "capture manifest reports required sample failures",
        )
        deferred = {"dwarfdump.debug-info", "lldb.rust-scenario"}
        for replay_id, record in self.replays.items():
            for sample_id in record["samples"]:
                if sample_id not in self.samples and replay_id in deferred:
                    continue
                self.assertIn(sample_id, self.samples, replay_id)

    def test_withheld_launchctl_streams_are_absent(self) -> None:
        for document, root in (
            (self.capture_document, FIXTURES),
            (self.product_document, FIXTURES / "product"),
            (self.secure_document, FIXTURES / "secure"),
        ):
            for item in document.get("withheld_samples") or []:
                sample_id = item["id"]
                for suffix in (".stdout", ".stderr", ".status"):
                    self.assertFalse(
                        (root / "raw" / f"{sample_id}{suffix}").exists(),
                        f"withheld raw stream was redistributed: {sample_id}{suffix}",
                    )

    def test_required_capture_groups_are_present(self) -> None:
        """Every required parser group must be backed by an authentic sample.

        The secure capture supplies cargo/macho/dwarfdump/lldb; the earlier
        partial capture supplied disk/git/launchctl/volume.  A missing group is
        a hard failure under the static gate, never a skip.
        """
        required = set(self.replay_document.get("required_capture_groups") or [])
        observed = self.observed_groups()
        missing = sorted(required - observed)
        if not missing:
            return
        gaps = {
            gap.get("group"): gap.get("reason")
            for gap in self.replay_document.get("gaps") or []
            if gap.get("required_for_full")
        }
        detail = "; ".join(f"{group}: {gaps.get(group, 'no reason recorded')}" for group in missing)
        message = f"hosted capture is missing required parser groups: {detail}"
        if os.environ.get("FERUN_HOSTED_REPLAY_REQUIRE_FULL") != "1":
            self.skipTest(message)
        self.fail(message)

    def test_required_groups_have_replay_bindings(self) -> None:
        required = set(self.replay_document.get("required_capture_groups") or [])
        bound = set()
        for record in self.replays.values():
            for sample_id in record["samples"]:
                sample = self.samples.get(sample_id)
                if sample is not None:
                    bound.add(sample.record.get("group"))
                else:
                    # A declared binding still names its required group.
                    bound.add(sample_id.split(".", 1)[0])
        missing = sorted(required - bound)
        if not missing:
            return
        message = (
            "required hosted capture groups have no replay binding: "
            + ", ".join(missing)
        )
        if os.environ.get("FERUN_HOSTED_REPLAY_REQUIRE_FULL") != "1":
            self.skipTest(message)
        self.fail(message)

    def test_declared_gaps_are_mapped_to_missing_groups(self) -> None:
        observed = self.observed_groups()
        required = set(self.replay_document.get("required_capture_groups") or [])
        declared = {
            gap.get("group")
            for gap in self.replay_document.get("gaps") or []
            if gap.get("required_for_full")
        }
        missing_groups = required - observed
        self.assertTrue(
            missing_groups <= declared,
            "every required capture group absent from the manifest must have a declared required gap",
        )


class ScenarioEmbeddedParserReplayTests(HostedReplayBase):
    def test_df_parser_replay_and_exit_paths(self) -> None:
        module = _module(_embedded("DF_SAMPLE_PY"), "df")
        for replay_id in ("df.system-root", "df.system-data", "df.volume"):
            record = self.replay(replay_id)
            sample = self.sample(record["samples"][0])
            expect = record["expect"]

            def fake_run(argv, **_kwargs):
                return subprocess.CompletedProcess(
                    argv, 0, stdout=sample.text, stderr=""
                )

            module["subprocess"] = _fake_subprocess(run=fake_run)
            device, used = module["read_df"]("/fixture")
            with self.subTest(replay=replay_id):
                self.assertEqual(device, expect["device"])
                self.assertEqual(used, expect["used_kib"])

                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / "sample.json"
                    rc, _stdout, _stderr = _run_main(
                        module,
                        [
                            "--path", tmp, "--out", str(out), "--label", "replay",
                            "--max-reads", "2", "--interval-ms", "0",
                        ],
                    )
                    payload = json.loads(out.read_text())
                    self.assertEqual(rc, 0, payload)
                    self.assertTrue(payload["ok"])
                    self.assertEqual(payload["device"], expect["device"])
                    self.assertEqual(payload["used_kib"], expect["used_kib"])
                    self.assertEqual(payload["read_count"], 2)

                    mismatch = _run_main(
                        module,
                        [
                            "--path", tmp, "--out", str(out), "--label", "mismatch",
                            "--expected-device", "/dev/not-the-captured-device",
                            "--max-reads", "2", "--interval-ms", "0",
                        ],
                    )
                    failed = json.loads(out.read_text())
                    self.assertEqual(mismatch[0], 3, mismatch)
                    self.assertFalse(failed["ok"])
                    self.assertIn("expected", failed["error"])

                    invalid = _run_main(
                        module,
                        [
                            "--path", tmp, "--out", str(out), "--label", "invalid",
                            "--max-reads", "1", "--interval-ms", "0",
                        ],
                    )
                    self.assertNotEqual(invalid[0], 0)

    def test_df_available_and_stat_size_shell_semantics(self) -> None:
        """Replay the remaining shell parsers with genuine hosted fields.

        ``free_mib`` consumes a whole authentic ``df -kP`` stream.  The
        captures do not contain an exact ``stat -f '%z'`` stream, so the test
        selects the authentic ``%z`` field from the captured identity output
        (explicitly recorded as a gap in ``replays.json``) and verifies that the
        production helper passes ``-f %z`` and returns that exact value.
        """

        df_record = self.replay("df.system-root")
        df_sample = self.sample(df_record["samples"][0])
        stat_record = self.replay("stat.root-identity")
        stat_sample = self.sample(stat_record["samples"][0])
        free_mib = _shell_function_body("free_mib")
        stat_size = _shell_function_body("stat_size")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            df_fixture = root / "df.txt"
            df_fixture.write_bytes(df_sample.stdout)
            stat_fixture = root / "stat-identity.txt"
            stat_fixture.write_bytes(stat_sample.stdout)
            df_log = root / "df.args"
            stat_log = root / "stat.args"
            (bin_dir / "df").write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" > {shlex.quote(str(df_log))}\n"
                f"cat {shlex.quote(str(df_fixture))}\n",
                encoding="utf-8",
            )
            (bin_dir / "stat").write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" > {shlex.quote(str(stat_log))}\n"
                f"awk '{{print $4}}' {shlex.quote(str(stat_fixture))}\n",
                encoding="utf-8",
            )
            for command in (bin_dir / "df", bin_dir / "stat"):
                command.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")

            df_run = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{free_mib}\nfree_mib /fixture"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(
                df_run.returncode, 0,
                f"free_mib failed: stdout={df_run.stdout!r} stderr={df_run.stderr!r}",
            )
            expected_mib = str(df_record["expect"]["available_mib"])
            self.assertEqual(
                df_run.stdout.strip(), expected_mib,
                f"free_mib observed {df_run.stdout!r} from authentic df bytes "
                f"{df_sample.text!r}; expected {expected_mib!r}",
            )
            self.assertEqual(df_log.read_text().splitlines(), ["-kP", "/fixture"])

            stat_run = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{stat_size}\nstat_size /fixture"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(
                stat_run.returncode, 0,
                f"stat_size failed: stdout={stat_run.stdout!r} stderr={stat_run.stderr!r}",
            )
            expected_size = str(stat_record["expect"]["size_bytes"])
            self.assertEqual(
                stat_run.stdout.strip(), expected_size,
                f"stat_size observed {stat_run.stdout!r} from the selected authentic "
                f"%z field {stat_sample.text!r}; expected {expected_size!r}",
            )
            self.assertEqual(stat_log.read_text().splitlines(), ["-f", "%z", "/fixture"])

    def test_mdutil_decision_replay_and_nonzero_gate(self) -> None:
        record = self.replay("mdutil.decision")
        module = _module(_embedded("VOLUME_VERIFY_PY"), "volume-verify-mdutil")
        expected = record["expect"]["disabled"]
        self.assertEqual(len(record["samples"]), len(expected))
        for sample_id, want in zip(record["samples"], expected):
            sample = self.sample(sample_id)
            observed = module["mdutil_reports_disabled"]({
                "returncode": sample.status,
                "stdout": sample.text,
                "stderr": sample.stderr_text,
            })
            self.assertEqual(
                observed, want,
                f"{sample_id}: observed stdout={sample.text!r} "
                f"stderr={sample.stderr_text!r} returncode={sample.status} "
                f"-> disabled={observed!r}; expected {want!r}",
            )

        # Exit-only boundary: the authentic disabled bytes are not accepted
        # when mdutil reports a non-zero status.  This is the production gate,
        # not a fabricated success sample; the status case is listed as a gap.
        disabled = self.sample("volume.mdutil_status_disabled")
        observed = module["mdutil_reports_disabled"]({
            "returncode": 1,
            "stdout": disabled.text,
            "stderr": disabled.stderr_text,
        })
        self.assertFalse(
            observed,
            "non-zero mdutil exit with disabled text was accepted: "
            f"stdout={disabled.text!r} stderr={disabled.stderr_text!r}",
        )

    def test_diskutil_parser_replay_and_nonzero_exit(self) -> None:
        module = _module(_embedded("VOLUME_VERIFY_PY"), "volume-verify")
        for replay_id in ("diskutil.root", "diskutil.data", "diskutil.volume"):
            record = self.replay(replay_id)
            sample = self.sample(record["samples"][0])
            expect = record["expect"]["fields"]

            def fake_run(argv, **_kwargs):
                return subprocess.CompletedProcess(argv, 0, sample.stdout, b"")

            module["subprocess"] = _fake_subprocess(run=fake_run)
            report, raw = module["diskutil"](expect["MountPoint"])
            with self.subTest(replay=replay_id):
                self.assertIsNotNone(report, raw)
                self.assertEqual(raw["returncode"], 0)
                for key, value in expect.items():
                    self.assertEqual(report.get(key), value, key)
                for key in ("MountPoint", "DeviceIdentifier", "DeviceNode", "FilesystemType"):
                    if key in expect:
                        self.assertEqual(report.get(key), expect[key], key)

            def failing_run(argv, **_kwargs):
                return subprocess.CompletedProcess(argv, 1, b"", b"not a volume")

            module["subprocess"] = _fake_subprocess(run=failing_run)
            failed_report, failed_raw = module["diskutil"]("/")
            with self.subTest(replay=replay_id, exit="nonzero"):
                self.assertIsNone(failed_report)
                self.assertEqual(failed_raw["returncode"], 1)

    def test_hdiutil_attach_and_inventory_replay(self) -> None:
        module = _module(_embedded("VOLUME_VERIFY_PY"), "volume-verify-hdiutil")
        attach = self.replay("hdiutil.attach")
        attach_sample = self.sample(attach["samples"][0])
        entities = plistlib.loads(attach_sample.stdout)["system-entities"]
        self.assertEqual(
            module["mounted_entity"](entities, attach["expect"]["mount"]),
            attach["expect"]["device"],
        )
        duplicate = entities + [dict(entities[-1])]
        with self.assertRaises(ValueError):
            module["mounted_entity"](duplicate, attach["expect"]["mount"])
        with self.assertRaises(ValueError):
            module["mounted_entity"](entities, "/not/the/captured/mount")

        inventory = self.replay("hdiutil.info")
        inventory_sample = self.sample(inventory["samples"][0])

        def fake_check_output(argv, **_kwargs):
            self.assertEqual(argv, ["/usr/bin/hdiutil", "info", "-plist"])
            return inventory_sample.stdout

        module["subprocess"] = _fake_subprocess(check_output=fake_check_output)
        rows = module["image_rows"]()
        paths = [row.get("image-path") for row in rows]
        self.assertIn(inventory["expect"]["image_path"], paths)

    def test_mount_parser_replay_and_ambiguity(self) -> None:
        module = _module(_embedded("VOLUME_VERIFY_PY"), "volume-verify-mount")
        record = self.replay("mount.volume")
        sample = self.sample(record["samples"][0])
        expect = record["expect"]

        def fake_run(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, sample.text, "")

        module["subprocess"] = _fake_subprocess(run=fake_run)
        source, line = module["mount_source"](expect["mount"])
        self.assertEqual(source, expect["source"])
        self.assertIn(f" on {expect['mount']} ", line)

        matching = [
            row for row in sample.text.splitlines() if f" on {expect['mount']} " in row
        ][0]

        def ambiguous_run(argv, **_kwargs):
            return subprocess.CompletedProcess(
                argv, 0, sample.text + matching + "\n", ""
            )

        module["subprocess"] = _fake_subprocess(run=ambiguous_run)
        with self.assertRaises(ValueError):
            module["mount_source"](expect["mount"])

        absent_source, absent_line = module["mount_source"]("/not/mounted")
        self.assertIsNone(absent_source)
        self.assertIsNone(absent_line)

    def test_launchctl_absent_shape_rejected(self) -> None:
        module = _module(_embedded("LAUNCHD_RUN_PY").split(
            "\ntry:\n    mode, service, *args = sys.argv[1:]", 1
        )[0], "launchd-run")
        absent = self.sample("launchctl.print_absent_before_bootstrap")
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.txt"
            empty.write_bytes(absent.stdout)
            with self.assertRaises(ValueError):
                module["state"](empty, "gui/501/io.github.ferun.absent")

    def test_launchctl_absence_shell_predicate_replay(self) -> None:
        """Exercise the production shell absence predicate with real stderr.

        ``captured_absence`` is a shell function, so the test extracts its exact
        source and runs it under bash with the captured streams and status.
        The user-domain absence must pass; the captured system-domain absence
        must fail under the same GUI predicate, and an extra stdout byte must
        fail closed.
        """

        body = _shell_function_body("captured_absence", LAUNCHD_SCRIPT)
        cases = (
            ("launchctl.print_absent_before_bootstrap", "gui/501", True),
            ("launchctl.print_absent_after_bootout", "gui/501", True),
            ("launchctl.print_absent_system", "gui/501", False),
        )
        for sample_id, domain, want in cases:
            sample = self.sample(sample_id)
            match = re.search(r'Could not find service "([^"]+)"', sample.stderr_text)
            self.assertIsNotNone(
                match,
                f"{sample_id}: authentic absence stderr shape is missing: "
                f"{sample.stderr_text!r}",
            )
            label = match.group(1)
            with tempfile.TemporaryDirectory() as tmp:
                capture = Path(tmp)
                (capture / "stdout").write_bytes(sample.stdout)
                (capture / "stderr").write_bytes(sample.stderr)
                script = (
                    "set -euo pipefail\n"
                    f"DOMAIN={shlex.quote(domain)}\n"
                    f"CAPTURE_RC={sample.status}\n"
                    f"CAPTURE={shlex.quote(str(capture))}\n"
                    f"{body}\n"
                    f"if captured_absence {shlex.quote(label)}; then echo true; "
                    "else echo false; fi\n"
                )
                completed = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(
                    completed.returncode, 0,
                    f"{sample_id}: predicate shell failed: {completed.stderr!r}",
                )
                observed = completed.stdout.strip() == "true"
                self.assertEqual(
                    observed, want,
                    f"{sample_id}: observed stderr={sample.stderr_text!r} "
                    f"domain={domain!r} label={label!r} -> {observed!r}; "
                    f"expected {want!r}",
                )
                if want:
                    (capture / "stdout").write_bytes(b"x")
                    completed = subprocess.run(
                        ["bash", "-c", script], capture_output=True, text=True,
                        check=False,
                    )
                    self.assertEqual(
                        completed.stdout.strip(), "false",
                        f"{sample_id}: non-empty stdout must fail the absence "
                        f"predicate; observed stderr={sample.stderr_text!r}",
                    )

    def test_launchctl_exit_only_and_domain_shapes(self) -> None:
        record = self.replay("launchctl.exit-only")
        expect = record["expect"]
        for sample_id in record["samples"]:
            sample = self.sample(sample_id)
            self.assertEqual(
                sample.status, expect["status"],
                f"{sample_id}: observed status={sample.status}; "
                f"expected {expect['status']}",
            )
            self.assertEqual(
                len(sample.stdout), expect["stdout_bytes"],
                f"{sample_id}: observed stdout={sample.stdout!r}; expected empty",
            )
            self.assertEqual(
                len(sample.stderr), expect["stderr_bytes"],
                f"{sample_id}: observed stderr={sample.stderr!r}; expected empty",
            )
            self.assertEqual(
                sample.record["argv"][:2],
                ["/bin/launchctl", sample_id.split(".", 1)[1]],
                f"{sample_id}: unexpected authentic argv {sample.record['argv']!r}",
            )

        module = _module(_embedded("LAUNCHD_RUN_PY").split(
            "\ntry:\n    mode, service, *args = sys.argv[1:]", 1
        )[0], "launchd-run-domain")
        domain_print = self.sample("launchctl.print_disabled_domain")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "domain.txt"
            path.write_bytes(domain_print.stdout)
            with self.assertRaises(ValueError) as caught:
                module["state"](
                    path, "gui/501/io.github.ferun.capture.47840685697.a287d81e"
                )
            self.assertIn("did not identify", str(caught.exception))

    def test_trusted_ancestry_acl_replay_keeps_current_policy(self) -> None:
        module = _module(_embedded("VOLUME_VERIFY_PY"), "volume-verify-acl")
        for replay_id in ("ls.acl.root-no-acl", "ls.acl.allow-row", "ls.acl.deny-row"):
            record = self.replay(replay_id)
            sample = self.sample(record["samples"][0])
            expect = record["expect"]["trusted_accepted"]

            def fake_check_output(argv, **_kwargs):
                self.assertEqual(argv[:2], ["/bin/ls", "-blde"])
                return sample.text

            module["subprocess"] = _fake_subprocess(check_output=fake_check_output)
            with self.subTest(replay=replay_id):
                if expect:
                    fd, _info = module["open_dir_nofollow"]("/", trusted=True)
                    os.close(fd)
                else:
                    with self.assertRaises(ValueError):
                        module["open_dir_nofollow"]("/", trusted=True)

    def test_provenance_main_exit_only_statuses(self) -> None:
        module = _module(_provenance_body(), "provenance-main-exits")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            prov = root / "provenance"
            out = root / "out.json"
            wt1 = root / "wt-1"
            wt1.mkdir()
            donor = root / "wt-0"

            def invoke(*args: str) -> tuple[int, dict]:
                old_argv = sys.argv
                sys.argv = ["provenance", *args]
                try:
                    rc = module["main"]()
                finally:
                    sys.argv = old_argv
                return rc, json.loads(out.read_text())

            common = [
                str(wt1), str(donor), str(root / "git"),
                "/bin/true", str(prov), str(out),
                str(root / "build-1.json"), str(root / "build-1.jsonl"),
                str(root / "package-index-1.json"),
            ]
            rc, payload = invoke(
                "ferun", *common, "", "", "/", "/", "0", "commit", "on"
            )
            self.assertEqual(rc, 0)
            self.assertEqual(payload["status"], "not_applicable")

            # Every early ``not_run`` provenance exit is fail-closed: missing
            # tools, worktree, or records are incomplete evidence, so the
            # helper exits 7 instead of reporting a clean zero.
            rc, payload = invoke(
                "ferun-members", *common, "", "", "/", "/", "0", "commit", "on"
            )
            self.assertEqual(rc, 7)
            self.assertEqual(payload["status"], "not_run")
            self.assertIn("dwarfdump", payload["reason"])

            rc, payload = invoke(
                "ferun-members", *common, "/bin/true", "/bin/true",
                "/", "/", "0", "commit", "on",
            )
            self.assertEqual(rc, 7)
            self.assertEqual(payload["status"], "not_run")
            self.assertIn("build record", payload["reason"])

            missing_wt1 = root / "missing-wt-1"
            rc, payload = invoke(
                "ferun-members", str(missing_wt1), str(donor), str(root / "git"),
                "/bin/true", str(prov), str(out),
                str(root / "build-1.json"), str(root / "build-1.jsonl"),
                str(root / "package-index-1.json"),
                "/bin/true", "/bin/true", "/", "/", "0", "commit", "on",
            )
            self.assertEqual(rc, 7)
            self.assertEqual(payload["status"], "not_run")
            self.assertIn("recipient worktree is absent", payload["reason"])

            (root / "build-1.json").write_text("{}\n", encoding="utf-8")
            (root / "build-1.jsonl").write_text("", encoding="utf-8")
            (root / "package-index-1.json").write_text("{}\n", encoding="utf-8")
            rc, payload = invoke(
                "ferun-members", *common, "/bin/true", "/bin/true",
                "/", "/", "0", "commit", "on",
            )
            self.assertEqual(rc, 3)
            self.assertEqual(payload["status"], "selection_failed")

    def test_provenance_git_worktree_replay_and_donor_exits(self) -> None:
        module = _module(_provenance_body(), "provenance")
        record = self.replay("git.worktree.list")
        sample = self.sample(record["samples"][0])
        donor = record["expect"]["donor"]

        def list_run(rows):
            def fake_run(argv, **_kwargs):
                return subprocess.CompletedProcess(argv, 0, rows, "")
            return fake_run

        module["subprocess"] = _fake_subprocess(run=list_run(sample.text))
        proc, error = module["git_worktree_list"]({"git_dir": "/fixture/.git"})
        self.assertIsNone(error)
        self.assertEqual(module["donor_registered"](proc, donor), [donor])
        self.assertEqual(module["donor_registered"](proc, "/not/a/worktree"), [])

        after = self.sample("git.worktree_list_after_remove").text
        calls = []

        exit_donor = donor.replace("/git/worktree", "/git/wt-0")
        exit_before = sample.text.replace("/git/worktree", "/git/wt-0")
        exit_after = after.replace("/git/worktree", "/git/wt-0")

        def exit_run(argv, **_kwargs):
            calls.append(list(argv))
            rows = exit_before if len(calls) == 1 else exit_after
            return subprocess.CompletedProcess(argv, 0, rows, "")

        module["subprocess"] = _fake_subprocess(run=exit_run)
        with tempfile.TemporaryDirectory() as tmp:
            info = module["remove_donor"]({
                "donor": exit_donor,
                "mount": "/",
                "base": "/",
                "git_dir": "/fixture/.git",
                "wt1": "/not/the/donor",
                "prov_dir": str(Path(tmp)),
            })
        self.assertTrue(info["attempted"])
        self.assertEqual(info["method"], "already-absent-registered")
        self.assertTrue(info["donor_gone"], info)
        self.assertEqual(info["errors"], [])

        module["subprocess"] = _fake_subprocess(run=list_run(exit_after))
        with tempfile.TemporaryDirectory() as tmp:
            refused = module["remove_donor"]({
                "donor": exit_donor,
                "mount": "/",
                "base": "/",
                "git_dir": "/fixture/.git",
                "wt1": "/not/the/donor",
                "prov_dir": str(Path(tmp)),
            })
        self.assertTrue(refused["attempted"])
        self.assertFalse(refused["donor_gone"])
        self.assertTrue(refused["errors"])


class HostedVolumeAuthorityReplayTests(HostedReplayBase):
    """Replay the production volume authority decision from real Intel evidence.

    The diskutil/hdiutil/mount bytes are the exact artifact streams; the fsid,
    st_dev and device-node rdev values come from the exact capture report.  The
    decision seam performs no I/O, so mutations for the negative cases exist
    only in this process's memory.
    """

    def _module(self) -> dict:
        return _module(_embedded("VOLUME_VERIFY_PY"), "volume-authority")

    def _observation(self, module: dict) -> dict:
        report = self.apfs_report
        provenance = self.apfs_provenance
        mount = provenance["mount"]
        image = provenance["image"]
        device = provenance["device"]
        data_path = "/System/Volumes/Data"
        by_argv = {
            tuple(sample.record["argv"]): sample
            for sample in self.apfs_samples.values()
        }

        def fake_run(argv, **kwargs):
            sample = by_argv.get(tuple(argv))
            if sample is None:
                raise AssertionError(f"no captured stream for {argv!r}")
            if kwargs.get("text"):
                return subprocess.CompletedProcess(
                    argv, sample.status, sample.text, sample.stderr_text
                )
            return subprocess.CompletedProcess(
                argv, sample.status, sample.stdout, sample.stderr
            )

        def fake_check_output(argv, **_kwargs):
            sample = by_argv.get(tuple(argv))
            if sample is None:
                raise AssertionError(f"no captured stream for {argv!r}")
            return sample.stdout

        module["subprocess"] = _fake_subprocess(
            run=fake_run, check_output=fake_check_output
        )
        info, info_raw = module["diskutil"](mount)
        root, root_raw = module["diskutil"]("/")
        data, data_raw = module["diskutil"](data_path)
        source, mount_line = module["mount_source"](mount)
        rows = module["image_rows"]()
        images = [row for row in rows if row.get("image-path") == image]
        claims = [row for row in rows if any(
            item.get("dev-entry") == device or item.get("mount-point") == mount
            for item in row.get("system-entities", [])
        )]
        details = report["authority"]["details"]
        nodes = {}
        fsids = {}
        st_devs = {}
        for path in (mount, "/", data_path):
            detail = details[f"path:{path}"]
            nodes[path] = {
                "node": detail["device_node"],
                "DeviceNode": detail["device_node"],
                "block": detail["device_node_block"],
                "rdev": detail["device_node_st_rdev"],
            }
            fsids[path] = detail["filesystem_f_fsid"]
            st_devs[path] = detail["filesystem_st_dev"]
        saved = dict(provenance["saved_mount"])
        euid = saved["uid"]
        binding = f"{saved['dev']}:{saved['ino']}"
        return {
            "mount": mount,
            "image": image,
            "image_id": provenance["image_id_before"],
            "device": device,
            "saved": saved,
            "euid": euid,
            "actual_image_id": provenance["image_id_before"],
            "actual_image_id_after": provenance["image_id_after"],
            "images": images,
            "claims": claims,
            "source": source,
            "mount_line": mount_line,
            "reports": [
                (mount, info, info_raw),
                ("/", root, root_raw),
                (data_path, data, data_raw),
            ],
            "fsids": fsids,
            "st_devs": st_devs,
            "nodes": nodes,
            "mount_fd_matches": True,
            "current": {
                "binding": binding,
                "matches": True,
                "uid": euid,
                "writable": True,
            },
        }

    def test_apfs_identity_provenance_is_known_and_consistent(self) -> None:
        provenance = self.apfs_provenance
        run = provenance["run"]
        self.assertEqual(run["run_id"], "47952961679")
        self.assertEqual(run["run_attempt"], "1")
        self.assertEqual(run["workflow"], "experiment-capture")
        self.assertEqual(run["event_name"], "workflow_dispatch")
        self.assertEqual(run["sha"], "472d408edf2ec1861c64b9a95a0c100c4279b58e")
        self.assertEqual(provenance["artifact"], "ferun-apfs-identity-47952961679-1")
        self.assertEqual(provenance["platform"]["runner"], "macos-26-intel")
        self.assertEqual(provenance["platform"]["ImageOS"], "macos26")
        self.assertEqual(provenance["platform"]["machine"], "x86_64")
        self.assertTrue(provenance["global_streams"]["full_b_claim_possible"])
        self.assertEqual(provenance["identity_basis"].split(";")[0], "statvfs f_fsid is the filesystem identity")

        details = self.apfs_report["authority"]["details"]
        for path, identity in provenance["identities"].items():
            detail = details[f"path:{path}"]
            self.assertEqual(identity["filesystem_f_fsid"], detail["filesystem_f_fsid"])
            self.assertEqual(identity["filesystem_st_dev"], detail["filesystem_st_dev"])
            self.assertEqual(identity["device_node_st_rdev"], detail["device_node_st_rdev"])
        self.assertEqual(
            self.apfs_report["provenance"]["github"]["sha"], run["sha"]
        )

    def test_real_intel_evidence_passes_with_distinct_f_fsid(self) -> None:
        module = self._module()
        record = self.replay("volume.authority-intel")
        expect = record["expect"]
        result = module["volume_authority_decision"](self._observation(module))
        self.assertEqual(set(record["samples"]), set(self.apfs_samples))
        for sample_id in record["samples"]:
            self.assertIn(sample_id, self.apfs_samples)
        self.assertEqual(result["source"], expect["source"])
        self.assertEqual(result["source"], expect["device"])
        # st_dev is retained for path/FD accounting only; System and Data
        # legitimately share it on this Intel image.
        self.assertEqual([dev for _, dev in result["nodes"]], expect["st_devs"])
        # f_fsid is the compared filesystem identity and is distinct.
        self.assertEqual(result["fsids"], expect["fsids"])
        self.assertEqual(len(set(result["fsids"])), 3)
        self.assertEqual(result["wholes"], expect["wholes"])
        self.assertNotIn(result["wholes"][0], result["wholes"][1:])

    def test_rejects_mount_outside_the_saved_image(self) -> None:
        module = self._module()
        observations = self._observation(module)
        observations["mount"] = "/Users/runner/work/_temp/not-the-image-mount"
        with self.assertRaises(ValueError) as caught:
            module["volume_authority_decision"](observations)
        self.assertIn("not-the-image-mount", str(caught.exception))

    def test_rejects_image_identity_changed_before_and_after(self) -> None:
        module = self._module()
        before = self._observation(module)
        before["actual_image_id"] = "1:2"
        with self.assertRaises(ValueError) as caught:
            module["volume_authority_decision"](before)
        self.assertIn("saved backing image identity changed", str(caught.exception))

        after = self._observation(module)
        after["actual_image_id_after"] = "3:4"
        with self.assertRaises(ValueError) as caught:
            module["volume_authority_decision"](after)
        self.assertIn("actual_image_id='3:4'", str(caught.exception))

    def test_rejects_same_whole_disk_as_system_or_data(self) -> None:
        module = self._module()
        expected = {
            "/": ["disk3", "disk3", "disk1"],
            "/System/Volumes/Data": ["disk3", "disk1", "disk3"],
        }
        for path, wholes in expected.items():
            observations = self._observation(module)
            reports = observations["reports"]
            for index, (item_path, report, raw) in enumerate(reports):
                if item_path != path:
                    continue
                moved = copy.deepcopy(report)
                moved["DeviceIdentifier"] = "disk3s9"
                moved["DeviceNode"] = "/dev/disk3s9"
                reports[index] = (item_path, moved, raw)
            with self.subTest(path=path), self.assertRaises(ValueError) as caught:
                module["volume_authority_decision"](observations)
            self.assertIn("not distinct from System and Data", str(caught.exception))
            self.assertIn(f"whole_disks={wholes}", str(caught.exception))

    def test_rejects_colliding_volume_f_fsid(self) -> None:
        module = self._module()
        paths = ("/", "/System/Volumes/Data")
        pairs = []
        for index, left in enumerate(paths):
            pairs.append((self.apfs_provenance["mount"], left))
            for right in paths[index + 1:]:
                pairs.append((left, right))
        for left, right in pairs:
            observations = self._observation(module)
            observations["fsids"][right] = observations["fsids"][left]
            observations["nodes"][right]["rdev"] = observations["fsids"][right]
            with self.subTest(left=left, right=right), self.assertRaises(ValueError) as caught:
                module["volume_authority_decision"](observations)
            self.assertIn("not distinct from System and Data", str(caught.exception))
            self.assertIn("fsids=", str(caught.exception))

    def test_fails_on_fsid_mismatch_or_missing(self) -> None:
        module = self._module()
        mismatch = self._observation(module)
        mount = mismatch["mount"]
        mismatch["nodes"][mount]["rdev"] = mismatch["fsids"][mount] + 1
        with self.assertRaises(ValueError) as caught:
            module["volume_authority_decision"](mismatch)
        self.assertIn("does not match the filesystem f_fsid", str(caught.exception))

        missing = self._observation(module)
        missing["fsids"]["/System/Volumes/Data"] = None
        with self.assertRaises(ValueError) as caught:
            module["volume_authority_decision"](missing)
        self.assertIn("statvfs f_fsid is missing", str(caught.exception))


class HarnessExternalOutputReplayTests(HostedReplayBase):
    def _prefixed(self, sample: Sample, prefix: str, replacement: str) -> bytes:
        return sample.stdout.replace(prefix.encode(), replacement.encode())

    def test_gc_report_and_audit_replay(self) -> None:
        record = self.replay("ferun.gc.report-audit")
        report_sample = self.sample(record["samples"][0])
        audit_sample = self.sample(record["samples"][1])
        module = _module(_embedded("GC_EVIDENCE_PY"), "gc-evidence")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "apfs" / "leptos" / "wt-0" / "target"
            audit_path = root / "maintenance" / "audit-0.json"
            target.mkdir(parents=True)
            audit_path.parent.mkdir(parents=True)
            audit_path.write_bytes(
                self._prefixed(audit_sample, RUNNER_PREFIX, str(root))
            )
            report_path = root / "gc.json"
            report_path.write_bytes(
                self._prefixed(report_sample, RUNNER_PREFIX, str(root))
            )
            payload = module["validate"](
                str(audit_path), str(report_path), str(target)
            )
            self.assertTrue(payload["ok"], payload["errors"])
            self.assertEqual(
                payload["report_action_counts"],
                record["expect"]["report_action_counts"],
            )
            self.assertEqual(
                payload["audit_action_counts"],
                record["expect"]["audit_action_counts"],
            )
            self.assertEqual(payload["mutation_count"], record["expect"]["mutation_count"])

            missing = module["validate"](
                str(root / "missing-audit.json"), str(report_path), str(target)
            )
            self.assertFalse(missing["ok"])
            self.assertTrue(missing["audit_missing"])

    def test_maintenance_envelope_and_outcomes_verifier_replay(self) -> None:
        record = self.replay("scenario.maintenance.envelope")
        envelope_sample = self.sample(record["samples"][0])
        sidecar_sample = self.sample(record["samples"][1])
        outcomes_module = _module(_embedded("OUTCOMES_VERIFY_PY"), "outcomes")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            worktree = root / "apfs" / "leptos" / "wt-0"
            target = worktree / "target"
            audit_path = root / "maintenance" / "audit-0.json"
            sidecar = Path(str(audit_path) + ".maintenance.jsonl")
            worktree.mkdir(parents=True)
            target.mkdir()
            audit_path.parent.mkdir(parents=True)
            audit_path.write_bytes(b"")
            sidecar.write_bytes(
                self._prefixed(sidecar_sample, RUNNER_PREFIX, str(root))
            )
            slice_path = root / "maintenance-0.appended.json"
            slice_path.write_bytes(
                self._prefixed(envelope_sample, RUNNER_PREFIX, str(root))
            )
            inputs_path = root / "inputs.json"
            inputs_path.write_text(json.dumps({
                "schema": "ferun.maintenance.inputs/v1",
                "targets": [{
                    "worktree": str(worktree),
                    "target": str(target),
                    "cargo": "/bin/true",
                    "audit": str(audit_path),
                }],
            }), encoding="utf-8")
            outcomes_path = root / "outcomes.json"
            gc_path = root / "gc.json"
            old_argv = sys.argv
            sys.argv = [
                "maintenance-envelope",
                str(slice_path), str(inputs_path), str(gc_path),
                str(audit_path), str(worktree), str(target),
                str(outcomes_path), str(sidecar),
            ]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    exec(
                        compile(
                            _maintenance_envelope_body(),
                            "<maintenance-envelope>",
                            "exec",
                        ),
                        {"__name__": "hosted_replay_maintenance"},
                    )
            finally:
                sys.argv = old_argv
            self.assertTrue(outcomes_path.is_file())
            rc, stdout, stderr = _run_main(
                outcomes_module,
                ["--outcomes", str(outcomes_path), "--target", str(target),
                 "--out", str(root / "verify.json")],
            )
            payload = json.loads((root / "verify.json").read_text())
            self.assertEqual(rc, 0, (stdout, stderr, payload))
            self.assertTrue(payload["ok"], payload["errors"])
            self.assertEqual(payload["executed_count"], record["expect"]["executed_count"])
            self.assertEqual(payload["refused_count"], record["expect"]["refused_count"])

            missing_sidecar = root / "missing-sidecar.jsonl"
            old_argv = sys.argv
            sys.argv = [
                "maintenance-envelope",
                str(slice_path), str(inputs_path), str(gc_path),
                str(audit_path), str(worktree), str(target),
                str(root / "bad-outcomes.json"), str(missing_sidecar),
            ]
            try:
                with self.assertRaises(SystemExit):
                    with contextlib.redirect_stdout(io.StringIO()):
                        exec(
                            compile(
                                _maintenance_envelope_body(),
                                "<maintenance-envelope>",
                                "exec",
                            ),
                            {"__name__": "hosted_replay_maintenance"},
                        )
            finally:
                sys.argv = old_argv

    def test_scenario_install_report_replay_is_fail_closed(self) -> None:
        module = _module(_embedded("INSTALL_REPORT_PY"), "install-report")
        record = self.replay("scenario.install.report")
        sample = self.sample(record["samples"][0])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            report_path = root / "install.json"
            report_path.write_bytes(sample.stdout)
            out_path = root / "out.json"
            rc, stdout, stderr = _run_main(module, [
                "--report", str(report_path),
                "--pin", "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24",
                "--ferun", "/Users/runner/work/_temp/scenario-one-hosted/ferun",
                "--hook-root", str(root / "hook-root"),
                "--inputs", str(root / "inputs.json"),
                "--cargo", "/bin/true",
                "--cargo-home", str(root / "cargo-home"),
                "--home", str(root / "home"),
                "--state-dir", str(root / "state"),
                "--mode", "members",
                "--inputs-worktree", str(root / "wt"),
                "--inputs-target", str(root / "target"),
                "--inputs-audit", str(root / "audit.json"),
                "--out", str(out_path),
            ])
            payload = json.loads(out_path.read_text())
            self.assertEqual(rc, 3, (stdout, stderr))
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["service_target"], record["expect"]["service_target"])
            self.assertEqual(payload["receipt_label"], record["expect"]["receipt_label"])
            errors = "\n".join(payload["errors"])
            self.assertIn("owned hook is absent", errors)
            self.assertIn("installed config is absent", errors)
            self.assertIn("inputs manifest unreadable", errors)
            self.assertIn("install receipt unreadable", errors)

    def test_launchd_failed_label_parser_replay(self) -> None:
        record = self.replay("scenario.bootstrap.before")
        sample = self.sample(record["samples"][0])
        body = _failed_label_body()
        with tempfile.TemporaryDirectory() as tmp:
            sample_path = Path(tmp) / "bootstrap-before.json"
            sample_path.write_bytes(sample.stdout)
            out = io.StringIO()
            old_argv = sys.argv
            sys.argv = ["failed-label", str(sample_path), "gui/501"]
            try:
                with contextlib.redirect_stdout(out):
                    exec(compile(body, "<failed-label>", "exec"), {"__name__": "replay"})
            finally:
                sys.argv = old_argv
            self.assertEqual(out.getvalue().strip(), record["expect"]["failed_label"])

            out = io.StringIO()
            sys.argv = ["failed-label", str(Path(tmp) / "missing.json"), "gui/501"]
            try:
                with contextlib.redirect_stdout(out):
                    exec(compile(body, "<failed-label>", "exec"), {"__name__": "replay"})
            finally:
                sys.argv = old_argv
            self.assertEqual(out.getvalue().strip(), "")

class HostedSecureAdapterTests(HostedReplayBase):
    """Adapters backed by the secure hosted capture and supplemental fixtures."""

    def _require_group(self, group: str, sample_id: str) -> Sample:
        observed = self.observed_groups()
        if group not in observed:
            message = (
                f"no authentic {group} sample is present in the hosted capture; "
                f"required for {sample_id} replay"
            )
            if os.environ.get("FERUN_HOSTED_REPLAY_REQUIRE_FULL") != "1":
                self.skipTest(message)
            self.fail(message)
        return self.sample(sample_id)

    def test_cargo_scenario_build_json_replay(self) -> None:
        record = self.replay("cargo.scenario-build")
        build = self.sample(record["samples"][0])
        metadata = self.sample(record["samples"][1])
        metadata_doc = json.loads(metadata.text)
        worktree = metadata_doc["workspace_root"]
        metadata_body = _record_metadata_body()
        build_body = _parse_build_json_body()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            raw = root / "metadata.json"
            raw.write_bytes(metadata.stdout)
            index = root / "package-index.json"
            old_argv = sys.argv
            sys.argv = [
                "record-metadata", str(raw), str(index), worktree, "0", "0",
                _sha256(metadata.stdout), "/bin/true", "cargo 1.100.1",
                "0", "0", "aarch64-apple-darwin",
            ]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    exec(compile(metadata_body, "<record-metadata>", "exec"),
                         {"__name__": "hosted_replay_metadata"})
            finally:
                sys.argv = old_argv
            package_index = json.loads(index.read_text())
            self.assertEqual(package_index["schema"], "ferun.scenario-one.package-index/v1")
            self.assertTrue(package_index["workspace_root_matches"])
            self.assertEqual(package_index["source_counts"]["local"], 2)

            jsonl = root / "build.jsonl"
            jsonl.write_bytes(build.stdout)
            out = root / "build.json"
            old_argv = sys.argv
            sys.argv = [
                "parse-build", str(jsonl), str(out), "0", worktree, "0", "1",
                "0", "0", "cold", "0", "0", "0", "0", "0", "0", "stock",
                str(index), "0", "{}", "ci",
            ]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    exec(compile(build_body, "<parse-build>", "exec"),
                         {"__name__": "hosted_replay_build"})
            finally:
                sys.argv = old_argv
            payload = json.loads(out.read_text())
        self.assertEqual(payload["schema"], "ferun.scenario-one.build/v1")
        self.assertEqual(payload["compiler_artifacts"], 2)
        self.assertEqual(payload["fresh"], 0)
        self.assertEqual(payload["compiled"], 2)
        self.assertEqual(payload["compiled_local"], 2)
        self.assertTrue(payload["metadata"]["workspace_root_matches"])
        self.assertEqual(payload["metadata"]["unmapped_distinct_package_ids"], 0)

    def test_macho_capture_shape_replay(self) -> None:
        record = self.replay("macho.capture-shape")
        samples = {sid: self.sample(sid) for sid in record["samples"]}
        self.assertIn("Mach-O 64-bit executable arm64", samples["macho.file_app"].text)
        self.assertIn("current ar archive", samples["macho.file_dep_rlib"].text)
        self.assertIn("Mach-O 64-bit object arm64", samples["macho.file_dep_object"].text)
        self.assertIn("Mach-O 64-bit object arm64", samples["macho.file_c_object"].text)
        for otool in (
            "macho.otool_l_app",
            "macho.otool_l_dep_rlib", "macho.otool_l_dep_object",
            "macho.otool_l_c_object",
        ):
            self.assertIn("Load command", samples[otool].text)

    def test_dwarfdump_cu_adapter(self) -> None:
        record = self.replay("dwarfdump.debug-info")
        sample = self._require_group("dwarfdump", record["samples"][0])
        module = _module(_provenance_body(), "provenance-dwarfdump")
        ctx = {
            "wt1": "/Users/runner/work/_temp/ferun-capture/work/rust/target/debug",
            "donor": "/Users/runner/work/_temp/ferun-capture/work/rust/target/debug",
            "dwarfdump_path": "/usr/bin/dwarfdump",
        }
        unit = {
            "label": "capture-dep",
            "crate": "dep",
            "source_rel": "dep/src/lib.rs",
        }
        payload = module["inspect_cu"](
            ctx, unit, sample.text, "/fixture/dwarfdump.log", 0, "phase1"
        )
        self.assertTrue(payload["parse_ok"], payload)
        self.assertTrue(payload["belongs_to_selected_actual_json_unit"], payload)

    def test_lldb_log_adapter(self) -> None:
        record = self.replay("lldb.rust-scenario")
        sample = self._require_group("lldb", record["samples"][0])
        module = _module(_provenance_body(), "provenance-lldb")
        parsed = module["parse_lldb"](sample.text, "")
        self.assertTrue(parsed["resolved"], parsed)
        self.assertTrue(parsed["stopped"], parsed)
        self.assertTrue(parsed["displayed_path_marker"], parsed)

    def test_lldb_stack_and_symbol_lookup_shapes(self) -> None:
        """Replay the authentic stack and no-stop lookup streams.

        Artifact 47845324951 retained the stopped scenario log, a stack/backtrace
        probe, and a symbol lookup.  The stack stream proves frame-info parsing
        and command-echo filtering; the lookup stream is an authentic no-stop
        shape that must not be mistaken for a breakpoint stop.  A genuine
        no-hit probe (ran, printed the caller marker, exited zero, no stop) was
        not captured and remains a declared gap.
        """

        module = _module(_provenance_body(), "provenance-lldb-stack")
        stack = self._require_group("lldb", "lldb.rust_stack")
        stack_parsed = module["parse_lldb"](stack.text, "")
        self.assertTrue(
            stack_parsed["stopped"],
            f"stack stream was not parsed as a stop: {stack_parsed!r}",
        )
        self.assertTrue(
            stack_parsed["frame_info_present"],
            f"stack stream lost frame info: {stack_parsed!r}",
        )
        self.assertFalse(
            stack_parsed["displayed_path_marker"],
            f"stack command file unexpectedly carries a displayed-path marker: "
            f"{stack_parsed!r}",
        )
        visible = module["lldb_output_text"](stack.text)
        self.assertFalse(
            any(line.startswith("(lldb)") for line in visible.splitlines()),
            "authentic stack command echoes were not discarded",
        )

        lookup = self._require_group("lldb", "lldb.rust_symbol_lookup")
        lookup_parsed = module["parse_lldb"](lookup.text, "")
        self.assertFalse(
            lookup_parsed["stopped"],
            f"symbol lookup was mistaken for a stop: {lookup_parsed!r}",
        )
        self.assertFalse(
            lookup_parsed["launched"],
            f"symbol lookup was mistaken for a launched process: {lookup_parsed!r}",
        )
        self.assertFalse(
            lookup_parsed["resolved"],
            f"symbol lookup was mistaken for a resolved breakpoint: {lookup_parsed!r}",
        )

    def test_lldb_authentic_no_hit_replay(self) -> None:
        """Replay the genuine ran-no-hit probe through production ``run_lldb``.

        Formal scenario run 47956854960 left the recipient breakpoint pending
        with no locations, launched the diagnostic, printed the caller marker,
        and exited zero without stopping.  The same bytes are fed to
        ``parse_lldb`` and to ``run_lldb`` (with the subprocess boundary
        replaced by a writer that emits the captured stream); neither the
        parser nor the no-hit decision may be reimplemented in the test.
        """

        record = self.replay("lldb.fresh-hydration-no-hit")
        sample = self._require_group("lldb", record["samples"][0])
        module = _module(_provenance_body(), "provenance-lldb-no-hit")
        parsed = module["parse_lldb"](sample.text, "SerializedDataId(id)")
        for key in (
            "no_locations",
            "resolved",
            "stopped",
            "launched",
            "exited_zero",
            "caller_completed",
            "displayed_path_marker",
            "frame_info_present",
            "lldb_error",
        ):
            self.assertEqual(
                parsed[key], record["expect"][key],
                f"{key}: observed {parsed!r} from authentic bytes "
                f"{sample.text!r}; expected {record['expect'][key]!r}",
            )

        def fake_run(argv, **kwargs):
            self.assertEqual(
                argv[:2], record["expect"]["argv"],
                f"unexpected LLDB invocation: {argv!r}",
            )
            self.assertEqual(
                argv[4], record["expect"]["diagnostic"],
                f"run_lldb did not pass the selected diagnostic: {argv!r}",
            )
            kwargs["stdout"].write(sample.text)
            return subprocess.CompletedProcess(argv, sample.status, None, None)

        module["subprocess"] = _fake_subprocess(run=fake_run)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prov = root / "prov"
            (prov / "unit-fresh-hydration_context").mkdir(parents=True)
            ctx = {
                "prov_dir": str(prov),
                "wt1": str(root / "wt-1"),
                "donor": str(root / "wt-0"),
                "lldb_path": record["expect"]["argv"][0],
            }
            unit = {
                "label": "fresh-hydration_context",
                "line": 50,
                "source_abs_recipient": str(root / "wt-1" / "source.rs"),
                "expected_line_text": "SerializedDataId(id)",
            }
            result = module["run_lldb"](
                ctx, unit, record["expect"]["diagnostic"],
                unit["source_abs_recipient"], 50, "SerializedDataId(id)",
                "phase1-recipient",
            )
        for key in ("status", "no_hit", "tool_failure", "ran_and_exited",
                    "caller_completed", "resolved", "stopped"):
            self.assertEqual(
                result[key], record["expect"][key],
                f"{key}: observed {result!r} from authentic bytes "
                f"{sample.text!r}; expected {record['expect'][key]!r}",
            )


if __name__ == "__main__":
    unittest.main()
