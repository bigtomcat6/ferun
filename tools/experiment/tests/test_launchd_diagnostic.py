"""Inert regressions for the focused launchd diagnostic and static gates.

No network, launchctl, mount, ferun binary, scheduler or product install is
used.  The tests exercise only the script's inert seams, the evidence
allowlist, and the workflow contracts.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXPERIMENT = ROOT / "tools" / "experiment"
SCRIPT = EXPERIMENT / "scripts" / "launchd-diagnostic.sh"
EVIDENCE = EXPERIMENT / "scripts" / "launchd-evidence.sh"
BASH = os.environ.get("BASH", "bash")


def run_script(*args: str, stdin: str | None = None,
               env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [BASH, str(SCRIPT), *args],
        input=stdin,
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )


def evidence_embedded(name: str) -> str:
    """Extract one embedded Python scanner from launchd-evidence.sh."""
    text = EVIDENCE.read_text(encoding="utf-8")
    marker = f'{name}="$(cat <<\'PY\'\n'
    start = text.index(marker) + len(marker)
    end = text.index("\nPY\n)\"", start)
    return text[start:end]


def shell_function_body(name: str) -> str:
    """Extract one exact shell function body from the diagnostic script."""
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    start = next(
        index for index, line in enumerate(lines)
        if line.startswith(f"{name}() {{")
    )
    end = start
    while not lines[end].rstrip().endswith("}"):
        end += 1
    return "\n".join(lines[start:end + 1])


def write_plist(path: Path, document: dict) -> None:
    with path.open("wb") as stream:
        plistlib.dump(document, stream, fmt=plistlib.FMT_XML, sort_keys=True)


class LaunchdDiagnosticInertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_check_is_inert_and_prints_the_plan(self) -> None:
        # The plan is inert and must print on every host that runs the Python
        # suite.  The hosted-only gate belongs to run/cleanup and is covered
        # separately below.
        env = dict(os.environ)
        env.pop("GITHUB_ACTIONS", None)
        env.pop("RUNNER_ENVIRONMENT", None)
        result = run_script("--check", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("formal_experiment=never", result.stdout)
        self.assertIn("actual  real", result.stdout)
        self.assertIn("control isolated", result.stdout)
        self.assertIn("definition.plist.bytes", result.stdout)
        self.assertIn("status-only-probe", result.stdout)

    def test_cleanup_rejects_local_call_before_any_state_lookup(self) -> None:
        env = os.environ.copy()
        env.pop("GITHUB_ACTIONS", None)
        env.pop("RUNNER_ENVIRONMENT", None)
        result = subprocess.run(
            [BASH, str(SCRIPT), "cleanup", "--out", str(self.root / "missing")],
            env=env, text=True, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GITHUB_ACTIONS=true is required", result.stderr)

    def run_with_inert_launchctl(self, mode: str) -> tuple[Path, subprocess.CompletedProcess[str]]:
        self.root = self.root.resolve()
        home = self.root / "runner-home"
        (home / "Library").mkdir(parents=True)
        out = self.root / "evidence"
        attempt = self.root / "diagnostics" / "attempt-fixture"
        attempt.mkdir(parents=True)
        definition = attempt / "definition.plist.bytes"
        write_plist(definition, {
            "Label": "io.github.ferun.maintenance." + "a" * 32,
            "ProgramArguments": ["/usr/bin/true", "PRIVATE_SENTINEL"],
            "StartInterval": 3600,
        })
        definition.chmod(0o600)
        fake = self.root / "fake-launchctl.py"
        fake.write_text('''import hashlib, json, os, plistlib, sys
from pathlib import Path
root, out = Path(os.environ["RUNNER_TEMP"]), Path(os.environ["OUT_FIXTURE"])
mode = os.environ["MODE_FIXTURE"]
state = root / "state-fixture.json"
command, target, *args = sys.argv[1:]
if command == "bootstrap":
    dest = Path(args[0])
    cell = dest.stem.removeprefix("ferun-launchd-diagnostic-")
    data = dest.read_bytes()
    label = plistlib.loads(data)["Label"]
    with (root / "attempts").open("a") as stream:
        print(cell, hashlib.sha256(data).hexdigest(), file=stream)
    print("PRIVATE_SENTINEL", file=sys.stderr)
    if mode == "interrupted":
        sys.exit(143)
    if "control" in cell:
        print("Bootstrap failed: 5: Input/output error", file=sys.stderr)
        sys.exit(5)
    if mode in ("present", "unknown"):
        state.write_text(json.dumps([target + "/" + label, str(dest)]))
    # success: no persisted live registration, so the exact target reads absent.
elif command == "print":
    parts = target.split("/")
    if len(parts) == 2:
        sys.exit(0)  # domain probe is present
    _, uid, label = parts
    if state.exists():
        expected, _dest = json.loads(state.read_text())
        if target == expected:
            if mode == "unknown":
                sys.exit(2)  # unrecognized status, never treated as absent
            sys.exit(0)  # present, identity ambiguous without parsed text
    print(f'Bad request.\\nCould not find service "{label}" in domain for user gui: {uid}', file=sys.stderr)
    sys.exit(113)
elif command == "bootout":
    (root / "bootout-called").touch()
    sys.exit(0)
else:
    sys.exit(127)
''', encoding="utf-8")
        script = SCRIPT.read_text(encoding="utf-8").rsplit('\ncommand="${1:-}"', 1)[0]
        script = script.replace('. "$SCRIPT_DIR/launchd-evidence.sh"', f'. {shlex.quote(str(EVIDENCE))}')
        # Status-only calls carry no parseable payload; route every launchctl
        # invocation through the inert fixture.
        script = script.replace('/bin/launchctl', 'fixture_launchctl')
        script += r'''
fixture_launchctl() { python3 "$RUNNER_TEMP/fake-launchctl.py" "$@"; }
require_hosted() { :; }
check_commands() { :; }
mount() { :; }
launchd_evidence_probes() { :; }
launchd_evidence_plist() { :; }
launchd_evidence_log_show() { :; }
launchd_evidence_diskutil() { :; }
private_dir() {
    python3 - "$1" <<'PY'
import os
import stat
import sys

st = os.lstat(sys.argv[1])
sys.exit(0 if (
    stat.S_ISDIR(st.st_mode)
    and not stat.S_ISLNK(st.st_mode)
    and st.st_uid == os.geteuid()
    and stat.S_IMODE(st.st_mode) == 0o700
) else 1)
PY
}
create_isolated_mount() {
    ISO_MOUNT="$WORK/apfs"
    ISO_HOME="$ISO_MOUNT/home"
    mkdir -p "$ISO_HOME/Library"
}
private_dir() {
    python3 - "$1" <<'PY'
import os
import stat
import sys

st = os.lstat(sys.argv[1])
sys.exit(0 if (
    stat.S_ISDIR(st.st_mode)
    and not stat.S_ISLNK(st.st_mode)
    and st.st_uid == os.geteuid()
    and stat.S_IMODE(st.st_mode) == 0o700
) else 1)
PY
}
run_rc=0
( mode_run --out "$OUT_FIXTURE" --diagnostics "$RUNNER_TEMP/diagnostics" ) || run_rc=$?
if [ "$MODE_FIXTURE" = present ] || [ "$MODE_FIXTURE" = unknown ]; then
    set_run_paths "$OUT_FIXTURE"
    ( mode_cleanup --out "$OUT_FIXTURE" ) \
        >"$OUT_FIXTURE/cleanup.stdout" 2>"$OUT_FIXTURE/cleanup.stderr" \
        || echo $? >"$OUT_FIXTURE/cleanup.rc"
fi
if [ "$MODE_FIXTURE" = present ]; then
    set_run_paths "$OUT_FIXTURE"
    before="$(cat "$WORK/active.json")"
    if write_active_state "io.github.ferun.launchd-diagnostic.overwrite" \
        "$WORK/other.plist" "02-control-real" "$(printf 'a%.0s' {1..64})"; then
        printf 'accepted\n' >"$OUT_FIXTURE/active-overwrite.txt"
    else
        printf 'refused\n' >"$OUT_FIXTURE/active-overwrite.txt"
    fi
    after="$(cat "$WORK/active.json")"
    if [ "$before" = "$after" ]; then
        printf 'unchanged\n' >>"$OUT_FIXTURE/active-overwrite.txt"
    else
        printf 'changed\n' >>"$OUT_FIXTURE/active-overwrite.txt"
    fi
fi
exit "$run_rc"
'''
        fixture = self.root / "diagnostic-fixture.sh"
        fixture.write_text(script, encoding="utf-8")
        env = dict(os.environ, RUNNER_TEMP=str(self.root), HOME=str(home), OUT_FIXTURE=str(out), MODE_FIXTURE=mode)
        return out, subprocess.run([BASH, str(fixture)], env=env, text=True, capture_output=True)

    def test_inert_matrix_records_four_attempts_with_exact_bytes_and_no_raw_upload(self) -> None:
        out, result = self.run_with_inert_launchctl("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads((out / "result.json").read_text())
        self.assertTrue(summary["evidence_complete"])
        self.assertEqual(summary["recorded_bootstraps"], 4)
        self.assertEqual([cell["bootstrap_exit_code"] for cell in summary["cells"]], [0, 5, 0, 5])
        self.assertTrue(all(cell["cleanup_verified"] for cell in summary["cells"]))
        # Confirmed absent after the run: only independently owned files are
        # unlinked.  No bootout is ever attempted from a status-only probe.
        self.assertFalse((self.root / "bootout-called").exists())
        attempts = [line.split() for line in (self.root / "attempts").read_text().splitlines()]
        self.assertEqual(len(attempts), 4)
        self.assertEqual(attempts[0][1], attempts[2][1])
        self.assertEqual(attempts[1][1], attempts[3][1])
        for path in out.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"PRIVATE_SENTINEL", path.read_bytes(), path)
                self.assertNotIn(path.suffix, {".plist", ".bytes", ".stderr"}, path)

    def test_inert_interrupted_bootstrap_is_not_a_recorded_attempt(self) -> None:
        out, result = self.run_with_inert_launchctl("interrupted")
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads((out / "result.json").read_text())
        self.assertFalse(summary["evidence_complete"])
        self.assertEqual(summary["recorded_bootstraps"], 0)
        self.assertFalse(list(out.glob("cells/*/bootstrap.rc")))

    def _assert_pending_recovery_performs_no_mutation(self, mode: str) -> None:
        out, result = self.run_with_inert_launchctl(mode)
        self.assertEqual(result.returncode, 3, result.stderr)
        summary = json.loads((out / "result.json").read_text())
        self.assertFalse(summary["evidence_complete"])
        # Pending stops the sequence: no later cell runs or bootstraps.
        self.assertEqual(summary["recorded_bootstraps"], 1)
        self.assertEqual(len(summary["cells"]), 1)
        self.assertEqual(summary["cells"][0]["status"], "cleanup-pending")
        self.assertEqual(sorted(path.name for path in (out / "cells").iterdir()),
                         ["01-actual-real"])
        self.assertEqual(int((out / "cleanup.rc").read_text().strip()), 3)
        self.assertIn("pending", (out / "cleanup.stderr").read_text())
        # Ambiguous live identity: no bootout, no unlink, no detach.
        self.assertFalse((self.root / "bootout-called").exists())
        self.assertTrue((self.root / "state-fixture.json").exists())
        self.assertTrue(list((self.root / "launchd-diagnostic-work").glob("*/active.json")))
        self.assertTrue(list((self.root / "runner-home").rglob("*.plist")))
        self.assertTrue(list((out / "cells").glob("*/probe.json")))
        return out

    def test_inert_present_recovery_performs_no_mutation(self) -> None:
        out = self._assert_pending_recovery_performs_no_mutation("present")
        # active.json is exclusive: a second write refuses and leaves it intact.
        self.assertEqual(
            (out / "active-overwrite.txt").read_text().splitlines(),
            ["refused", "unchanged"],
        )

    def test_inert_unknown_status_recovery_performs_no_mutation(self) -> None:
        self._assert_pending_recovery_performs_no_mutation("unknown")

    def test_probe_data_is_status_only_and_unknown_is_not_absent(self) -> None:
        code = evidence_embedded("LAUNCHD_PROBES_PY")

        def probe(domain_rc, label_rc, label="io.github.ferun.maintenance." + "a" * 32):
            raw = self.root / "raw"
            if raw.exists():
                for path in raw.iterdir():
                    path.unlink()
            raw.mkdir(parents=True, exist_ok=True)
            (raw / "domain-print.rc").write_text(f"{domain_rc}\n", encoding="utf-8")
            (raw / "disabled-print.rc").write_text("0\n", encoding="utf-8")
            if label_rc is not None:
                (raw / "label-print.rc").write_text(f"{label_rc}\n", encoding="utf-8")
            out = self.root / "probes.json"
            subprocess.run(
                [sys.executable, "-c", code, str(raw), str(out), label],
                check=True, capture_output=True, text=True,
            )
            document = json.loads(out.read_text())
            self.assertNotIn("stdout_bytes", json.dumps(document))
            self.assertNotIn("stderr", json.dumps(document))
            self.assertNotIn("scalars", json.dumps(document))
            return document

        not_probed = probe(0, None, label="")
        self.assertEqual(not_probed["label"]["probed"], False)
        self.assertEqual(not_probed["label"]["status"], "not-probed")

        absent = probe(0, 113)
        self.assertEqual(absent["label"]["status"], "absent")
        present = probe(0, 0)
        self.assertEqual(present["label"]["status"], "present")

        # A failed domain probe or an unrecognized target status is unknown,
        # never absent.
        failed_domain = probe(2, 113)
        self.assertEqual(failed_domain["label"]["status"], "unknown")
        unrecognized = probe(0, 5)
        self.assertEqual(unrecognized["label"]["status"], "unknown")

    def test_product_cleanup_requires_receipt_definition_and_absent_label(self) -> None:
        home = self.root / "iso"
        state = home / "Library" / "Application Support" / "ferun"
        agents = home / "Library" / "LaunchAgents"
        state.mkdir(parents=True)
        agents.mkdir(parents=True)
        uid = os.getuid()
        nonce = "a" * 32
        label = f"io.github.ferun.maintenance.{nonce}"
        target = f"gui/{uid}/{label}"
        out = self.root / "evidence"
        out.mkdir()
        receipt = state / "install-receipt.json"
        definition = agents / "io.github.ferun.maintenance.plist"
        stdout = state / f"{label}.stdout.log"
        stderr = state / f"{label}.stderr.log"
        report = self.root / "install.json"
        report.write_text(json.dumps({
            "schema": "ferun.install/v1",
            "scheduler": {
                "service_target": target,
                "stdout_path": str(stdout),
                "stderr_path": str(stderr),
                "files": [str(definition)],
            },
            "receipt": str(receipt),
        }), encoding="utf-8")
        body = shell_function_body("verify_product_cleanup")

        def run(status: str) -> str:
            script = (
                "set -euo pipefail\n"
                f"ISO_HOME={shlex.quote(str(home))}\n"
                f"OUT={shlex.quote(str(out))}\n"
                f"DOMAIN=gui/{uid}\n"
                f"probe_status() {{ PROBE_STATUS={shlex.quote(status)}; }}\n"
                f"{body}\n"
                f"if verify_product_cleanup {shlex.quote(str(report))}; "
                "then echo ok; else echo fail; fi\n"
            )
            completed = subprocess.run(
                [BASH, "-c", script], text=True, capture_output=True, check=False,
            )
            return completed.stdout.strip()

        self.assertEqual(run("absent"), "ok")
        self.assertEqual(run("present"), "fail")
        self.assertEqual(run("unknown"), "fail")
        receipt.write_text("{}", encoding="utf-8")
        self.assertEqual(run("absent"), "fail")
        receipt.unlink()
        definition.write_text("x", encoding="utf-8")
        self.assertEqual(run("absent"), "fail")
        definition.unlink()
        report.unlink()
        self.assertEqual(run("absent"), "fail")

    def test_failed_bootstrap_can_prove_rollback_without_install_report(self) -> None:
        work = self.root
        home = work / "apfs/home"
        state = home / "Library/Application Support/ferun"
        agents = home / "Library/LaunchAgents"
        hook = work / "install/repo/post-checkout"
        profile = home / ".cargo/config.toml"
        for directory in (state, agents, hook.parent, profile.parent):
            directory.mkdir(parents=True)
        nonce = "b" * 32
        label = f"io.github.ferun.maintenance.{nonce}"
        diag = work / "diagnostics"
        diag.mkdir(mode=0o700)
        attempt = diag / f"attempt-{nonce}"
        attempt.mkdir(mode=0o700)
        plist = attempt / "definition.plist.bytes"
        stdout = state / f"{label}.stdout.log"
        stderr = state / f"{label}.stderr.log"
        doc = {"Label": label, "StandardOutPath": str(stdout), "StandardErrorPath": str(stderr)}
        write_plist(plist, doc)
        plist.chmod(0o600)
        body = shell_function_body("verify_product_cleanup")

        def run(status: str) -> str:
            script = (
                "set -euo pipefail\n"
                f". {shlex.quote(str(EVIDENCE))}\n"
                f"WORK={shlex.quote(str(work))}\nISO_HOME={shlex.quote(str(home))}\n"
                f"OUT={shlex.quote(str(work / 'out'))}\nDOMAIN=gui/{os.getuid()}\n"
                f"ACTUAL_SHA={hashlib.sha256(plist.read_bytes()).hexdigest()}\n"
                f"probe_status() {{ [ \"$1\" = {label} ] || exit 88; PROBE_STATUS={status}; }}\n"
                f"{body}\n"
                f"if verify_product_cleanup {shlex.quote(str(attempt))} rollback; "
                "then echo ok; else echo fail; fi\n"
            )
            result = subprocess.run([BASH, "-c", script], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

        self.assertEqual(run("absent"), "ok")
        self.assertEqual(run("unknown"), "fail")
        self.assertEqual(run("present"), "fail")
        for residue in (state / "install-receipt.json", agents / "io.github.ferun.maintenance.plist",
                        stdout, stderr, hook, profile):
            with self.subTest(residue=residue):
                residue.symlink_to(self.root / "missing")
                self.assertEqual(run("absent"), "fail")
                residue.unlink()
        write_plist(plist, dict(doc, Label="io.github.ferun.maintenance." + "c" * 32))
        self.assertEqual(run("absent"), "fail")
        write_plist(plist, dict(doc, StandardOutPath=str(self.root / "not-owned.log")))
        self.assertEqual(run("absent"), "fail")

    def test_plist_check_accepts_timer_only(self) -> None:
        path = self.root / "safe.plist"
        write_plist(path, {
            "Label": "io.github.ferun.maintenance." + "a" * 32,
            "ProgramArguments": ["/usr/bin/true"],
            "StartInterval": 3600,
        })
        result = run_script("--plist-check", str(path))
        self.assertEqual(result.returncode, 0, result.stdout)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["timer_only"])

    def test_plist_check_rejects_run_at_load(self) -> None:
        path = self.root / "unsafe.plist"
        write_plist(path, {
            "Label": "io.github.ferun.maintenance." + "a" * 32,
            "ProgramArguments": ["/usr/bin/true"],
            "StartInterval": 3600,
            "RunAtLoad": True,
        })
        result = run_script("--plist-check", str(path))
        self.assertEqual(result.returncode, 3)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("RunAtLoad", payload["forbidden_keys"])

    def test_plist_check_rejects_missing_timer(self) -> None:
        path = self.root / "notimer.plist"
        write_plist(path, {
            "Label": "io.github.ferun.maintenance." + "b" * 32,
            "ProgramArguments": ["/usr/bin/true"],
        })
        result = run_script("--plist-check", str(path))
        self.assertEqual(result.returncode, 3)
        self.assertFalse(json.loads(result.stdout)["ok"])

    def test_plist_check_rejects_non_hourly_and_calendar_timers(self) -> None:
        for name, document in (
            ("minute.plist", {
                "Label": "io.github.ferun.maintenance." + "c" * 32,
                "ProgramArguments": ["/usr/bin/true"],
                "StartInterval": 60,
            }),
            ("calendar.plist", {
                "Label": "io.github.ferun.maintenance." + "d" * 32,
                "ProgramArguments": ["/usr/bin/true"],
                "StartCalendarInterval": {"Hour": 3},
            }),
        ):
            path = self.root / name
            write_plist(path, document)
            result = run_script("--plist-check", str(path))
            self.assertEqual(result.returncode, 3, result.stdout)
            self.assertFalse(json.loads(result.stdout)["ok"])

    def test_redact_replaces_only_roots_and_usernames(self) -> None:
        result = run_script(
            "--redact", "/Users/example", "/Volumes/Ferun",
            stdin="/Users/example/secret /Volumes/Ferun/x /Users/other/y\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "<HOME>/secret <MOUNT>/x /Users/<redacted>/y",
        )

    def test_attempt_enumeration_refuses_stale_siblings(self) -> None:
        parent = self.root / "diagnostics"
        (parent / "attempt-aaa").mkdir(parents=True)
        (parent / "attempt-bbb").mkdir()
        result = subprocess.run(
            [
                BASH, "-c",
                'source "$1"; launchd_evidence_attempt_dir "$2"',
                "_", str(EVIDENCE), str(parent),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "")

    def test_copy_inputs_never_copies_exact_bytes(self) -> None:
        parent = self.root / "diagnostics"
        attempt = parent / ("attempt-" + "c" * 32)
        attempt.mkdir(parents=True)
        write_plist(attempt / "definition.plist.bytes", {
            "Label": "io.github.ferun.maintenance." + "c" * 32,
            "ProgramArguments": ["/usr/bin/true"],
            "StartInterval": 3600,
        })
        (attempt / "bootstrap-before.txt").write_text("schema=before\n", encoding="utf-8")
        (attempt / "bootstrap-result.json").write_text('{"outcome":"failure"}\n', encoding="utf-8")
        out = self.root / "evidence"
        result = subprocess.run(
            [
                BASH, "-c",
                'source "$1"; launchd_evidence_copy_inputs "$2" "$3"',
                "_", str(EVIDENCE), str(parent), str(out / "input"),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((out / "input" / "definition.plist.bytes").exists())
        self.assertTrue((out / "input" / "bootstrap-before.json").is_file())
        self.assertTrue((out / "input" / "bootstrap-result.json").is_file())
        files = json.loads((out / "input" / "input-files.json").read_text(encoding="utf-8"))
        rows = {row["name"]: row for row in files["files"]}
        self.assertEqual(rows["definition.plist.bytes"]["reason"], "private-not-uploaded")
        self.assertIn("sha256", rows["definition.plist.bytes"])
        self.assertEqual(rows["bootstrap-before.json"]["reason"], "sanitized")
        self.assertEqual(rows["bootstrap-result.json"]["reason"], "sanitized")


class LaunchdWorkflowSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.static = (ROOT / ".github" / "workflows" / "static-script-checks.yml").read_text(
            encoding="utf-8"
        )
        self.diagnostic = (ROOT / ".github" / "workflows" / "launchd-diagnostic.yml").read_text(
            encoding="utf-8"
        )
        self.experiment = (ROOT / ".github" / "workflows" / "experiment.yml").read_text(
            encoding="utf-8"
        )

    def _code(self, text: str) -> str:
        return "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )

    def test_no_forbidden_triggers_or_secrets(self) -> None:
        cases = ((self.static, "static-script-checks.yml"),
                 (self.diagnostic, "launchd-diagnostic.yml"))
        for text, filename in cases:
            code = self._code(text)
            self.assertNotIn("pull_request_target", code)
            self.assertNotIn("secrets.", code)
            self.assertNotIn("self-hosted", code.lower())
            self.assertIn("permissions:\n  contents: read", code)
            if filename == "launchd-diagnostic.yml":
                self.assertNotRegex(code, r"(?m)^  push:")
                self.assertIn("run-ferun-launchd-diagnostic", code)
            else:
                self.assertNotRegex(code, r"(?m)^  push:")

    def test_actions_are_sha_pinned_or_local(self) -> None:
        uses = re.findall(r"^\s*uses:\s*(\S+)", self._code(self.diagnostic), flags=re.MULTILINE)
        self.assertTrue(uses)
        for value in uses:
            if value.startswith("./"):
                continue
            self.assertRegex(value, r"^[^@\s]+@[0-9a-f]{40}$")

    def test_static_is_earliest_dependency_of_both_routes(self) -> None:
        self.assertIn("uses: ./.github/workflows/static-script-checks.yml", self.diagnostic)
        self.assertRegex(self.diagnostic, r"needs: static-script-checks")
        self.assertRegex(
            self.experiment,
            r"scenario_preflight:\n(?:.*\n)*?    needs: \[gate, static-script-checks, scenario_compile\]",
        )
        self.assertIn("pr4_pin: ${{ needs.gate.outputs.pr4_pin }}", self.experiment)
        self.assertIn("PR4_PIN: ${{ needs.gate.outputs.pr4_pin }}", self.experiment)
        self.assertIn(
            "FERUN_B_COMMIT: ${{ needs.scenario_compile.outputs.commit }}",
            self.experiment,
        )
        self.assertEqual(
            self.experiment.count(
                "FERUN_B_COMMIT: ${{ needs.scenario_compile.outputs.commit }}"
            ),
            2,
        )
        for workflow in (self.experiment, self.diagnostic):
            self.assertIn("469fcc0ae59427d4ac36605ff9e4e81d8fed9656", workflow)

    def test_diagnostic_route_never_references_formal(self) -> None:
        code = self._code(self.diagnostic)
        self.assertNotIn("scenario_formal", code)
        self.assertNotIn("scenario_preflight", code)
        self.assertNotIn("run-ferun-formal-experiment", code)
        self.assertIn("run-ferun-launchd-diagnostic", code)
        self.assertIn("never private bytes", code)

    def test_shellcheck_gate_is_errors_only_on_benchmark_bash(self) -> None:
        self.assertIn("shellcheck --severity=error", self.static)
        self.assertIn("tools/experiment/scripts/*.sh", self.static)
        self.assertNotIn("shellcheck --severity=warning", self.static)

    def test_pssa_gate_is_pinned_and_narrow(self) -> None:
        self.assertIn('PSSA_VERSION: "1.25.0"', self.static)
        self.assertIn("PSAvoidAssignmentToAutomaticVariable", self.static)
        self.assertIn("$_.Severity -eq 'Error'", self.static)
        self.assertIn("2e78b97ff4fd88013eabd08bb1d6658b4f8dec5e", self.static)
        self.assertIn("fc9c8991fe7c26cf11d80cf0c07f9a24ed58d4aa0f6fc62a7bb4b094a0c52c99", self.static)
        self.assertIn("Invoke-ScriptAnalyzer", self.static)
        # Blobs are captured binary-safe; no transcoding pipeline.
        self.assertIn("write_bytes", self.static)
        self.assertNotIn("Set-Content -Encoding utf8", self.static)
        self.assertIn('"${env:NEGATIVE_CONTROL_COMMIT}:.github/scripts/hosted-install-windows.ps1"', self.static)
        self.assertIn(r"\$home\s*=", self.static)
        # The negative control must yield an actual diagnostic for home.
        self.assertIn("negative control missing PSAvoidAssignmentToAutomaticVariable diagnostic for home", self.static)
        # The negative control is parsed only; never invoked or started.
        self.assertNotRegex(self.static, r"&\s*\$(control|current)\b")
        self.assertNotIn("Start-Process", self.static)


class ScenarioHarnessWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = (EXPERIMENT / "scripts" / "scenario-one-apfs.sh").read_text(
            encoding="utf-8"
        )
        self.experiment = (ROOT / ".github" / "workflows" / "experiment.yml").read_text(
            encoding="utf-8"
        )

    def test_install_failure_capture_is_wired(self) -> None:
        self.assertIn("prepare_install_diagnostics", self.harness)
        self.assertIn("capture_install_diagnostics", self.harness)
        self.assertIn("FERUN_LAUNCHD_DIAGNOSTICS_DIR", self.harness)
        self.assertIn("capture_install_diagnostics \"$rc\"", self.harness)
        # Capture must precede the block that exits the arm.
        self.assertLess(
            self.harness.index("capture_install_diagnostics \"$rc\""),
            self.harness.index('block "ferun install failed (exit $rc)'),
        )

    def test_capture_never_uploads_exact_bytes(self) -> None:
        # The ordinary harness only copies redacted allowlist artifacts; the
        # exact private bytes are recorded by digest/metadata by the shared
        # helper.
        self.assertIn("launchd_evidence_copy_inputs", self.harness)
        self.assertIn("private-not-uploaded", EVIDENCE.read_text(encoding="utf-8"))
        self.assertIn("definition.plist.bytes", EVIDENCE.read_text(encoding="utf-8"))
        self.assertNotIn("cp -p \"$INSTALL_DIAGNOSTICS_DIR", self.harness)

    def test_prestate_and_pre_rollback_facts_are_captured(self) -> None:
        self.assertIn("capture_install_prestate", self.harness)
        self.assertIn("pre_rollback", self.harness)
        # No exact intended label exists before install, so prestate must say
        # "not probed" and must not build a domain-wide label inventory.
        self.assertIn("exact_label_probed", self.harness)
        self.assertIn("exact_label_status", self.harness)
        self.assertNotIn("preexisting_ferun_labels", self.harness)
        self.assertNotIn("launchd_evidence_label_scan", self.harness)
        self.assertIn('launchd_evidence_log_show "$failed_label" "$diag_out/log"', self.harness)
        # Prestate is recorded before the install invocation.
        self.assertLess(
            self.harness.index("capture_install_prestate"),
            self.harness.index("FERUN_LAUNCHD_DIAGNOSTICS_DIR=\"$INSTALL_DIAGNOSTICS_DIR\""),
        )

    def test_uninstall_absence_is_domain_plus_exact_113_and_retains_volume(self) -> None:
        # Confirmed domain rc0 + exact target rc113 is the only absence proof.
        self.assertIn('domain = f"gui/{match.group(1)}"', self.harness)
        self.assertIn("target_rc == 113", self.harness)
        self.assertIn('launchd_absence["status"] = "absent"', self.harness)
        self.assertIn('launchd_absence["status"] != "absent"', self.harness)
        # EXIT retains the measured volume when cleanup is unknown.
        self.assertIn("MEASURED_CLEANUP_UNKNOWN=1", self.harness)
        self.assertIn('if [ "${MEASURED_CLEANUP_UNKNOWN:-0}" = "1" ]', self.harness)
        self.assertLess(
            self.harness.index("if ! ferun_uninstall; then"),
            self.harness.index("cleanup_image || true"),
        )

    def test_exclusive_kickstart_window_is_anchored_before_install(self) -> None:
        anchor = self.harness.index(
            "JOB_INSTALL_MONOTONIC_NS=\"$(\"$PYTHON\" -c 'import time; print(time.monotonic_ns())')\""
        )
        self.assertLess(
            anchor,
            self.harness.index(
                "FERUN_LAUNCHD_DIAGNOSTICS_DIR=\"$INSTALL_DIAGNOSTICS_DIR\""
            ),
        )
        self.assertIn("exclusive_kickstart_window_ok", self.harness)
        self.assertIn("kickstart_window_limit_ns", self.harness)
        self.assertIn("final measured observation", self.harness)

    def test_measured_home_is_owner_private_on_the_system_volume(self) -> None:
        self.assertIn('MEASURED_HOME="$BASE/measured-home"', self.harness)
        self.assertIn('MEASURED_CARGO_HOME="$MOUNT/home/.cargo"', self.harness)
        self.assertIn('MEASURED_TMP="$MOUNT/home/tmp"', self.harness)
        self.assertNotIn('MEASURED_CARGO_HOME="$MEASURED_HOME/.cargo"', self.harness)
        self.assertNotIn('MEASURED_TMP="$MEASURED_HOME/tmp"', self.harness)
        self.assertIn('chmod 0700 "$MEASURED_HOME"', self.harness)
        self.assertIn('MEASURED_HOME device equals image device', self.harness)
        self.assertIn('FilesystemOwnersEnabled', self.harness)
        self.assertNotIn('ln -s "$MEASURED_CARGO_HOME"', self.harness)
        self.assertNotIn('ln -s "$MEASURED_TMP"', self.harness)
        # Effective variables keep CARGO_HOME and TMP on the image while HOME
        # is owner-private on the system volume.
        self.assertIn('HOME="$MEASURED_HOME"', self.harness)
        self.assertIn('CARGO_HOME="$MEASURED_CARGO_HOME"', self.harness)
        self.assertIn('TMPDIR="$MEASURED_TMP"', self.harness)

    def test_experiment_routes_require_validated_pr4_pin(self) -> None:
        self.assertIn("pr4_pin:", self.experiment)
        self.assertIn("Require validated PR4 pin", self.experiment)


if __name__ == "__main__":
    unittest.main()
