"""Strict validation of the provisional ``ferun.audit/v1`` JSONL contract.

The audit log is the only evidence that ties reclaimed or shared bytes to an
actual Ferun operation.  A report without a matching audit record is not
treated as evidence.  Unknown schemas, unknown actions, out-of-window records,
missing clone sources, and "applied" records whose filesystem effect is absent
are surfaced as ``uncertain``; the harness never silently converts them to
success.

The validator also checks the invocation's terminal state.  An empty audit
slice is only acceptable when the invocation returned a complete report with
no claimed operations and exited successfully.  Refusals, incomplete reports,
missing reports, or a report claiming a clone without an audit record are
never accepted.  Callers that require a real mutation (for example the
dedupe-only control) can additionally require an attributed ``dedupe-clone``
success.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import AUDIT_SCHEMA, REPORT_SCHEMA
from .process import confirmed_interruption

ALLOWED_ACTIONS = {
    "evict-unit",
    "evict-incremental",
    "remove-loose-object",
    "cleanup-quarantine",
    "dedupe-clone",
}
ALLOWED_STATUS = {"ok", "failed", "skipped"}
REMOVAL_ACTIONS = {
    "evict-unit",
    "evict-incremental",
    "remove-loose-object",
    "cleanup-quarantine",
}
REPORT_APPLIED_STATUS = {"evicted", "applied", "ok", "cloned", "cleaned"}
ACCEPTED_APPLY_STATUS = {"applied"}
ACCEPTED_PREVIEW_STATUS = {"dry-run", "ok"}


def _norm(path: Any) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_process_invocation(invocation: Dict[str, Any]) -> bool:
    """True for results actually produced by :class:`FerunRunner`.

    The standalone ``validate-audit`` inspection command supplies only a
    command and a time window; it has no process stdout/argv because it never
    ran one.  Only a real invocation can be required to carry a terminal
    report.
    """
    return any(
        key in invocation for key in ("argv", "stdout_path", "stderr_path")
    )


def _report_problem(
    invocation: Dict[str, Any],
    command: Optional[str],
    *,
    expected_complete: bool,
) -> Optional[str]:
    """Return a terminal report/audit consistency problem, or None."""
    if not expected_complete:
        return None
    if invocation.get("killed"):
        return "invocation was killed before a terminal report"
    if invocation.get("timed_out"):
        return "invocation timed out before a terminal report"
    if invocation.get("cancelled"):
        return "invocation was cancelled before a terminal report"
    report = invocation.get("report")
    if invocation.get("report_uncertain"):
        return str(invocation.get("report_uncertain"))
    if not isinstance(report, dict):
        return "apply invocation has no parseable complete report"
    if report.get("schema") != REPORT_SCHEMA:
        return f"unexpected report schema {report.get('schema')!r}"
    if report.get("command") != command:
        return f"report command {report.get('command')!r} != {command!r}"
    if report.get("complete") is not True:
        return "report is not complete"
    status = report.get("status")
    applied = bool(invocation.get("apply"))
    accepted = ACCEPTED_APPLY_STATUS if applied else ACCEPTED_PREVIEW_STATUS
    if status not in accepted:
        return f"non-terminal report status {status!r}"
    if invocation.get("report_fresh") is not True:
        return "report timestamp is missing or outside the invocation window"
    if invocation.get("exit_code") != 0:
        return f"apply invocation exited {invocation.get('exit_code')!r}"
    audit_path = invocation.get("audit_path")
    report_audit = report.get("audit_path")
    if audit_path:
        if not report_audit:
            return "complete apply report does not name its audit file"
        if _norm(report_audit) != _norm(audit_path):
            return "report audit_path does not match the invocation audit file"
    return None


def _item_matches(item: Dict[str, Any], record: Dict[str, Any]) -> bool:
    if _norm(item.get("path")) != _norm(record.get("path")):
        return False
    item_action = item.get("action")
    record_action = record.get("action")
    if isinstance(item_action, str) and item_action in ALLOWED_ACTIONS:
        return item_action == record_action
    # Older/provisional reports may omit the action.  Any successful removal
    # or clone on the same path is then the only evidence available.
    return record_action in ALLOWED_ACTIONS


def validate_audit(
    records: Sequence[dict],
    invocation: Dict[str, Any],
    *,
    expected_complete: bool = True,
    require_clone: bool = False,
) -> Dict[str, Any]:
    """Validate records read from one invocation's audit slice.

    ``invocation`` is the result dictionary produced by
    :class:`experiment.ferun_cli.FerunRunner`; only ``command``, start/end,
    apply, killed/cancelled and the parsed report are used.  When
    ``require_clone`` is set, at least one attributed successful
    ``dedupe-clone`` record must be present (the dedupe-only control).
    """
    command = invocation.get("command")
    start = invocation.get("started_unix_ms")
    end = invocation.get("ended_unix_ms")
    killed = bool(invocation.get("killed"))
    interrupted = not expected_complete and confirmed_interruption(invocation) and (
        (invocation.get("kill_trigger") == "activity" and invocation.get("progress_evidence"))
        or (invocation.get("kill_trigger") == "cancel" and invocation.get("cancelled") is True)
    )
    check_report = not interrupted
    require_terminal = check_report and _is_process_invocation(invocation)
    uncertain: List[dict] = []
    attributed = 0
    counts = {"ok": 0, "failed": 0, "skipped": 0}
    actions: Dict[str, int] = {}
    actions_ok: Dict[str, int] = {}
    reclaimable_by_action: Dict[str, int] = {}
    bytes_total = 0
    reclaimable_total = 0
    seen: List[dict] = []

    for index, record in enumerate(records):
        if "_json_error" in record:
            uncertain.append({"record": index, "reason": "invalid JSON", "raw": record.get("_raw")})
            continue
        if record.get("schema") != AUDIT_SCHEMA:
            uncertain.append(
                {
                    "record": index,
                    "reason": f"unexpected audit schema {record.get('schema')!r}",
                }
            )
            continue
        if record.get("command") != command:
            uncertain.append(
                {
                    "record": index,
                    "reason": f"command {record.get('command')!r} != invocation {command!r}",
                }
            )
            continue
        action = record.get("action")
        status = record.get("status")
        if action not in ALLOWED_ACTIONS:
            uncertain.append({"record": index, "reason": f"unknown action {action!r}"})
            continue
        if status not in ALLOWED_STATUS:
            uncertain.append({"record": index, "reason": f"unknown status {status!r}"})
            continue
        ts = record.get("ts_unix_ms")
        if not isinstance(ts, int):
            uncertain.append({"record": index, "reason": "missing integer ts_unix_ms"})
            continue
        if isinstance(start, int) and isinstance(end, int):
            if ts < start - 5000 or ts > end + 5000:
                uncertain.append(
                    {
                        "record": index,
                        "reason": f"record timestamp {ts} outside invocation [{start},{end}]",
                    }
                )
                continue
        path = record.get("path")
        if not isinstance(path, str) or not path:
            uncertain.append({"record": index, "reason": "missing path"})
            continue
        if not os.path.isabs(path):
            uncertain.append({"record": index, "reason": "audit path is not absolute", "path": path})
            continue
        try:
            byte_count = int(record.get("bytes"))
            if byte_count < 0:
                raise ValueError
        except (TypeError, ValueError):
            uncertain.append({"record": index, "reason": "invalid bytes"})
            continue
        try:
            reclaimable = int(record.get("reclaimable_bytes") or 0)
            if reclaimable < 0:
                raise ValueError
        except (TypeError, ValueError):
            reclaimable = 0
        if status == "skipped" and not record.get("reason"):
            uncertain.append({"record": index, "reason": "skipped record lacks reason"})
            continue
        if status == "failed" and not record.get("error"):
            uncertain.append({"record": index, "reason": "failed record lacks error"})
            continue
        if status == "ok" and action in REMOVAL_ACTIONS:
            if Path(path).exists():
                uncertain.append(
                    {
                        "record": index,
                        "reason": "successful removal record still exists on disk",
                        "path": path,
                    }
                )
                continue
        if status == "ok" and action == "dedupe-clone":
            src = record.get("source")
            if not isinstance(src, str) or not src:
                uncertain.append({"record": index, "reason": "dedupe-clone lacks source"})
                continue
            p = Path(path)
            s = Path(src)
            if not p.exists() or not s.exists():
                uncertain.append(
                    {
                        "record": index,
                        "reason": "dedupe-clone endpoint missing",
                        "path": path,
                        "source": src,
                    }
                )
                continue
            try:
                if p.stat().st_size != s.stat().st_size or _hash(p) != _hash(s):
                    uncertain.append(
                        {
                            "record": index,
                            "reason": "dedupe-clone endpoints are not byte-identical",
                            "path": path,
                            "source": src,
                        }
                    )
                    continue
            except OSError as err:
                uncertain.append(
                    {"record": index, "reason": f"cannot verify dedupe clone: {err}"}
                )
                continue
        attributed += 1
        counts[status] += 1
        actions[action] = actions.get(action, 0) + 1
        if status == "ok":
            actions_ok[action] = actions_ok.get(action, 0) + 1
            reclaimable_total += reclaimable
            reclaimable_by_action[action] = (
                reclaimable_by_action.get(action, 0) + reclaimable
            )
        bytes_total += byte_count
        seen.append(
            {
                "path": path,
                "action": action,
                "status": status,
                "bytes": byte_count,
                "reclaimable_bytes": reclaimable,
            }
        )

    report = invocation.get("report")
    report_items: List[Dict[str, Any]] = []
    if isinstance(report, dict):
        report_items = [item for item in (report.get("items") or []) if isinstance(item, dict)]
        # A killed invocation may have emitted a partial report; only a
        # completed invocation's claims are treated as terminal.
        if check_report:
            for item in report_items:
                status = str(item.get("status") or "")
                if status not in REPORT_APPLIED_STATUS:
                    continue
                item_path = item.get("path")
                if not item_path:
                    uncertain.append({"reason": "report item with applied status lacks path"})
                    continue
                if not any(
                    seen_item["status"] == "ok" and _item_matches(item, seen_item)
                    for seen_item in seen
                ):
                    uncertain.append(
                        {
                            "reason": "report claims an applied item with no matching ok audit record",
                            "path": str(item_path),
                        }
                    )
            totals = report.get("totals")
            planned = 0
            evicted = 0
            if isinstance(totals, dict):
                try:
                    planned = int((totals.get("planned") or {}).get("items") or 0)
                    evicted = int((totals.get("evicted") or {}).get("items") or 0)
                except (TypeError, ValueError):
                    planned = 0
                    evicted = 0
            if planned > 0 and not seen:
                uncertain.append(
                    {
                        "reason": "complete applied report plans operations but the audit slice is empty",
                    }
                )
            if evicted > counts["ok"]:
                uncertain.append(
                    {
                        "reason": (
                            f"report claims {evicted} completed operation(s) but only "
                            f"{counts['ok']} ok audit record(s) exist"
                        ),
                    }
                )

    if require_terminal:
        problem = _report_problem(invocation, command, expected_complete=True)
        if problem:
            uncertain.append({"reason": problem})
    if require_clone:
        if actions_ok.get("dedupe-clone", 0) < 1:
            uncertain.append(
                {
                    "reason": "dedupe-only evidence requires at least one attributed ok dedupe-clone record",
                }
            )
    return {
        "ok": not uncertain,
        "command": command,
        "records": len(records),
        "attributed": attributed,
        "counts": counts,
        "actions": actions,
        "actions_ok": actions_ok,
        "clones": actions_ok.get("dedupe-clone", 0),
        "bytes": bytes_total,
        "reclaimable_bytes": reclaimable_total,
        "reclaimable_by_action": reclaimable_by_action,
        "uncertain": uncertain,
        "audit_path": invocation.get("audit_path"),
        "killed": killed,
        "completed": require_terminal,
    }
