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
import re
from collections import Counter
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

# Native Cargo-busy refusals are expected concurrency outcomes, but only the
# exact structured form the product emits is accepted.  A refusal string in
# stderr, an unknown reason, or a relative/non-lock path remains uncertain.
CARGO_LOCK_BUSY_RE = re.compile(
    r"^preflight lock failure: Cargo lock is busy: (/.+)$"
)
PARTIAL_DEDUPE_REASON = "destination identity changed before clone"
PARTIAL_DEDUPE_ERROR = "one or more planned clones did not complete"
INVENTORY_ITEM_STATUSES = {"report-only"}
# ferun_cli marks every intentionally non-complete report with these exact
# completeness diagnostics.  Any other ``report_uncertain`` value is a real
# parse/contract failure and must stay uncertain.
EXPECTED_REPORT_UNCERTAIN = {
    "report is not complete",
    "non-complete report status 'refused'",
    "non-complete report status 'incomplete'",
}


def _norm(path: Any) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _trusted_absolute_path(value: Any) -> Optional[str]:
    """An absolute path with no ``..`` component, or None."""
    if not isinstance(value, str) or not value:
        return None
    if not os.path.isabs(value):
        return None
    if os.pardir in Path(value).parts:
        return None
    return value


def _typed_bucket(totals: Any, name: str) -> Optional[tuple]:
    if not isinstance(totals, dict):
        return None
    bucket = totals.get(name)
    if not isinstance(bucket, dict):
        return None
    items = bucket.get("items")
    byte_count = bucket.get("bytes")
    if type(items) is not int or items < 0:
        return None
    if type(byte_count) is not int or byte_count < 0:
        return None
    return items, byte_count


def _zero_state_pair(before: Any, after: Any) -> bool:
    """Both snapshots prove the same audit file did not gain bytes."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    if before.get("exists") is False and after.get("exists") is False:
        return True
    if before.get("exists") is not True or after.get("exists") is not True:
        return False
    return (
        type(before.get("dev")) is int
        and before.get("dev") == after.get("dev")
        and type(before.get("ino")) is int
        and before.get("ino") == after.get("ino")
        and type(before.get("size")) is int
        and before.get("size") == after.get("size")
    )


def _zero_appended_bytes(
    records: Sequence[dict],
    invocation: Dict[str, Any],
) -> bool:
    """Prove zero audit append from file identity *and* the live validator.

    The invocation's pre/post file states and the validator's slice path must
    describe the same audit file.  When the live read opened an existing file,
    its fd identity/size must match as well.  A missing live read must not be
    used as proof the file never existed; the pre/post evidence still decides.
    """
    audit_path = _trusted_absolute_path(invocation.get("audit_path"))
    if not audit_path:
        return False
    report = invocation.get("report")
    report_audit = report.get("audit_path") if isinstance(report, dict) else None
    if not report_audit and isinstance(report, dict):
        config = report.get("config")
        if isinstance(config, dict):
            report_audit = config.get("audit")
    if report_audit is not None:
        report_audit = _trusted_absolute_path(report_audit)
        if not report_audit or _norm(report_audit) != _norm(audit_path):
            return False
    records_path = getattr(records, "path", None)
    if records_path is not None:
        records_path = _trusted_absolute_path(records_path)
        if not records_path or _norm(records_path) != _norm(audit_path):
            return False
    raw = getattr(records, "raw_bytes", None)
    if raw is not None and raw != b"":
        return False
    if len(records) != 0:
        return False
    growth = invocation.get("audit_growth_bytes")
    if growth is not None and (type(growth) is not int or growth != 0):
        return False
    offset_before = invocation.get("audit_offset_before")
    offset_after = invocation.get("audit_offset_after")
    if offset_before is not None or offset_after is not None:
        if type(offset_before) is not int or offset_before != offset_after:
            return False
    before = invocation.get("audit_file_before")
    after = invocation.get("audit_file_after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    if before.get("exists") is False and after.get("exists") is False:
        fd_before = getattr(records, "fd_before", None)
        fd_after = getattr(records, "fd_after", None)
        if isinstance(fd_before, dict) or isinstance(fd_after, dict):
            return False
        return True
    if not _zero_state_pair(before, after):
        return False
    # The file existed before and after with the same identity/size.  An
    # absent live read must not override that evidence as if the file never
    # existed.  When the validator did open it, the fd identity must match.
    fd_before = getattr(records, "fd_before", None)
    fd_after = getattr(records, "fd_after", None)
    if isinstance(fd_before, dict) or isinstance(fd_after, dict):
        if not isinstance(fd_before, dict) or not isinstance(fd_after, dict):
            return False
        expected_size = before.get("size")
        return (
            type(fd_before.get("dev")) is int
            and type(fd_before.get("ino")) is int
            and type(fd_before.get("size")) is int
            and fd_before == fd_after
            and fd_before.get("dev") == before.get("dev")
            and fd_before.get("ino") == before.get("ino")
            and fd_before.get("size") == expected_size
        )
    return True


def _inventory_item_problem(index: int, item: dict) -> Optional[str]:
    """Report-only inventory is distinct from eligible plan operations.

    It may describe real scan evidence (for example the GC legacy/modern unit
    inventory), but every row still has to be typed and attributable.  It does
    not participate in the planned/skipped/evicted/failed counters.
    """
    if item.get("status") not in INVENTORY_ITEM_STATUSES:
        return None
    if not isinstance(item.get("action"), str) or not item.get("action"):
        return f"report item {index} inventory row has no string action"
    if not _trusted_absolute_path(item.get("path")):
        return f"report item {index} inventory row path is not absolute and trusted"
    if type(item.get("bytes")) is not int or item.get("bytes") < 0:
        return f"report item {index} inventory row has an invalid byte count"
    if not isinstance(item.get("reason"), str) or not item.get("reason"):
        return f"report item {index} inventory row has no reason"
    return None


def _split_report_items(report_items: Sequence[dict]) -> tuple:
    """Separate report-only inventory rows from eligible operation rows."""
    inventory: List[dict] = []
    operations: List[dict] = []
    malformed: List[str] = []
    for index, item in enumerate(report_items):
        if not isinstance(item, dict):
            malformed.append(f"report item {index} is not an object")
            continue
        status = item.get("status")
        if status in INVENTORY_ITEM_STATUSES:
            problem = _inventory_item_problem(index, item)
            if problem:
                malformed.append(problem)
            else:
                inventory.append(item)
        elif isinstance(status, str):
            operations.append(item)
        else:
            malformed.append(f"report item {index} has no string status")
    return inventory, operations, malformed


def _expected_base_problem(
    invocation: Dict[str, Any],
    report: dict,
    command: Optional[str],
    *,
    status: str,
) -> Optional[str]:
    if invocation.get("killed"):
        return "expected concurrency outcome was killed before its terminal report"
    if invocation.get("timed_out"):
        return "expected concurrency outcome timed out before its terminal report"
    if invocation.get("cancelled"):
        return "expected concurrency outcome was cancelled before its terminal report"
    if invocation.get("exit_code") != 1:
        return f"expected native exit code 1, got {invocation.get('exit_code')!r}"
    if report.get("schema") != REPORT_SCHEMA:
        return f"unexpected report schema {report.get('schema')!r}"
    if report.get("command") != command:
        return f"report command {report.get('command')!r} != {command!r}"
    if report.get("mode") != "apply" or invocation.get("apply") is not True:
        return "expected concurrency outcome is not an apply invocation"
    if report.get("complete") is not False:
        return "expected non-complete report is marked complete"
    if report.get("status") != status:
        return f"unexpected non-complete report status {report.get('status')!r}"
    if invocation.get("report_fresh") is not True:
        return "report timestamp is missing or outside the invocation window"
    report_uncertain = invocation.get("report_uncertain")
    if report_uncertain not in EXPECTED_REPORT_UNCERTAIN:
        return str(report_uncertain or "report carries an unexpected uncertainty")
    audit_path = _trusted_absolute_path(invocation.get("audit_path"))
    if not audit_path:
        return "expected concurrency outcome has no absolute invocation audit path"
    report_audit = report.get("audit_path")
    if not report_audit:
        config = report.get("config")
        if isinstance(config, dict):
            report_audit = config.get("audit")
    if not report_audit:
        return "expected concurrency outcome report does not name its audit file"
    report_audit = _trusted_absolute_path(report_audit)
    if not report_audit or _norm(report_audit) != _norm(audit_path):
        return "expected concurrency outcome report audit path does not match the invocation"
    return None


PARTIAL_CONCURRENCY_KINDS = {
    "background-maintenance",
    "step-maintenance-background-overlap",
    "concurrent-cargo-step",
}


def _partial_concurrency_problem(concurrent_partial: Any) -> Optional[str]:
    """A partial dedupe is only a concurrency outcome with verified overlap."""
    if not isinstance(concurrent_partial, dict):
        return "partial dedupe has no verified concurrent-maintenance overlap"
    if concurrent_partial.get("verified") is not True:
        return "partial dedupe concurrency evidence is not verified"
    if concurrent_partial.get("kind") not in PARTIAL_CONCURRENCY_KINDS:
        return "partial dedupe concurrency kind is not a supported real-overlap mode"
    overlap = concurrent_partial.get("overlap")
    if concurrent_partial.get("kind") != "background-maintenance":
        if not isinstance(overlap, list) or not overlap:
            return "partial dedupe concurrency context has no overlapping invocation"
    return None


def _classify_expected_outcome(
    invocation: Dict[str, Any],
    records: Sequence[dict],
    command: Optional[str],
    *,
    ok_records: Sequence[dict],
    attributed: int,
    counts: Dict[str, int],
    concurrent_partial: Optional[dict] = None,
) -> Dict[str, Any]:
    """Classify a structured native refusal or a genuine partial dedupe.

    Only the exact forms observed from the real product are eligible.  Every
    other refused/incomplete report is returned as ``unexpected`` with a
    concrete reason so the caller keeps it uncertain.  A partial clone needs
    verified concurrent-maintenance overlap; it is never a standalone,
    dedupe-only, or fault-kill outcome.
    """
    result: Dict[str, Any] = {
        "handled": False,
        "outcome": None,
        "reasons": [],
        "native_refusal": None,
        "expected_partial": None,
        "partial_context": concurrent_partial,
        "inventory_items": 0,
    }
    report = invocation.get("report")
    if (
        not isinstance(report, dict)
        or command not in ("gc", "dedupe")
        or invocation.get("apply") is not True
    ):
        return result
    status = report.get("status")
    if status not in ("refused", "incomplete"):
        return result
    result["handled"] = True
    base = _expected_base_problem(invocation, report, command, status=status)
    if base:
        result["reasons"].append(base)
        return result

    report_items = list(report.get("items") or [])
    inventory, operations, malformed = _split_report_items(report_items)
    result["inventory_items"] = len(inventory)
    if malformed:
        result["reasons"].extend(malformed)

    totals = report.get("totals")
    planned = _typed_bucket(totals, "planned")
    evicted = _typed_bucket(totals, "evicted")
    skipped = _typed_bucket(totals, "skipped")
    failed = _typed_bucket(totals, "failed")
    if not all((planned, evicted, skipped, failed)):
        result["reasons"].append("report totals lack exact typed planned/evicted/skipped/failed counters")
        return result
    assert planned and evicted and skipped and failed

    if status == "refused":
        refusal = report.get("refusal")
        if not isinstance(refusal, dict):
            result["reasons"].append("refused report has no structured refusal object")
            return result
        if refusal.get("operation") != command:
            result["reasons"].append("structured refusal operation does not match the command")
        if refusal.get("reason") != "lock-unavailable":
            result["reasons"].append(
                f"structured refusal reason {refusal.get('reason')!r} is not lock-unavailable"
            )
        detail = refusal.get("detail")
        match = CARGO_LOCK_BUSY_RE.fullmatch(detail) if isinstance(detail, str) else None
        lock_path = _trusted_absolute_path(match.group(1)) if match else None
        if not lock_path or Path(lock_path).name != ".cargo-lock":
            result["reasons"].append(
                "structured refusal does not carry an absolute Cargo .cargo-lock busy detail"
            )
        if not _trusted_absolute_path(refusal.get("target")):
            result["reasons"].append("structured refusal target is not an absolute trusted path")
        errors = report.get("errors")
        if (
            not isinstance(errors, list)
            or not errors
            or not all(isinstance(error, str) for error in errors)
            or any(error != detail for error in errors)
        ):
            result["reasons"].append("refused report errors do not exactly echo the Cargo busy detail")
        expected_skip_reason = None
        if isinstance(detail, str) and detail.startswith("preflight lock failure: "):
            expected_skip_reason = "skip locked: " + detail.removeprefix(
                "preflight lock failure: "
            )
        statuses: List[str] = []
        operation_bytes = 0
        for item in operations:
            statuses.append(str(item.get("status") or ""))
            if not _trusted_absolute_path(item.get("path")):
                result["reasons"].append("refused report operation path is not absolute and trusted")
                continue
            if not isinstance(item.get("action"), str) or not item.get("action"):
                result["reasons"].append("refused report operation has no string action")
                continue
            if type(item.get("bytes")) is not int or item.get("bytes") < 0:
                result["reasons"].append("refused report operation has an invalid byte count")
                continue
            operation_bytes += item.get("bytes")
            if not isinstance(item.get("reason"), str) or not item.get("reason"):
                result["reasons"].append("refused report operation lacks a Ferun reason")
            elif expected_skip_reason is not None and item.get("reason") != expected_skip_reason:
                result["reasons"].append(
                    "refused report operation reason does not match the native Cargo lock detail"
                )
        if any(item_status != "skipped" for item_status in statuses):
            result["reasons"].append("refused report contains an operation that was not skipped")
        if planned[0] != skipped[0] or planned[1] != skipped[1]:
            result["reasons"].append("refused report planned and skipped counters differ")
        if len(operations) != planned[0]:
            result["reasons"].append("refused report eligible operation rows do not match planned items")
        if operation_bytes != planned[1] or operation_bytes != skipped[1]:
            result["reasons"].append(
                "refused report operation bytes do not match planned/skipped byte counters"
            )
        if evicted[0] != 0 or evicted[1] != 0 or failed[0] != 0 or failed[1] != 0:
            result["reasons"].append("refused report claims executed or failed operations")
        if not _zero_appended_bytes(records, invocation):
            result["reasons"].append(
                "refused report does not prove zero audit bytes/records by file identity"
            )
        if result["reasons"]:
            return result
        result.update(
            {
                "outcome": "expected_refusal",
                "native_refusal": {
                    "operation": command,
                    "reason": "lock-unavailable",
                    "detail": detail,
                    "lock_path": lock_path,
                    "target": refusal.get("target"),
                    "exit_code": 1,
                    "planned_items": planned[0],
                    "skipped_items": skipped[0],
                    "inventory_items": len(inventory),
                },
            }
        )
        return result

    # Genuine partial dedupe: only the observed destination-identity reason is
    # accepted, and every executed report intent must own exactly one audit
    # record with identical action/path/source/bytes.
    if command != "dedupe":
        result["reasons"].append("only dedupe may report an expected partial clone outcome")
        return result
    concurrency_problem = _partial_concurrency_problem(concurrent_partial)
    if concurrency_problem:
        result["reasons"].append(concurrency_problem)
    errors = report.get("errors")
    if errors != [PARTIAL_DEDUPE_ERROR]:
        result["reasons"].append("incomplete report errors are not the exact partial-clone diagnostic")
    statuses: List[str] = []
    skipped_rows = 0
    evicted_rows = 0
    evicted_bytes = 0
    skipped_bytes = 0
    for item in operations:
        item_status = str(item.get("status") or "")
        statuses.append(item_status)
        if item.get("action") != "dedupe-clone":
            result["reasons"].append("partial report contains a non dedupe-clone operation")
            continue
        item_path = _trusted_absolute_path(item.get("path"))
        item_source = _trusted_absolute_path(item.get("source"))
        item_bytes = item.get("bytes")
        if not item_path or not item_source:
            result["reasons"].append("partial report operation path or source is not absolute and trusted")
            continue
        if type(item_bytes) is not int or item_bytes < 0:
            result["reasons"].append("partial report operation has an invalid byte count")
            continue
        if item_status == "skipped":
            skipped_rows += 1
            skipped_bytes += item_bytes
            if item.get("reason") != PARTIAL_DEDUPE_REASON:
                result["reasons"].append("partial report skip reason is not the recognized destination identity change")
        elif item_status == "evicted":
            evicted_rows += 1
            evicted_bytes += item_bytes
        else:
            result["reasons"].append(f"partial report operation has unexpected status {item_status!r}")
    if any(item_status not in ("evicted", "skipped") for item_status in statuses):
        result["reasons"].append("partial report contains a non-terminal operation row")
    if evicted_rows < 1:
        result["reasons"].append("partial report has no actually executed dedupe-clone item")
    if skipped_rows < 1:
        result["reasons"].append("partial report has no skipped destination-identity item")
    if planned[0] != evicted[0] + skipped[0]:
        result["reasons"].append("partial report planned counter is not evicted plus skipped")
    if planned[1] != evicted[1] + skipped[1]:
        result["reasons"].append("partial report planned bytes are not evicted plus skipped bytes")
    if evicted_rows != evicted[0] or skipped_rows != skipped[0]:
        result["reasons"].append("partial report operation rows do not match evicted/skipped counters")
    if evicted_bytes != evicted[1] or skipped_bytes != skipped[1]:
        result["reasons"].append("partial report operation bytes do not match evicted/skipped counters")
    if failed[0] != 0 or failed[1] != 0:
        result["reasons"].append("partial report claims failed operations")
    if len(ok_records) != len(records) or attributed != len(records):
        result["reasons"].append("partial report audit slice contains an unattributed record")
    if counts.get("failed", 0) != 0 or counts.get("skipped", 0) != 0:
        result["reasons"].append("partial report audit slice contains failed or skipped records")
    if len(ok_records) != evicted_rows:
        result["reasons"].append("partial report evicted intents do not equal attributed ok audit records")
    report_audit = report.get("audit_path")
    if not report_audit or not invocation.get("audit_path") or _norm(report_audit) != _norm(invocation["audit_path"]):
        result["reasons"].append("partial report does not name its exact invocation audit file")
    signatures = []
    for record in ok_records:
        signatures.append(
            (
                record.get("action"),
                _norm(record.get("path")),
                _norm(record.get("source")) if record.get("source") else None,
                record.get("bytes"),
            )
        )
    expected_signatures = [
        (
            item.get("action"),
            _norm(item.get("path")),
            _norm(item.get("source")),
            item.get("bytes"),
        )
        for item in operations
        if item.get("status") == "evicted"
    ]
    if Counter(signatures) != Counter(expected_signatures):
        result["reasons"].append(
            "partial report evicted intents do not match audit action/path/source/bytes one-to-one"
        )
    audit_bytes = sum(record.get("bytes") for record in ok_records)
    if audit_bytes != evicted[1]:
        result["reasons"].append("partial report audit bytes do not match evicted byte counter")
    if result["reasons"]:
        return result
    result.update(
        {
            "outcome": "expected_partial",
            "expected_partial": {
                "planned_items": planned[0],
                "evicted_items": evicted_rows,
                "skipped_items": skipped_rows,
                "skipped_reason": PARTIAL_DEDUPE_REASON,
                "audit_records": len(ok_records),
                "audit_bytes": audit_bytes,
                "inventory_items": len(inventory),
                "exit_code": 1,
            },
        }
    )
    return result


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
    concurrent_partial: Optional[dict] = None,
) -> Dict[str, Any]:
    """Validate records read from one invocation's audit slice.

    ``invocation`` is the result dictionary produced by
    :class:`experiment.ferun_cli.FerunRunner`; only ``command``, start/end,
    apply, killed/cancelled and the parsed report are used.  When
    ``require_clone`` is set, at least one attributed successful
    ``dedupe-clone`` record must be present (the dedupe-only control).
    ``concurrent_partial`` must carry verified overlapping-maintenance
    evidence before a destination-identity partial dedupe is accepted.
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
    ok_records: List[dict] = []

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
        if type(ts) is not int:
            uncertain.append({"record": index, "reason": "missing integer ts_unix_ms"})
            continue
        if type(start) is int and type(end) is int:
            if ts < start - 5000 or ts > end + 5000:
                uncertain.append(
                    {
                        "record": index,
                        "reason": f"record timestamp {ts} outside invocation [{start},{end}]",
                    }
                )
                continue
        path = _trusted_absolute_path(record.get("path"))
        if not path:
            uncertain.append({"record": index, "reason": "missing or untrusted path"})
            continue
        byte_count = record.get("bytes")
        if type(byte_count) is not int or byte_count < 0:
            uncertain.append({"record": index, "reason": "invalid non-integer bytes"})
            continue
        reclaimable = record.get("reclaimable_bytes", 0)
        if type(reclaimable) is not int or reclaimable < 0:
            uncertain.append({"record": index, "reason": "invalid reclaimable_bytes"})
            continue
        if status == "skipped" and (
            not isinstance(record.get("reason"), str) or not record.get("reason")
        ):
            uncertain.append({"record": index, "reason": "skipped record lacks string reason"})
            continue
        if status == "failed" and (
            not isinstance(record.get("error"), str) or not record.get("error")
        ):
            uncertain.append({"record": index, "reason": "failed record lacks string error"})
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
        if status == "ok":
            ok_records.append(
                {
                    "action": action,
                    "path": path,
                    "status": status,
                    "bytes": byte_count,
                    "source": record.get("source"),
                }
            )

    report = invocation.get("report")
    report_items: List[Dict[str, Any]] = []
    if isinstance(report, dict):
        report_items = [item for item in (report.get("items") or []) if isinstance(item, dict)]
    classification = _classify_expected_outcome(
        invocation,
        records,
        command,
        ok_records=ok_records,
        attributed=attributed,
        counts=counts,
        concurrent_partial=concurrent_partial,
    )
    if classification["handled"]:
        if classification["outcome"]:
            # The expected branch itself owns every report/audit consistency
            # check.  Do not also apply the complete-report diagnostics.
            pass
        else:
            for reason in classification["reasons"]:
                uncertain.append({"reason": reason})
    elif isinstance(report, dict):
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

    if require_terminal and not classification["handled"]:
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
    outcome = classification["outcome"]
    if outcome is None:
        outcome = "unexpected" if classification["handled"] else ("killed" if killed else "applied")
    if uncertain and not classification["outcome"]:
        outcome = "uncertain"
    return {
        "ok": not uncertain,
        "command": command,
        "outcome": outcome,
        "expected": bool(classification["outcome"]),
        "native_refusal": classification["native_refusal"],
        "expected_partial": classification["expected_partial"],
        "partial_context": classification["partial_context"],
        "native_refusals": 1 if classification["outcome"] == "expected_refusal" else 0,
        "inventory_items": classification["inventory_items"],
        "records": len(records),
        "attributed": attributed,
        "executed": sum(actions_ok.values()),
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
