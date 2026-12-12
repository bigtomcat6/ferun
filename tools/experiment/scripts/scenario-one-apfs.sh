#!/usr/bin/env bash
# Scenario one: fresh linked Leptos worktrees on a dedicated APFS image.
#
# This is a deliberately small, single-file runner for the hosted experiment.
# It does not use the Python parity framework, does not add test doubles, and
# never fabricates a result.  Formal runs keep the production path unchanged:
# five linked worktrees of the pinned Leptos commit.  The opt-in preflight sets
# SCENARIO_WORKTREES=2 and SCENARIO_WORKSPACE_SOURCE=fixture, swapping only the
# pinned Leptos source for the tracked tiny Git workspace fixture; the build,
# seed, maintenance, manifest, marker, and validator phases stay identical.
#
# Arms (one hosted macos-26-intel job each):
#   stock  Rust 1.100.1 stock Cargo, independent cold builds.
#   fork   the pinned official huacnlee/cargo Intel release installed as the
#          runner's actual ~/.cargo/bin/cargo, same cold builds.
#   ferun  stock Cargo plus the normal Ferun install/hook/gc CLI.  The product
#          install (not a hand-written config) owns the slim block, Git hook
#          and hourly launchd job inside the isolated HOME/CARGO_HOME.  Worktree
#          zero is built once as the donor; later worktrees are created
#          just-in-time, the installed hook seeds each from that donor cold with
#          the explicit `--no-local-reuse`, and each is rebuilt cold.
#   ferun-members
#          identical to `ferun` (same B commit, image size, Leptos pin,
#          packages, Rust 1.100.1, installed slim block, GC schedule) except
#          the install explicitly passes `--reuse-members`, so the installed
#          hook opts each member seed into reviewed local reuse.  A6 is cold by
#          default; omission never enables member reuse.
#
# Debug-provenance probe: ferun-members is strict and fork is the matching
# observational before/after control, both after the benchmark final df.  The
# probe invokes plain CLI LLDB from the exact receiver worktree cwd with no
# debugger settings override and no target.source-map, reports caller
# completion plus the displayed file:line/source, and removes the donor only
# after measurement.  `FERUN_SCENARIO_A_MAPPING=off|on` is an explicit
# treatment switch, default off: `on` requires an exact recipient file:line
# stop with rendered source for the same selected probes both before and after
# donor removal.  Mapping-off reports observed probes but never claims a
# debugger positive; a genuine fork no-hit stays observational and is never
# converted into a pass.
#
# Bootstrap/-Z policy: the harness only forbids *adding* RUSTC_BOOTSTRAP or -Z
# for stock/Ferun.  The factory fork may inject its own bootstrap/-Z into its
# child; that behavior is left untouched rather than disabled.
#
# Measured state stays on the mounted sparse image: the git object store, the
# linked worktrees (the donor before the post-fetch checkpoint, the others
# just-in-time inside the measured window), their targets, an isolated
# HOME (Cargo registry/git caches plus the fork's hard-coded
# $HOME/.cargo/targets), temporary files, and the Ferun trial root.  Toolchains
# and the Ferun binary build live outside the image on the runner disk.
#
# Contract supplied by A/B (arguments are used verbatim):
#   ferun install --inputs <absolute ferun.maintenance.inputs/v1 file> \
#     --hook-root <absolute Git root> --cargo <absolute real stock Cargo> \
#     [--reuse-members|--no-local-reuse] --json
#   A6 member reuse is cold by default.  The basic `ferun` arm passes the
#   explicit `--no-local-reuse`; `ferun-members` passes the explicit
#   `--reuse-members`.  The installed post-checkout hook performs the per-recipient
#   seed with the same actual flag:
#   ferun seed <absolute destination worktree> \
#     --donor <absolute donor worktree> --cargo <absolute real stock Cargo> \
#     [--reuse-members|--no-local-reuse] --json
#   ferun gc <absolute workspace/target> --worktree <absolute workspace> \
#     --cargo <absolute real stock Cargo> --apply \
#     --audit <outside-target measured root file> --json
#   ABS_FERUN maintain --inputs <absolute owner-controlled JSON file>
#   The maintenance envelope is the shared contract with the packaged hourly
#   job: {"schema":"ferun.maintenance.inputs/v1","targets":[{"worktree":abs,
#   "target":abs,"cargo":abs,"audit":abs}]} in and
#   {"schema":"ferun.maintenance/v1","targets":[{"worktree":abs,"target":abs,
#   "gc":<ferun.report/v1>,"dedupe":<report>,"outcomes":[...]}]} out.  Exactly
#   one newly completed tuple is supplied per invocation, and the only
#   scheduler mutation is `launchctl kickstart` of the receipt-owned job.  Every
#   official and preflight Ferun run installs the pinned B binary; there is no
#   manual seed, direct maintain or gc fallback.  A missing install/hook or
#   `maintain --inputs` surface fails early.
#   A clean zero plan is not treatment; evictions need matching audit rows and
#   absent paths.  All named A `29935c1` actions are recognized: stdout
#   `evict-modern-unit`, `evict-incremental`, `remove-loose-object`,
#   `cleanup-quarantine`, `legacy-unit`; audit `evict-unit`,
#   `evict-incremental`, `remove-loose-object`, `cleanup-quarantine`.  Only
#   `evict-incremental` and `remove-loose-object` may count as actual scoped
#   mutations; modern-unit/evict-unit, cleanup-quarantine and legacy-unit must
#   stay report-only, and an `evicted`/`ok` claim is denied with the literal
#   action name.  Unknown actions are rejected with their literal name.  Each
#   target's additive `outcomes[]` is verified separately: `refused-no-change`
#   is never executed, and the measured modern dedupe is accepted only as a
#   proven `report-only-modern-layout` BLAKE3-equal zero change.
#
# Disk headline: raw APFS `final - post-fetch` is reported alongside a
# build-only headline that subtracts the signed just-in-time worktree-add
# deltas measured after the post-fetch checkpoint.  Since the installed hook
# seeds inside `git worktree add`, the checkout boundary is
# `hook used_before - before_git`, the seed phase is
# `used_after - used_before`, and any small `after_git - used_after` overhead is
# attributed separately.  Only the checkout boundary is subtracted; seed is a
# separate phase, exactly as before.  Both reconcile per worktree: raw bucket
# totals to raw final-minus-post-fetch, and build-only totals to raw less those
# post-fetch worktree adds.
# Common dependency downloads and the git object store/donor worktree
# materialization happen before the post-fetch checkpoint and are reported only
# as excluded context.
#
# Classification: every compiler-artifact package id is mapped through the
# exact package id/source returned by locked, offline `cargo metadata` from the
# same Cargo binary and pinned project.  Local, registry, git and unknown
# sources are counted separately; an id is never classified by path prefix.
#
# Workflow: .github/workflows/experiment.yml exposes scenario one through the
# permanent `scenario_one` dispatch opt-in.  One dedicated macos-26-intel
# compile job builds the exact PR4 Ferun binary and hosted regression test
# executables once with a host-scoped fetch; preflight (2 worktrees, tracked
# fixture) gates the formal A matrix (5 worktrees, pinned Leptos).  The
# controller pins the public B maintain commit at launch.  The committed
# workflow has no push trigger; the reviewed PR5 hosted deployment activates
# the exact feat/v0.1-experiment-harness push trigger in a separate, locally
# revertable activation commit, while explicit dispatch remains available.
#
# Usage: scenario-one-apfs.sh <stock|fork|ferun|ferun-members>
#        scenario-one-apfs.sh --gc-evidence [--out FILE]
#          [--require-nonempty-audit] AUDIT REPORT TARGET
#        scenario-one-apfs.sh --loose-diagnostic --target DIR --worktree DIR \
#          --index N --package-index FILE --build-jsonl FILE --out FILE
#        scenario-one-apfs.sh --hosted-artifact-verify DIR SHA256 CSV
#        scenario-one-apfs.sh --fork-asset-verify URL SHA256 ARCHIVE
#
# Optional environment:
#   SCENARIO_WORKTREES=2|5       linked worktrees (preflight 2, formal 5)
#   SCENARIO_WORKSPACE_SOURCE=leptos|fixture
#   SCENARIO_FIXTURE_DIR=DIR     tracked fixture directory (fixture source)
#   SCENARIO_PREFLIGHT=0|1       preflight evidence requirements
#   SCENARIO_FIXTURE_TARGET_DIR  host target reused by hosted GC fixture tests
#   FERUN_HOSTED_BINARY          verified absolute compiled Ferun executable
#   FERUN_HOSTED_BINARY_SHA256   expected digest from the compile producer
#   FERUN_HOSTED_COMMIT          exact B commit the binary/test artifacts came from
#   FERUN_HOSTED_TEST_DIR        verified absolute compiled test executables
#   SCENARIO_HOSTED_SOURCE       checked-out B source cwd matching the tests
#   SCENARIO_ALLOW_LOCAL_BUILD=1 explicit direct manual build fallback only
#
# `--gc-evidence` is the inert parser seam for the same scoped GC report/audit
# rules used by the benchmark.  It needs no RUNNER_TEMP, mounts, network,
# cargo, Ferun binary or mutable state.  It exits 0 only when every supported
# action+path+bytes row matches the report and audit; exit 3 prints the
# evidence JSON with literal unknown action names.  The optional
# `--require-nonempty-audit` flag is used only by the real unknown-action
# negative control, which demands at least one valid scoped row.
#
# Every Ferun cell/phase also runs one kept hosted_gc_modern fixture with
# FERUN_HOSTED_TEST_KEEP=1.  The exact fixture root and its regular
# gc-audit.jsonl are trusted (no glob, no symlink, no escape); the same verified
# Ferun binary's gc stdout is captured by a narrow fixture-only wrapper.  The
# wrapper validates the real baseline and the copied unknown-action replay
# immediately after the verified stdout and before the fixture can rebuild the
# evicted path.  The outer status is promoted to a passing control only after
# the entire real modern fixture passes.  Original bytes are hashed before and
# after and never rewritten.
#
# Before every Ferun launchd kickstart, an inert post-build diagnostic records
# actual loose .o candidates grouped by verified local Cargo unit, Cargo
# package/artifact mappings and exact (st_dev, st_ino) incremental matches.  It
# explains a zero with per-candidate reasons (nlink>1 is a proven admission
# failure; unresolved single links remain unresolved), caches one archive
# member index per unit, never changes GC policy, never fails the arm for zero,
# and is never used as df.  New preflight fixtures and diagnostics are bounded
# by the whole-job deadline minus the existing evidence/cleanup reserve.
#
# Accounting is fail-closed: every df checkpoint syncs, reads a bounded short
# series, and requires two consecutive equal used-KiB values on the expected
# device.  Raw samples, read counts and peak-to-peak drift are retained beside
# the stable value.  The PR4 hook evidence must carry matching before_df and
# after_df objects; their existing scalar values and signed seed split are
# retained.  Disposable measurement and fixture APFS volumes are verified for
# attach/device/ownership/non-system identity before use, with
# .metadata_never_index and .fseventsd/no_log sentinels, raw mdutil status and
# a bounded FSEvents journal probe.  Hosted fixture windows fingerprint the
# measured volume with a full nofollow path/dev/ino/size/mtime_ns/nlink
# manifest in addition to exact df equality.  After every installed launchctl
# kickstart the loose-object scanner runs again; its GC record carries nested
# target-relative `.loose_object_decisions[]`, joins surviving nlink=1
# candidates to the exact worktree/unit/Cargo state and member-seed admission
# when that evidence is proven, and reports unmatched evidence as an explicit
# unresolved GC issue.  The A3 hosted_maintenance parent-Cargo-target case runs
# exactly once from the verified shared artifact on the fixture APFS volume and
# requires its exact environment marker in addition to one passing exact case.
set -euo pipefail

JOB_START_EPOCH="${SCENARIO_JOB_START_EPOCH:-$(date +%s)}"
PYTHON="${PYTHON:-python3}"
GC_EVIDENCE_PY="$(cat <<'PY'
import io
import json
import os
import stat
import sys

# Exact named scoped product GC actions from A commit 29935c1.  Every name is
# recognized, but only the two truly allowed scoped product mutations may
# count: complete incremental-compilation directories and provably redundant
# loose codegen objects.  Modern units, quarantine cleanup and legacy units are
# report-only in v0.1; a report `evicted` or audit `ok` claim for them is denied
# with the literal action name.
REPORT_ACTIONS = {
    "evict-modern-unit": ("evict-unit", False),
    "evict-incremental": ("evict-incremental", True),
    "remove-loose-object": ("remove-loose-object", True),
    "cleanup-quarantine": ("cleanup-quarantine", False),
    "legacy-unit": (None, False),
}
REPORT_TO_AUDIT = {
    action: audit
    for action, (audit, _) in REPORT_ACTIONS.items()
    if audit is not None
}
MUTATION_REPORT_ACTIONS = frozenset(
    action for action, (_, allowed) in REPORT_ACTIONS.items() if allowed
)
MUTATION_AUDIT_ACTIONS = frozenset(
    REPORT_ACTIONS[action][0] for action in MUTATION_REPORT_ACTIONS
)
AUDIT_ACTIONS = frozenset(REPORT_TO_AUDIT.values())
REPORT_ONLY_ACTIONS = frozenset(
    action for action in REPORT_ACTIONS if action not in MUTATION_REPORT_ACTIONS
)
REQUESTED_PROOF_ACTION = "evict-incremental"


def u64(value):
    return type(value) is int and 0 <= value < 2**64


def canonical_descendant(path, target_root):
    if (not isinstance(path, str) or not path or "\0" in path
            or not os.path.isabs(path) or path == target_root):
        return None
    try:
        if os.path.realpath(path) != path:
            return None
        if os.path.commonpath((target_root, path)) != target_root:
            return None
    except (OSError, ValueError):
        return None
    return path


def eviction(value, target_root):
    path = canonical_descendant(value.get("path"), target_root)
    if path is None:
        raise ValueError(
            "eviction path is not a canonical descendant of this target: "
            f"{value.get('path')!r}"
        )
    size = value.get("bytes")
    reclaimable = value.get("reclaimable_bytes")
    basis = value.get("reclaim_basis")
    if (not u64(size) or not u64(reclaimable)
            or basis not in ("logical", "physical-exclusive")):
        raise ValueError(f"invalid eviction accounting for {path}")
    return path, size, reclaimable, basis


def parse_report(path, audit_path, target_root, errors, data=None):
    result = {
        "report": None,
        "expected": {},
        "report_action_counts": {},
        "report_items": 0,
        "totals": {},
    }
    try:
        if data is None:
            with open(path, encoding="utf-8") as stream:
                report = json.load(stream)
        else:
            report = json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as err:
        errors.append(f"GC stdout: {err}")
        return result
    if (not isinstance(report, dict)
            or report.get("schema") != "ferun.report/v1"
            or report.get("schema_version") != 1
            or report.get("command") != "gc"
            or report.get("mode") != "apply"
            or report.get("status") != "applied"
            or report.get("complete") is not True
            or report.get("errors") not in (None, [])):
        errors.append("GC stdout: expected a complete, successful ferun.report/v1 gc apply")
        return result
    config = report.get("config")
    if (report.get("roots") != [target_root]
            or not os.path.isdir(target_root)
            or report.get("excludes") != []
            or not isinstance(report.get("layouts"), list)
            or not u64(report.get("generated_at_unix_ms"))
            or not isinstance(config, dict)
            or any(not u64(config.get(key))
                   for key in ("idle_days", "stale_days", "min_file_size"))
            or os.path.realpath(str(config.get("audit"))) != os.path.realpath(audit_path)
            or os.path.realpath(str(report.get("audit_path", audit_path)))
            != os.path.realpath(audit_path)):
        errors.append("GC stdout: report context belongs to another target/audit")
        return result
    totals = report.get("totals")
    if not isinstance(totals, dict):
        errors.append("GC stdout: totals is not an object")
        return result
    parsed_totals = {}
    for name in ("known", "unresolved", "planned", "evicted", "reclaimed",
                 "skipped", "failed"):
        bucket = totals.get(name)
        if not isinstance(bucket, dict):
            errors.append(f"GC stdout: missing totals.{name}")
            return result
        pair = (bucket.get("items"), bucket.get("bytes"))
        if not all(u64(value) for value in pair):
            errors.append(f"GC stdout: invalid totals.{name}")
            return result
        parsed_totals[name] = pair
    items = report.get("items", [])
    if not isinstance(items, list):
        errors.append("GC stdout: items is not an array")
        return result
    expected = {}
    report_action_counts = {}
    for position, item in enumerate(items, 1):
        if not isinstance(item, dict):
            errors.append(f"GC stdout item {position}: not an object: {item!r}")
            continue
        action = item.get("action")
        if action not in REPORT_ACTIONS:
            errors.append(
                f"GC stdout item {position}: unsupported GC report action "
                f"{action!r}; recognized report actions are "
                f"{sorted(REPORT_ACTIONS)}"
            )
            continue
        report_action_counts[action] = report_action_counts.get(action, 0) + 1
        status = item.get("status")
        mutation_allowed = action in MUTATION_REPORT_ACTIONS
        if status == "report-only":
            if "error" in item:
                errors.append(
                    f"GC stdout item {position}: report-only action {action!r} "
                    f"carries an error: {item.get('error')!r}"
                )
            continue
        if not mutation_allowed:
            # Non-mutation actions must stay report-only; any other status is a
            # denied mutation claim.  Literal action name in the diagnostic.
            errors.append(
                f"GC stdout item {position}: action {action!r} is report-only "
                f"in the scoped GC policy but claimed status {status!r}; "
                f"literal action denied as a mutation"
            )
            continue
        if status == "failed":
            errors.append(
                f"GC stdout item {position}: action {action!r} failed: "
                f"{item.get('error')!r}"
            )
            continue
        if status != "evicted":
            errors.append(
                f"GC stdout item {position}: unexpected action/status "
                f"{action}/{status!r}"
            )
            continue
        try:
            item_path, size, reclaimable, basis = eviction(item, target_root)
        except ValueError as err:
            errors.append(f"GC stdout item {position}: {err}")
            continue
        key = (REPORT_TO_AUDIT[action], item_path)
        if key in expected:
            errors.append(
                f"GC stdout item {position}: duplicate eviction action "
                f"{action!r} path {item_path}"
            )
            continue
        expected[key] = {
            "report_action": action,
            "audit_action": REPORT_TO_AUDIT[action],
            "path": item_path,
            "bytes": size,
            "reclaimable_bytes": reclaimable,
            "reclaim_basis": basis,
        }
    result.update({
        "report": report,
        "expected": expected,
        "report_action_counts": report_action_counts,
        "report_items": len(items),
        "totals": parsed_totals,
    })
    return result


def parse_audit(path, target_root, errors, stream=None):
    audited = {}
    audit_action_counts = {}
    failed = skipped = rows = 0
    missing = False
    if stream is None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            audit_fd = os.open(path, flags)
        except FileNotFoundError:
            return audited, audit_action_counts, failed, skipped, rows, True
        except OSError as err:
            errors.append(f"GC audit: cannot open a safe regular file: {err}")
            return audited, audit_action_counts, failed, skipped, rows, False
        try:
            audit_info = os.fstat(audit_fd)
            if not stat.S_ISREG(audit_info.st_mode):
                errors.append(
                    "GC audit: path is not a regular file "
                    f"(mode={oct(audit_info.st_mode)})"
                )
                return audited, audit_action_counts, failed, skipped, rows, False
            stream = os.fdopen(audit_fd, "r", encoding="utf-8")
            audit_fd = None
        except OSError as err:
            errors.append(f"GC audit: cannot inspect safely: {err}")
            return audited, audit_action_counts, failed, skipped, rows, False
        finally:
            if audit_fd is not None:
                os.close(audit_fd)
    with stream:
        for position, line in enumerate(stream, 1):
            if not line.strip():
                errors.append(f"GC audit row {position}: blank line")
                continue
            try:
                row = json.loads(line)
            except ValueError as err:
                errors.append(f"GC audit row {position}: {err}")
                continue
            rows += 1
            if (not isinstance(row, dict)
                    or row.get("schema") != "ferun.audit/v1"
                    or row.get("command") != "gc"
                    or not u64(row.get("ts_unix_ms"))):
                errors.append(
                    f"GC audit row {position}: not a scoped GC ferun.audit/v1 row"
                )
                continue
            action = row.get("action")
            if action not in AUDIT_ACTIONS:
                errors.append(
                    f"GC audit row {position}: unsupported GC audit action "
                    f"{action!r}; recognized audit actions are "
                    f"{sorted(AUDIT_ACTIONS)}"
                )
                continue
            audit_action_counts[action] = audit_action_counts.get(action, 0) + 1
            status = row.get("status")
            if action not in MUTATION_AUDIT_ACTIONS:
                # `evict-unit` and `cleanup-quarantine` are recognized names
                # but remain report-only in the scoped v0.1 product; a
                # successful audit row is a denied mutation claim.
                errors.append(
                    f"GC audit row {position}: action {action!r} is "
                    f"report-only in the scoped GC policy but audit status is "
                    f"{status!r}; literal action denied as a mutation"
                )
                continue
            if status == "failed":
                failed += 1
                errors.append(
                    f"GC audit row {position}: action {action!r} status "
                    f"{status!r}: {row.get('error')!r}"
                )
                continue
            if status == "skipped":
                skipped += 1
                errors.append(
                    f"GC audit row {position}: action {action!r} status "
                    f"{status!r}: {row.get('error')!r}"
                )
                continue
            if status != "ok" or "error" in row:
                errors.append(
                    f"GC audit row {position}: action {action!r} is not a "
                    f"successful status 'ok': {status!r}"
                )
                continue
            try:
                row_path, size, reclaimable, basis = eviction(row, target_root)
            except ValueError as err:
                errors.append(f"GC audit row {position}: {err}")
                continue
            key = (action, row_path)
            if key in audited:
                errors.append(
                    f"GC audit row {position}: duplicate action {action!r} "
                    f"path {row_path}"
                )
                continue
            try:
                os.lstat(row_path)
            except FileNotFoundError:
                pass
            else:
                errors.append(
                    f"GC audit row {position}: audited eviction path still "
                    f"exists: {row_path}"
                )
            audited[key] = {
                "audit_action": action,
                "path": row_path,
                "bytes": size,
                "reclaimable_bytes": reclaimable,
                "reclaim_basis": basis,
            }
    return audited, audit_action_counts, failed, skipped, rows, missing


def compare(expected, audited, totals, errors):
    missing = sorted(set(expected) - set(audited))
    extra = sorted(set(audited) - set(expected))
    for action, path in missing:
        errors.append(
            f"GC report eviction has no successful audit row: action "
            f"{action!r} path {path}"
        )
    for action, path in extra:
        errors.append(
            f"GC audit row has no report eviction: action {action!r} "
            f"path {path}"
        )
    for key in sorted(set(expected) & set(audited)):
        left, right = expected[key], audited[key]
        for field in ("bytes", "reclaimable_bytes", "reclaim_basis"):
            if left[field] != right[field]:
                errors.append(
                    f"GC report/audit mismatch for action {key[0]!r} path "
                    f"{key[1]}: {field} report={left[field]!r} "
                    f"audit={right[field]!r}"
                )
    expected_by_action = {}
    for value in expected.values():
        expected_by_action[value["report_action"]] = (
            expected_by_action.get(value["report_action"], 0) + 1
        )
    for report_action in MUTATION_REPORT_ACTIONS:
        audit_action = REPORT_TO_AUDIT[report_action]
        left = expected_by_action.get(report_action, 0)
        right = sum(
            1 for value in audited.values()
            if value["audit_action"] == audit_action
        )
        if left != right:
            errors.append(
                f"GC action count mismatch for report {report_action!r} -> "
                f"audit {audit_action!r}: report={left} audit={right}"
            )
    planned = totals.get("planned", (0, 0))
    evicted = totals.get("evicted", (0, 0))
    reclaimed = totals.get("reclaimed", (0, 0))
    logical = (len(expected), sum(value["bytes"] for value in expected.values()))
    physical = (
        len(expected),
        sum(value["reclaimable_bytes"] for value in expected.values()),
    )
    if planned != logical or evicted != logical or reclaimed != physical:
        errors.append(
            f"GC totals do not match completed evictions: planned={planned} "
            f"evicted={evicted} reclaimed={reclaimed} expected_logical="
            f"{logical} expected_reclaimable={physical}"
        )
    if totals.get("failed") != (0, 0) or totals.get("skipped") != (0, 0):
        errors.append(
            f"GC report has failed/skipped totals: failed={totals.get('failed')} "
            f"skipped={totals.get('skipped')}"
        )


def validate(audit_path, report_path, target_root, require_nonempty_audit=False,
             *, audit_data=None, report_data=None):
    errors = []
    report_result = parse_report(report_path, audit_path, target_root, errors, report_data)
    expected = report_result["expected"]
    audited, audit_action_counts, failed, skipped, rows, missing = parse_audit(
        audit_path, target_root, errors,
        None if audit_data is None else io.StringIO(audit_data.decode("utf-8"), newline=None),
    )
    nonempty_audit = not missing and rows > 0 and bool(audit_action_counts)
    if require_nonempty_audit and not nonempty_audit:
        # The unknown-action negative control must replay a real, nonempty
        # audit copied from an actual gc run.  A missing file, zero rows, or
        # only malformed/unsupported rows cannot prove the negative-control
        # premise, so it fails with its own explicit diagnostic.
        errors.append(
            "GC audit: a real nonempty audit with at least one valid scoped "
            f"row is required for this replay; missing={missing} rows={rows} "
            f"valid_actions={sorted(audit_action_counts)}"
        )
    if missing and not expected:
        # A complete zero-plan apply legitimately opens no audit rows.
        pass
    elif missing:
        errors.append(f"GC audit: missing required rows: {audit_path}")
    totals = report_result["totals"]
    if totals:
        compare(expected, audited, totals, errors)
    elif expected or audited:
        errors.append("GC stdout: totals unavailable; report/audit equality unproven")
    return {
        "schema": "ferun.scenario-one.gc-evidence/v1",
        "ok": not errors,
        "errors": errors,
        "target": target_root,
        "audit_path": audit_path,
        "report_path": report_path,
        "audit_missing": missing,
        "require_nonempty_audit": bool(require_nonempty_audit),
        "nonempty_audit": nonempty_audit,
        "report_items": report_result["report_items"],
        "audit_rows": rows,
        "report_action_counts": report_result["report_action_counts"],
        "audit_action_counts": audit_action_counts,
        "mutation_count": len(expected),
        "mutation_bytes": sum(value["bytes"] for value in expected.values()),
        "mutation_reclaimable_bytes": sum(
            value["reclaimable_bytes"] for value in expected.values()
        ),
        "failed_rows": failed,
        "skipped_rows": skipped,
        "requested_proof_action": REQUESTED_PROOF_ACTION,
        "requested_proof_count": sum(
            1 for value in expected.values()
            if value["report_action"] == REQUESTED_PROOF_ACTION
        ),
        "recognized_report_actions": sorted(REPORT_ACTIONS),
        "recognized_audit_actions": sorted(AUDIT_ACTIONS),
        "mutation_report_actions": sorted(MUTATION_REPORT_ACTIONS),
        "mutation_audit_actions": sorted(MUTATION_AUDIT_ACTIONS),
        "report_only_report_actions": sorted(REPORT_ONLY_ACTIONS),
        "supported_report_actions": sorted(REPORT_ACTIONS),
        "supported_audit_actions": sorted(AUDIT_ACTIONS),
        "no_mutation": not errors and len(expected) == 0,
        "structured_zero": (
            not errors and report_result["report_items"] == 0
        ),
        "expected": sorted(expected.values(), key=lambda value: value["path"]),
        "audited": sorted(audited.values(), key=lambda value: value["path"]),
    }


def main(argv):
    out = None
    require_nonempty_audit = False
    positional = []
    position = 0
    while position < len(argv):
        if argv[position] == "--out" and position + 1 < len(argv):
            out = argv[position + 1]
            position += 2
        elif argv[position] == "--require-nonempty-audit":
            require_nonempty_audit = True
            position += 1
        else:
            positional.append(argv[position])
            position += 1
    if len(positional) != 3:
        print(
            "usage: --gc-evidence [--out FILE] [--require-nonempty-audit] "
            "AUDIT REPORT TARGET",
            file=sys.stderr,
        )
        return 2
    audit, report, target = positional
    target_root = os.path.realpath(target)
    payload = validate(
        audit, report, target_root, require_nonempty_audit=require_nonempty_audit
    )
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as stream:
            stream.write(text)
    print(text, end="")
    return 0 if payload["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"
incremental_logical_json() {
  local worktree="$1" build_log="$2" cargo_home="$3" arm="$4"
  local detail="${5:-}"
  "$PYTHON" - "$worktree" "$build_log" "$cargo_home" "$arm" "$detail" <<'PY'
import glob
import json
import os
import re
import shlex
import sys

worktree, build_log, cargo_home, arm, detail = sys.argv[1:6]
roots = []

def add_root(path, source):
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        return
    normalized = os.path.realpath(path)
    if all(existing["path"] != normalized for existing in roots):
        roots.append({"path": normalized, "source": source})

# Real known roots first: the actual `-C incremental=<dir>` paths from this
# build's Cargo rustc invocations.  This is what catches fork sessions that
# live under the measured CARGO_HOME shared target rather than the worktree.
invocation_roots = []
try:
    with open(build_log, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = re.match(r"^\s*Running `(.+?)`\s*$", line)
            if not match:
                continue
            try:
                argv = shlex.split(match.group(1))
            except ValueError:
                continue
            for position, token in enumerate(argv):
                value = None
                if token == "-C" and position + 1 < len(argv):
                    candidate = argv[position + 1]
                    if candidate.startswith("incremental="):
                        value = candidate.split("=", 1)[1]
                elif token.startswith("-Cincremental="):
                    value = token.split("=", 1)[1]
                if value:
                    invocation_roots.append(value)
except OSError:
    invocation_roots = []
for root in invocation_roots:
    add_root(root, "cargo-invocation")

# The worktree-local profile root is always checked so a true zero is not
# confused with an unknown root.
add_root(os.path.join(worktree, "target", "debug", "incremental"),
         "worktree-default")

# The fork's hard-coded measured CARGO_HOME/targets is only peeked for the
# stock/fork arms and only at known `.../debug/incremental` shapes.  These are
# diagnostic logical peeks, never part of the final df report.
fork_shared_present = os.path.isdir(os.path.join(cargo_home, "targets"))
if arm in ("stock", "fork"):
    for pattern in ("targets/*/debug/incremental",
                    "targets/*/*/debug/incremental"):
        for path in glob.glob(os.path.join(cargo_home, pattern)):
            add_root(path, "cargo-home-target-peek")

seen = set()
files = 0
bytes_ = 0
unique_inodes = 0
duplicate_inodes = 0
walk_errors = []
per_root = []
for entry in roots:
    root = entry["path"]
    root_files = 0
    root_bytes = 0
    present = os.path.isdir(root) and not os.path.islink(root)
    if present:
        for directory, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                name for name in dirnames
                if not os.path.islink(os.path.join(directory, name))
            ]
            for name in filenames:
                path = os.path.join(directory, name)
                try:
                    info = os.lstat(path)
                except OSError as err:
                    walk_errors.append(f"{path}: {err}")
                    continue
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                root_files += 1
                root_bytes += info.st_size
                identity = (info.st_dev, info.st_ino)
                if identity in seen:
                    duplicate_inodes += 1
                    continue
                seen.add(identity)
                files += 1
                bytes_ += info.st_size
    per_root.append({
        "path": root,
        "source": entry["source"],
        "present": present,
        "files": root_files,
        "logical_bytes": root_bytes,
    })
    unique_inodes = len(seen)

if not any(entry["present"] for entry in per_root):
    if arm == "fork" and fork_shared_present:
        measured = False
        uncertainty = (
            "fork shared CARGO_HOME/targets exists but no known incremental "
            "root was found; reporting unmeasured rather than a false zero"
        )
    else:
        measured = True
        uncertainty = None
else:
    measured = True
    uncertainty = None

payload = {
    "schema": "ferun.scenario-one.incremental-logical/v2",
    "arm": arm,
    "scope": (
        "stock/fork-peek-logical-only" if arm in ("stock", "fork")
        else "ferun-logical-only"
    ),
    "measured": measured,
    "unmeasured": not measured,
    "uncertainty": uncertainty,
    "files": files if measured else None,
    "logical_bytes": bytes_ if measured else None,
    "unique_inodes": unique_inodes if measured else None,
    "duplicate_inode_files_skipped": duplicate_inodes,
    "roots": per_root,
    "root_count": len(roots),
    "cargo_invocation_roots": sorted(set(invocation_roots)),
    "fork_shared_target_present": fork_shared_present,
    "walk_errors": walk_errors[:8],
    "walk_error_count": len(walk_errors),
    "follows_symlinks": False,
    "counts_hardlinks_once": True,
    "used_as_final_df": False,
    "basis": (
        "raw logical lstat sizes from actual Cargo invocation roots plus known "
        "worktree/fork paths, deduplicated by (dev, ino); never df"
    ),
}
if detail:
    with open(detail, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
print(json.dumps(payload, sort_keys=True))
PY
}

LOOSE_DIAGNOSTIC_PY="$(cat <<'PY'
"""Inert post-build, pre-kickstart loose-object diagnostic.

This is evidence only.  It never removes files, never changes GC policy, and
never fails an arm merely because the measured GC removed zero objects.  It
answers "if the scoped GC removed no loose object, what does the actual build
show?" using only Cargo package/artifact paths plus lstat identity:

* candidates are the real regular .o files under
  target/debug/build/<package>/<unit-hash>/out;
* every loose candidate is matched to target/debug/incremental files by
  actual (st_dev, st_ino) from an lstat snapshot, never by filename;
* a candidate is attributed to a Cargo package id from the locked offline
  metadata and compiler-artifact messages, never by path-prefix guessing;
* for nlink=1 candidates the sibling rlib and its unique member are checked,
  including exact SHA-256/length byte identity when the archive is readable;
* any remaining product-only gate (loadable N_OSO, fingerprint class,
  exclusions) is reported as unresolved, not guessed and not failed.

Every size is logical lstat size.  No physical reclaim, df effect, deletion,
or synthetic positive is produced here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import time

HEX16 = re.compile(r"^[0-9a-f]{16}$")
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_OBJECT_BYTES = 64 * 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_capped(path: str, limit: int):
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            return None, "not a regular file"
        if info.st_size > limit:
            return None, f"size {info.st_size} exceeds cap {limit}"
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) != info.st_size or len(data) > limit:
            return None, "short read or size changed"
        return data, None
    except OSError as error:
        return None, str(error)


def parse_archive(data: bytes) -> list[dict]:
    """Parse a small BSD/GNU ar archive, returning member payload slices."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    members = []
    long_names = b""
    offset = 8
    while offset < len(data):
        if offset + 60 > len(data):
            raise ValueError("truncated ar header")
        header = data[offset:offset + 60]
        if header[58:60] != bytes((96, 10)):
            raise ValueError("bad ar header terminator")
        raw_name = header[:16].decode("utf-8", "replace").strip()
        try:
            size = int(header[48:58].decode("ascii", "replace").strip())
        except ValueError:
            raise ValueError("bad ar member size") from None
        start = offset + 60
        end = start + size
        if end > len(data):
            raise ValueError("truncated ar member")
        payload = data[start:end]
        name = raw_name
        if raw_name == "//":
            long_names = payload
            name = None
        elif raw_name in ("/", "/SYM64/"):
            name = None
        elif raw_name.startswith("/") and raw_name[1:].isdigit():
            index = int(raw_name[1:])
            stop = long_names.find(b"/\n", index)
            if stop < 0:
                stop = long_names.find(b"\n", index)
            if stop < 0:
                raise ValueError("bad ar long-name index")
            name = long_names[index:stop].decode("utf-8", "replace")
        elif raw_name.startswith("#1/"):
            count = int(raw_name[3:])
            if count > len(payload):
                raise ValueError("bad BSD ar name length")
            name = payload[:count].decode("utf-8", "replace")
            payload = payload[count:]
        elif raw_name.endswith("/"):
            name = raw_name[:-1]
        if name is not None:
            name = name.rstrip("\x00")
            members.append({"name": name, "basename": os.path.basename(name),
                            "payload": payload})
        offset = end + (size % 2)
    return members


def regular_lstat(path: str):
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return None
    if os.path.realpath(path) != path:
        return None
    return info


def package_index(path: str):
    with open(path, encoding="utf-8") as stream:
        document = json.load(stream)
    packages = {}
    by_name = {}
    for package in document.get("packages") or []:
        if not isinstance(package, dict):
            continue
        package_id = str(package.get("id") or "")
        name = str(package.get("name") or "")
        kind = package.get("kind")
        record = {
            "id": package_id,
            "name": name,
            "kind": kind,
            "manifest_path": package.get("manifest_path"),
            "targets": [
                {"name": target.get("name"), "kind": target.get("kind") or []}
                for target in package.get("targets") or []
                if isinstance(target, dict)
            ],
        }
        if package_id:
            packages[package_id] = record
        if name:
            by_name.setdefault(name.replace("-", "_"), []).append(record)
    return document, packages, by_name


def compiler_artifacts(path: str, packages: dict, debug_root: str):
    custom_units = {}
    lib_artifacts = {}
    artifact_paths = {}
    package_artifacts = {}
    unit_states = {}
    messages = 0
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("reason") != "compiler-artifact":
                continue
            messages += 1
            package_id = str(message.get("package_id") or "")
            target = message.get("target") or {}
            kinds = target.get("kind") or []
            fresh = message.get("fresh")
            state = "fresh" if fresh is True else "rebuilt" if fresh is False else "unknown"
            for filename in message.get("filenames") or []:
                if isinstance(filename, str) and os.path.isabs(filename):
                    artifact_paths[filename] = package_id
                    package_artifacts.setdefault(package_id, []).append(filename)
                    package = packages.get(package_id, {})
                    name = target.get("name")
                    if ("lib" in kinds and filename.endswith(".rlib") and isinstance(name, str)
                            and os.path.commonpath((debug_root, filename)) == debug_root
                            and any(record["name"] == name and "lib" in record["kind"]
                                    for record in package.get("targets", []))):
                        info = regular_lstat(filename)
                        if info is not None:
                            lib_artifacts.setdefault((info.st_dev, info.st_ino), set()).add(package_id)
                        match = re.search(r"-([0-9a-f]{16})\.rlib$", filename)
                        if match:
                            unit_states[(package_id, match.group(1))] = state
            if "custom-build" not in kinds:
                continue
            executable = message.get("executable")
            if not isinstance(executable, str) or not os.path.isabs(executable):
                continue
            parent = os.path.dirname(executable)
            base = os.path.basename(parent)
            name, separator, unit_hash = base.rpartition("-")
            if not separator or not HEX16.fullmatch(unit_hash):
                continue
            unit_states[(package_id, unit_hash)] = state
            package = packages.get(package_id) or {}
            package_name = package.get("name") or name
            custom_units.setdefault((package_name.replace("-", "_"), unit_hash), set()).add(package_id)
    for values in package_artifacts.values():
        values.sort()
    return (
        custom_units, lib_artifacts, artifact_paths, package_artifacts, messages,
        unit_states,
    )


def incremental_snapshot(root: str):
    files = 0
    inodes = {}
    symlinks = []
    errors = []
    if not os.path.isdir(root) or os.path.islink(root):
        return files, inodes, symlinks, errors, False
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for name in sorted(dirnames):
            child = os.path.join(directory, name)
            if os.path.islink(child):
                symlinks.append(child)
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            child = os.path.join(directory, name)
            try:
                info = os.lstat(child)
            except OSError as error:
                errors.append(f"{child}: {error}")
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                symlinks.append(child)
                continue
            files += 1
            inodes.setdefault((int(info.st_dev), int(info.st_ino)), []).append(
                os.path.relpath(child, root)
            )
    return files, inodes, symlinks, errors, True


def expected_rlibs(package: dict, unit_hash: str):
    expected = []
    for target in package.get("targets") or []:
        kinds = target.get("kind") or []
        if not isinstance(kinds, list) or "lib" not in kinds:
            continue
        name = target.get("name")
        if isinstance(name, str) and name:
            expected.append(f"lib{name.replace('-', '_')}-{unit_hash}.rlib")
    return sorted(set(expected))


def cached_archive_members(path: str, cache: dict):
    try:
        info = os.lstat(path)
    except OSError as error:
        return None, str(error)
    key = (
        path,
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_size),
        int(info.st_mtime_ns),
    )
    if cache.get("key") == key and cache.get("members") is not None:
        cache["hits"] += 1
        return cache["members"], None
    data, error = read_capped(path, MAX_ARCHIVE_BYTES)
    if data is None:
        return None, error
    try:
        members = parse_archive(data)
    except ValueError as error:
        return None, f"not a parsable ar archive: {error}"
    cache.update({"key": key, "members": members})
    return members, None


def candidate_reason(candidate: dict, inodes: dict, archive_cache: dict):
    path = candidate["path"]
    nlink = candidate["nlink"]
    matches = sorted(inodes.get((candidate["dev"], candidate["ino"]), []))
    candidate["incremental_same_inode"] = matches
    candidate["incremental_same_inode_count"] = len(matches)
    if nlink != 1:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "nlink_not_one",
            "reason": (
                f"observed nlink={nlink}; the product's loose-object admission "
                "requires nlink=1 and a retained hardlink makes this candidate "
                "ineligible"
            ),
        })
        return
    package = candidate.get("package_record")
    if not package or not candidate["verified_cargo_unit"]:
        candidate.update({
            "status": "unresolved",
            "resolved": False,
            "unresolved": True,
            "reason_code": "package_mapping_unresolved",
            "reason": (
                "no exact Cargo package id could be attributed from the locked "
                "offline metadata and compiler-artifact paths; no filename or "
                "path-prefix guess is made"
            ),
        })
        return
    expected = expected_rlibs(package, candidate["unit_hash"])
    out = os.path.dirname(path)
    rlibs = []
    for name in sorted(os.listdir(out)):
        child = os.path.join(out, name)
        if not name.endswith(".rlib"):
            continue
        info = regular_lstat(child)
        if info is not None:
            rlibs.append((name, child))
    candidate["sibling_rlibs"] = [name for name, _ in rlibs]
    candidate["expected_rlib_paths"] = [
        os.path.join(out, name) for name in expected
    ]
    if not expected:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "no_cargo_lib_target",
            "reason": (
                "the exact Cargo package metadata names no lib/rlib target for "
                "this package, so the modern lib-unit admission cannot apply"
            ),
        })
        return
    expected_paths = {os.path.join(out, name) for name in expected}
    matching = [(name, path) for name, path in rlibs if path in expected_paths]
    if len(rlibs) == 0:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "sibling_rlib_missing",
            "reason": "no regular sibling rlib exists in the unit out/ directory",
        })
        return
    if len(rlibs) > 1:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "sibling_rlib_not_unique",
            "reason": (
                f"unit out/ contains {len(rlibs)} regular rlibs; the product "
                "requires exactly one exclusive rlib"
            ),
        })
        return
    if len(matching) != 1:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "sibling_rlib_not_cargo_target",
            "reason": (
                "the single regular sibling rlib does not match an exact Cargo "
                "lib target path for this package/unit hash"
            ),
        })
        return
    sibling_name, sibling_path = matching[0]
    candidate["sibling_rlib_path"] = sibling_path
    candidate["sibling_rlib_state"] = "unique_exact_cargo_target"
    members, error = cached_archive_members(sibling_path, archive_cache)
    if members is None:
        candidate.update({
            "status": "unresolved",
            "resolved": False,
            "unresolved": True,
            "reason_code": "archive_unreadable",
            "reason": f"sibling rlib could not be read/parsed for member proof: {error}",
        })
        return
    base = os.path.basename(path)
    matches = [member for member in members if member["basename"] == base]
    candidate["archive_member_name"] = base
    candidate["archive_member_count"] = len(matches)
    if len(matches) != 1:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": (
                "archive_member_missing" if not matches
                else "archive_member_not_unique"
            ),
            "reason": (
                f"sibling rlib contains {len(matches)} member(s) named {base!r}; "
                "the product requires exactly one"
            ),
        })
        return
    member = matches[0]
    object_bytes, error = read_capped(path, MAX_OBJECT_BYTES)
    if object_bytes is None:
        candidate.update({
            "status": "unresolved",
            "resolved": False,
            "unresolved": True,
            "reason_code": "object_unreadable",
            "reason": f"loose object could not be read for byte identity: {error}",
        })
        return
    member_bytes = member["payload"]
    candidate["archive_member"] = {
        "bytes": len(member_bytes),
        "sha256": sha256_bytes(member_bytes),
        "object_bytes": len(object_bytes),
        "object_sha256": sha256_bytes(object_bytes),
        "byte_identical": member_bytes == object_bytes,
        "basis": "exact SHA-256 and length comparison",
    }
    if member_bytes != object_bytes:
        candidate.update({
            "status": "reason",
            "resolved": True,
            "unresolved": False,
            "reason_code": "member_bytes_differ",
            "reason": (
                "the unique same-named sibling-rlib member is not byte-identical "
                "to the loose object; the product's exact-byte admission fails"
            ),
        })
        return
    candidate.update({
        "status": "unresolved",
        "resolved": False,
        "unresolved": True,
        "reason_code": "unresolved_product_specific_gate",
        "reason": (
            "nlink=1, a unique exact Cargo-target sibling rlib, and a unique "
            "byte-identical archive member were observed; the remaining product "
            "gates (managed-loadable N_OSO resolution, fingerprint class, "
            "exclusions) are not independently proven here, so zero removal is "
            "reported unresolved rather than attributed to a GC defect"
        ),
    })


def load_optional_json(path):
    if not path:
        return None, "not supplied"
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream), None
    except (OSError, ValueError) as error:
        return None, str(error)


def audited_removals(path, target):
    if not path:
        return set(), "GC audit not supplied"
    try:
        with open(path, encoding="utf-8") as stream:
            raw = stream.read()
    except OSError as error:
        return set(), f"GC audit unavailable: {error}"
    rows = None
    try:
        document = json.loads(raw)
    except ValueError:
        document = None
    if isinstance(document, dict):
        rows = document.get("audit_rows")
        if not isinstance(rows, list):
            rows = document.get("audited")
    if not isinstance(rows, list):
        rows = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                rows.append(value)
    removed = set()
    for row in rows:
        if (not isinstance(row, dict)
                or row.get("action") != "remove-loose-object"
                or row.get("status") != "ok"
                or not isinstance(row.get("path"), str)):
            continue
        candidate = row["path"]
        try:
            if (os.path.realpath(candidate) == candidate
                    and os.path.commonpath((target, candidate)) == target
                    and candidate != target):
                removed.add(os.path.relpath(candidate, target))
        except (OSError, ValueError):
            continue
    return removed, None


def seed_admissions(path, target):
    document, error = load_optional_json(path)
    if not isinstance(document, dict):
        return {
            "available": False,
            "applicable": False,
            "reason": f"validated seed record unavailable: {error}",
            "admitted": {},
            "mode": None,
        }
    validation = {
        "schema": document.get("schema")
        == "ferun.scenario-one.seed/v1",
        "tag_verified": document.get("tag_verified") is True,
        "exit_code": document.get("exit_code") == 0,
        "source": (
            isinstance(document.get("source"), str)
            and document["source"].startswith("git-post-")
            and document["source"].endswith("-hook")
        ),
        "seed_stdout_json_valid": document.get("seed_stdout_json_valid") is True,
        "no_op_seed": document.get("no_op_seed") is False,
        "published_target_matches_expected": (
            document.get("published_target_matches_expected") is True
        ),
        "published_target_exists": document.get("published_target_exists") is True,
        "seeded_regular_files": (
            type(document.get("seeded_regular_files")) is int
            and document["seeded_regular_files"] > 0
        ),
        "whole_target_clone": document.get("whole_target_clone") is True,
    }
    hook = document.get("hook_evidence")
    seed = hook.get("seed") if isinstance(hook, dict) else None
    if not isinstance(seed, dict) or not str(seed.get("schema", "")).startswith(
            "ferun.seed/"):
        validation["hook_seed_schema"] = False
    else:
        validation["hook_seed_schema"] = True
    mode = document.get("mode")
    if not mode and isinstance(seed, dict):
        mode = seed.get("mode")
    member_mode = mode == "members"
    published = document.get("published_target")
    if not isinstance(published, str) or os.path.realpath(published) != target:
        validation["published_target"] = False
    else:
        validation["published_target"] = True
    failed = sorted(name for name, value in validation.items() if not value)
    if failed:
        return {
            "available": False,
            "applicable": member_mode,
            "reason": f"validated hook/seed record failed: {failed}",
            "admitted": {},
            "mode": mode,
            "validation": validation,
        }
    member = seed.get("member")
    report = member.get("report") if isinstance(member, dict) else None
    admitted = report.get("admitted") if isinstance(report, dict) else None
    if not isinstance(admitted, list):
        return {
            "available": False,
            "applicable": member_mode,
            "reason": (
                "validated seed.member.report.admitted is absent"
                if member_mode else "basic seed has no member admission list"
            ),
            "admitted": {},
            "mode": mode,
            "validation": validation,
        }
    values = {}
    for item in admitted:
        if not isinstance(item, dict):
            continue
        package = item.get("package")
        unit_hash = item.get("unit_hash")
        origin = item.get("origin")
        if (isinstance(package, str) and package
                and isinstance(unit_hash, str) and unit_hash
                and origin in ("local", "local-path")):
            values[(package, unit_hash)] = {
                "package": package,
                "unit_hash": unit_hash,
                "origin": origin,
                "files": item.get("files"),
                "bytes": item.get("bytes"),
            }
    return {
        "available": True,
        "applicable": member_mode,
        "reason": (
            None if member_mode
            else "basic/no-member seed; admission not applicable"
        ),
        "admitted": values,
        "admitted_count": len(values),
        "seed_mode": mode,
        "seed_schema": document.get("schema"),
        "validation": validation,
    }


def build_loose_decisions(previous_path, candidates, target, worktree,
                          unit_states, audit_path, seed_path, errors):
    previous_document, previous_error = load_optional_json(previous_path)
    if isinstance(previous_document, dict) and isinstance(
            previous_document.get("candidates"), list):
        previous = {
            item.get("relative_path"): item
            for item in previous_document["candidates"]
            if isinstance(item, dict) and isinstance(item.get("relative_path"), str)
        }
        previous_available = True
    else:
        previous = {}
        previous_available = False
        errors.append(
            "post-kickstart previous loose scan unavailable: "
            f"{previous_error or 'no candidates array'}"
        )
    removed, audit_error = audited_removals(audit_path, target)
    if audit_error:
        errors.append(audit_error)
    seed_info = seed_admissions(seed_path, os.path.realpath(target))
    current = {
        item["relative_path"]: item
        for item in candidates
        if isinstance(item.get("relative_path"), str)
    }
    worktree_root = os.path.realpath(worktree)
    target_root = os.path.realpath(target)
    expected_target = os.path.join(worktree_root, "target")
    worktree_identity_ok = (
        target_root == expected_target
        and os.path.isdir(worktree_root)
        and os.path.isdir(target_root)
        and not os.path.islink(worktree_root)
        and not os.path.islink(target_root)
        and int(os.stat(worktree_root).st_dev) == int(os.stat(target_root).st_dev)
    )
    decisions = []
    for relative in sorted(set(previous) | set(current)):
        before = previous.get(relative)
        after = current.get(relative)
        candidate = after or before
        if candidate is None:
            continue
        if before is not None and after is not None:
            if (int(before.get("dev") or -1) != int(after.get("dev") or -2)
                    or int(before.get("ino") or -1)
                    != int(after.get("ino") or -2)):
                status = "unresolved"
                reason_code = "identity_changed"
                reason = (
                    "same relative path survived with a different dev/ino; "
                    "this is not the same loose object"
                )
            else:
                status = "survived"
                reason_code = "survived_after_kickstart"
                reason = (
                    "the same dev/ino loose object is still present after the "
                    "installed launchctl kickstart"
                )
        elif before is not None and after is None:
            if relative in removed:
                status = "removed_audited"
                reason_code = "removed_audited"
                reason = (
                    "path is absent after kickstart and has a matching "
                    "remove-loose-object/ok GC audit row"
                )
            else:
                status = "unresolved"
                reason_code = "missing_without_audit"
                reason = (
                    "path is absent after kickstart but has no matching "
                    "remove-loose-object/ok audit row; removal is not attributed"
                )
        else:
            status = "unresolved"
            reason_code = "unexpected_after_without_baseline"
            reason = (
                "path appeared only in the post-kickstart scan; there is no "
                "pre-kickstart baseline decision"
            )
        decision = {
            "target_root": target_root,
            "path": relative,
            "layout": candidate.get("layout") or "modern-build-out",
            "dev": int(candidate.get("dev") or 0),
            "ino": int(candidate.get("ino") or 0),
            "nlink": int(candidate.get("nlink") or 0),
            "status": status,
            "reason_code": reason_code,
            "reason": reason,
            "path_basis": "relative-to-target-root",
        }
        if status == "survived":
            package_id = candidate.get("package_id")
            unit_hash = candidate.get("unit_hash")
            package_name = candidate.get("package_name")
            canonical = (
                os.path.realpath(candidate["path"]) == candidate["path"]
                if isinstance(candidate.get("path"), str) else False
            )
            under_target = False
            if canonical:
                try:
                    under_target = (
                        os.path.commonpath((target_root, candidate["path"]))
                        == target_root
                        and candidate["path"] != target_root
                    )
                except (OSError, ValueError):
                    under_target = False
            same_dev = int(candidate.get("dev") or -1) == int(
                os.stat(target_root).st_dev
            ) if os.path.isdir(target_root) else False
            unit_verified = bool(candidate.get("verified_cargo_unit"))
            cargo_state = unit_states.get(
                (package_id, unit_hash), "unknown"
            ) if package_id else "unknown"
            cargo_proven = cargo_state in ("fresh", "rebuilt")
            seed_match = (
                seed_info["admitted"].get((package_name, unit_hash))
                if seed_info["applicable"] and package_name and unit_hash
                else None
            )
            seed_required = bool(seed_info["applicable"])
            seed_proven = seed_match is not None
            join = {
                "worktree": {
                    "root": worktree_root,
                    "target_root": target_root,
                    "expected_target": expected_target,
                    "path_under_target": under_target,
                    "canonical_nofollow": canonical,
                    "same_st_dev": same_dev,
                    "exact": bool(
                        worktree_identity_ok and canonical and under_target
                        and same_dev
                    ),
                },
                "unit": {
                    "package_id": package_id,
                    "package_name": package_name,
                    "unit_hash": unit_hash,
                    "verified_cargo_unit": unit_verified,
                    "exact": bool(unit_verified and package_id and unit_hash),
                },
                "cargo": {
                    "state": cargo_state,
                    "proven": cargo_proven,
                },
                "seed": {
                    "applicable": seed_required,
                    "available": seed_info["available"],
                    "proven": seed_proven,
                    "admitted": seed_match,
                    "reason": seed_info["reason"],
                },
                "all_required_proven": False,
            }
            required = [
                ("worktree", join["worktree"]["exact"]),
                ("unit", join["unit"]["exact"]),
                ("cargo", join["cargo"]["proven"]),
            ]
            if seed_required:
                required.append(("seed", join["seed"]["proven"]))
            join["all_required_proven"] = all(value for _, value in required)
            decision["join"] = join
            decision.update({
                "worktree": worktree_root,
                "package_id": package_id,
                "package_name": package_name,
                "unit_hash": unit_hash,
                "worktree_exact": join["worktree"]["exact"],
                "unit_exact": join["unit"]["exact"],
                "cargo_state": cargo_state,
                "cargo_state_proven": cargo_proven,
                "cargo_fresh": cargo_state == "fresh",
                "cargo_rebuilt": cargo_state == "rebuilt",
                "seed_admission_applicable": seed_required,
                "seed_admission_proven": seed_proven,
                "seed_admission": seed_match,
            })
            failed = [name for name, value in required if not value]
            if candidate.get("nlink") != 1:
                decision["status"] = "survived_ineligible"
                decision["reason_code"] = candidate.get("reason_code")
                decision["reason"] = candidate.get("reason")
            elif failed:
                decision["status"] = "unresolved"
                decision["reason_code"] = "unmatched_" + "_".join(failed)
                decision["reason"] = (
                    "surviving nlink=1 evidence could not be joined to "
                    + ", ".join(failed)
                    + "; reported as an unresolved GC issue rather than a "
                    "fabricated admission or removal"
                )
            elif candidate.get("unresolved"):
                decision["status"] = "unresolved"
                decision["reason_code"] = candidate.get("reason_code")
                decision["reason"] = candidate.get("reason")
            elif candidate.get("resolved"):
                decision["status"] = "survived_ineligible"
                decision["reason_code"] = candidate.get("reason_code")
                decision["reason"] = candidate.get("reason")
            else:
                decision["status"] = "unresolved"
                decision["reason_code"] = "unresolved_product_specific_gate"
                decision["reason"] = (
                    "all joined evidence is proven but the product-specific "
                    "gate remains unresolved"
                )
        decisions.append(decision)
    return decisions, {
        "previous_available": previous_available,
        "previous_candidate_count": len(previous),
        "post_candidate_count": len(current),
        "audit_available": audit_error is None,
        "audit_error": audit_error,
        "seed": {
            "available": seed_info["available"],
            "applicable": seed_info["applicable"],
            "reason": seed_info["reason"],
            "admitted_count": seed_info.get("admitted_count", 0),
        },
        "worktree_identity_ok": worktree_identity_ok,
    }


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--worktree", required=True)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--package-index", required=True)
    parser.add_argument("--build-jsonl", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--phase", choices=("pre-kickstart", "post-kickstart"),
                        default="pre-kickstart")
    parser.add_argument("--previous", default="")
    parser.add_argument("--audit", default="")
    parser.add_argument("--seed", default="")
    args = parser.parse_args(argv)
    started = time.time()
    errors = []
    symlinks = []
    payload = {
        "schema": "ferun.scenario-one.loose-diagnostic/v1",
        "version": 1,
        "diagnostic_only": True,
        "not_used_as_df": True,
        "logical_only": True,
        "physical_reclaim_measured": False,
        "before_kickstart": args.phase == "pre-kickstart",
        "after_kickstart": args.phase == "post-kickstart",
        "phase": (
            "post-build-pre-kickstart"
            if args.phase == "pre-kickstart"
            else "post-launchctl-kickstart"
        ),
        "index": args.index,
        "worktree": args.worktree,
        "target": args.target,
        "candidates": [],
        "loose_object_decisions": [],
        "decision_count": 0,
        "unresolved_decision_count": 0,
        "decision_counts_by_status": {},
        "decision_path_basis": "relative-to-target-root",
        "candidate_count": 0,
        "local_candidate_count": 0,
        "nlink_histogram": {},
        "incremental_same_inode_match_count": 0,
        "resolved_reason_count": 0,
        "unresolved_count": 0,
        "unresolved_reasons": {},
        "categories_logical": {},
        "zero_candidates": False,
        "zero_reason": None,
        "legacy_deps_loose_object_count": 0,
        "legacy_deps_note": (
            "deps/*.rcgu.o are not published by Cargo compiler-artifact "
            "messages and are counted only, never mapped by filename guess"
        ),
        "walk_errors": [],
        "symlinks_skipped": [],
        "follows_symlinks": False,
        "reads_file_contents": "only nlink=1 sibling rlib/object byte checks",
        "used_as_final_df": False,
        "bytes_basis": "logical lstat st_size; never physical APFS reclaim",
        "generated_unix_ms": int(time.time() * 1000),
    }
    try:
        target = os.path.realpath(args.target)
        if target != args.target or not os.path.isdir(target) or os.path.islink(target):
            raise ValueError("target is not an exact real directory")
        document, packages, by_name = package_index(args.package_index)
        debug_root = os.path.join(target, "debug")
        (custom_units, lib_artifacts, artifact_paths, package_artifacts,
         messages, unit_states) = compiler_artifacts(
            args.build_jsonl, packages, debug_root
        )
        incremental_root = os.path.join(target, "debug", "incremental")
        inc_files, inodes, inc_symlinks, inc_errors, inc_present = (
            incremental_snapshot(incremental_root)
        )
        payload["incremental_snapshot"] = {
            "root": incremental_root,
            "present": inc_present,
            "regular_files": inc_files,
            "distinct_inodes": len(inodes),
            "symlinks_skipped": len(inc_symlinks),
            "walk_error_count": len(inc_errors),
            "follows_symlinks": False,
            "match_basis": "actual (st_dev, st_ino) from lstat",
        }
        symlinks.extend(inc_symlinks)
        errors.extend(inc_errors)
        payload["package_artifact_mapping"] = {
            "package_index": args.package_index,
            "package_index_schema": document.get("schema"),
            "package_count": len(packages),
            "compiler_artifact_messages": messages,
            "custom_build_units": len(custom_units),
            "published_artifact_paths": len(artifact_paths),
            "classification": "locked-offline-cargo-metadata-plus-compiler-artifact-paths",
        }

        archive_cache = {"key": None, "members": None, "hits": 0}
        build_root = os.path.join(target, "debug", "build")
        candidates = []
        if os.path.isdir(build_root) and not os.path.islink(build_root):
            for package_entry in sorted(os.scandir(build_root), key=lambda e: e.name):
                if not package_entry.is_dir(follow_symlinks=False):
                    continue
                package_dir = package_entry.path
                if os.path.islink(package_dir):
                    symlinks.append(package_dir)
                    continue
                for unit_entry in sorted(os.scandir(package_dir), key=lambda e: e.name):
                    if not unit_entry.is_dir(follow_symlinks=False):
                        continue
                    unit_dir = unit_entry.path
                    if os.path.islink(unit_dir):
                        symlinks.append(unit_dir)
                        continue
                    if not HEX16.fullmatch(unit_entry.name):
                        continue
                    out_dir = os.path.join(unit_dir, "out")
                    if not os.path.isdir(out_dir) or os.path.islink(out_dir):
                        continue
                    name = package_entry.name.replace("-", "_")
                    custom_ids = custom_units.get((name, unit_entry.name), set())
                    lib_ids = set()
                    for entry in os.scandir(out_dir):
                        if not entry.name.endswith(".rlib"):
                            continue
                        info = regular_lstat(entry.path)
                        if info is not None:
                            for pkg_id in lib_artifacts.get((info.st_dev, info.st_ino), ()):
                                if (packages[pkg_id]["name"].replace("-", "_") == name
                                        and entry.name in expected_rlibs(packages[pkg_id], unit_entry.name)):
                                    lib_ids.add(pkg_id)
                    proven = (custom_ids | lib_ids) & packages.keys()
                    package_id = next(iter(proven)) if len(proven) == 1 else None
                    mapping_basis = "unresolved"
                    if package_id in lib_ids:
                        mapping_basis = "lib compiler-artifact rlib device+inode and exact unit path"
                    elif package_id is not None:
                        mapping_basis = "custom-build compiler-artifact package_id+unit_hash"
                    verified = package_id is not None
                    package = packages.get(package_id or "")
                    if package is None:
                        named = by_name.get(package_entry.name.replace("-", "_")) or []
                        if len(named) == 1:
                            package = named[0]
                            package_id = package.get("id")
                            mapping_basis = "unique locked-metadata package name"
                    for object_entry in sorted(os.scandir(out_dir), key=lambda e: e.name):
                        if not object_entry.name.endswith(".o"):
                            continue
                        path = object_entry.path
                        info = regular_lstat(path)
                        if info is None:
                            symlinks.append(path)
                            continue
                        candidate = {
                            "path": path,
                            "relative_path": os.path.relpath(path, target),
                            "layout": "modern-build-out",
                            "package_id": package_id,
                            "package_name": (package or {}).get("name"),
                            "package_kind": (package or {}).get("kind"),
                            "local_unit": (package or {}).get("kind") == "local",
                            "unit_hash": unit_entry.name,
                            "dev": int(info.st_dev),
                            "ino": int(info.st_ino),
                            "nlink": int(info.st_nlink),
                            "size": int(info.st_size),
                            "logical_bytes": int(info.st_size),
                            "package_record": package,
                            "artifact_paths": (
                                package_artifacts.get(package_id or "", [])[:64]
                            ),
                            "mapping_basis": mapping_basis,
                            "verified_cargo_unit": verified,
                            "verified_local_cargo_unit": verified and (package or {}).get("kind") == "local",
                        }
                        candidate_reason(candidate, inodes, archive_cache)
                        candidate.pop("package_record", None)
                        candidates.append(candidate)
        deps_root = os.path.join(target, "debug", "deps")
        legacy_histogram = {}
        legacy_matches = 0
        if os.path.isdir(deps_root) and not os.path.islink(deps_root):
            for entry in os.scandir(deps_root):
                if not entry.name.endswith(".rcgu.o"):
                    continue
                info = regular_lstat(entry.path)
                if info is None:
                    continue
                payload["legacy_deps_loose_object_count"] += 1
                key = str(int(info.st_nlink))
                legacy_histogram[key] = legacy_histogram.get(key, 0) + 1
                if (int(info.st_dev), int(info.st_ino)) in inodes:
                    legacy_matches += 1
        payload["legacy_deps_nlink_histogram"] = dict(sorted(
            legacy_histogram.items(), key=lambda item: int(item[0])
        ))
        payload["legacy_deps_incremental_same_inode_match_count"] = legacy_matches
        payload["candidates"] = sorted(candidates, key=lambda item: item["path"])
        payload["candidate_count"] = len(candidates)
        payload["local_candidate_count"] = sum(
            1 for item in candidates if item.get("local_unit")
        )
        if args.phase == "post-kickstart":
            decisions, join_info = build_loose_decisions(
                args.previous, candidates, target, args.worktree,
                unit_states, args.audit, args.seed, errors,
            )
            payload["loose_object_decisions"] = decisions
            payload["decision_count"] = len(decisions)
            payload["unresolved_decision_count"] = sum(
                1 for item in decisions if item["status"] == "unresolved"
            )
            counts = {}
            for item in decisions:
                counts[item["status"]] = counts.get(item["status"], 0) + 1
            payload["decision_counts_by_status"] = dict(sorted(counts.items()))
            payload["loose_join_evidence"] = join_info
        else:
            payload["loose_join_evidence"] = {
                "phase": "pre-kickstart",
                "decisions_deferred": True,
                "reason": (
                    "pre-kickstart candidates are the baseline for the "
                    "post-kickstart decision join"
                ),
            }
        payload["archive_member_index_cache_hits"] = archive_cache["hits"]
        payload["archive_member_index_cache_basis"] = (
            "one parsed member index per actual sibling rlib identity "
            "(path,st_dev,st_ino,st_size,st_mtime_ns)"
        )
        verified_histogram = {}
        unverified_histogram = {}
        unit_groups = {}
        categories = {}
        unresolved_reasons = {}
        unresolved_single_links = 0
        for item in candidates:
            key = str(item["nlink"])
            verified = bool(item.get("verified_local_cargo_unit"))
            target_histogram = verified_histogram if verified else unverified_histogram
            target_histogram[key] = target_histogram.get(key, 0) + 1
            if item["incremental_same_inode_count"]:
                payload["incremental_same_inode_match_count"] += 1
            if item["unresolved"]:
                payload["unresolved_count"] += 1
                if item["nlink"] == 1:
                    unresolved_single_links += 1
                reason = item["reason_code"]
                unresolved_reasons[reason] = unresolved_reasons.get(reason, 0) + 1
            else:
                payload["resolved_reason_count"] += 1
            reason = item["reason_code"]
            category = categories.setdefault(
                reason, {"candidates": 0, "logical_bytes": 0}
            )
            category["candidates"] += 1
            category["logical_bytes"] += item["logical_bytes"]
            if verified:
                group_key = f"{item.get('package_id')}|{item.get('unit_hash')}"
                group = unit_groups.setdefault(group_key, {
                    "package_id": item.get("package_id"),
                    "package_name": item.get("package_name"),
                    "unit_hash": item.get("unit_hash"),
                    "candidate_count": 0,
                    "nlink_histogram": {},
                    "incremental_same_inode_match_count": 0,
                    "unresolved_single_link_count": 0,
                    "reason_codes": {},
                })
                group["candidate_count"] += 1
                group["nlink_histogram"][key] = (
                    group["nlink_histogram"].get(key, 0) + 1
                )
                if item["incremental_same_inode_count"]:
                    group["incremental_same_inode_match_count"] += 1
                if item["nlink"] == 1 and item["unresolved"]:
                    group["unresolved_single_link_count"] += 1
                group["reason_codes"][reason] = (
                    group["reason_codes"].get(reason, 0) + 1
                )
        payload["nlink_histogram"] = dict(sorted(
            verified_histogram.items(), key=lambda item: int(item[0])
        ))
        payload["nlink_histogram_scope"] = (
            "verified local Cargo units only (compiler-artifact custom-build unit hash "
            "or lib rlib device+inode plus exact unit path; locked metadata source kind local)"
        )
        payload["nlink_histogram_by_unit"] = [
            dict(group, nlink_histogram=dict(sorted(
                group["nlink_histogram"].items(), key=lambda item: int(item[0])
            )), reason_codes=dict(sorted(group["reason_codes"].items())))
            for _, group in sorted(unit_groups.items())
        ]
        payload["nlink_histogram_unverified_or_nonlocal"] = dict(sorted(
            unverified_histogram.items(), key=lambda item: int(item[0])
        ))
        payload["unresolved_single_link_count"] = unresolved_single_links
        payload["incremental_same_inode_basis"] = (
            "exact (st_dev, st_ino) equality only; no filename or basename match"
        )
        payload["unresolved_reasons"] = dict(sorted(unresolved_reasons.items()))
        payload["categories_logical"] = dict(sorted(categories.items()))
        if not candidates:
            payload["zero_candidates"] = True
            payload["zero_reason"] = (
                "no modern local-unit loose .o observed under "
                "target/debug/build/<pkg>/<unit-hash>/out before kickstart"
            )
        elif all(item["nlink"] != 1 for item in candidates):
            payload["zero_reason"] = (
                "every observed modern loose .o has nlink>1, violating the "
                "product nlink=1 admission"
            )
            inode_matches = payload["incremental_same_inode_match_count"]
            if inode_matches:
                payload["zero_reason"] += f"; {inode_matches} have a verified incremental hardlink"
        elif payload["unresolved_count"]:
            payload["zero_reason"] = (
                f"{payload['unresolved_count']} modern loose .o candidate(s) "
                "remain unresolved at product-specific gates; zero removal is "
                "reported unresolved, not treated as a proven GC defect"
            )
        elif payload["resolved_reason_count"]:
            payload["zero_reason"] = (
                "every observed modern loose .o has a proven non-admission "
                "reason recorded per candidate"
            )
        payload["nlink_histogram_note"] = (
            "counts actual modern candidates by lstat nlink; nlink>1 is the "
            "direct reason the product's nlink=1 admission is not met"
        )
        payload["elapsed_ms"] = int((time.time() - started) * 1000)
    except Exception as error:  # noqa: BLE001 - diagnostic must never fail an arm
        errors.append(f"{type(error).__name__}: {error}")
        payload["diagnostic_error"] = str(error)
    payload["walk_errors"] = errors[:20]
    payload["walk_error_count"] = len(errors)
    payload["symlinks_skipped"] = symlinks[:20]
    payload["symlink_skip_count"] = len(symlinks)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    with open(args.out, "w", encoding="utf-8") as stream:
        stream.write(text)
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

IMMEDIATE_CONTROL_PY="$(cat <<'PY'
"""Immediate loose-object negative control.

The hosted_gc_modern fixture deletes a real incremental directory and then
rebuilds, which can recreate the evicted path.  This helper therefore runs
inside the narrow fixture-only wrapper immediately after the verified Ferun
stdout is captured and before the wrapper returns to the fixture test.  It
only reads the exact kept workspace/target and gc-audit.jsonl, validates the
real baseline with the existing validator, then replays one copied unknown
action.  The result is pending; the caller promotes it to a passing control
only after the entire real modern fixture has passed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import runpy
import stat
import sys
from contextlib import contextmanager

MAX_READ = 64 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def open_dir(path):
    if not path or not path.startswith("/") or path.startswith("//") or os.path.normpath(path) != path:
        raise ValueError(f"not an exact absolute directory: {path!r}")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.split("/")[1:] if path != "/" else ():
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_at(directory, name, *, allow_empty=False):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= MAX_READ:
            raise ValueError(f"{name}: not a bounded regular file")
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or (not data and not allow_empty):
            raise ValueError(f"{name}: empty or changed size while reading")
        return data, identity(info)


def read_file(path, *, allow_empty=False):
    with open_dir(os.path.dirname(path)) as directory:
        return read_at(directory, os.path.basename(path), allow_empty=allow_empty)


@contextmanager
def new_file(path):
    with open_dir(os.path.dirname(path)) as directory:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("fixture evidence directory is not private")
        fd = os.open(os.path.basename(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            yield stream


def write_new(path, data):
    with new_file(path) as stream:
        stream.write(data)
        stream.flush()
        return identity(os.fstat(stream.fileno()))


def json_bytes(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def kept_root(log):
    data, _ = read_file(log)
    roots = re.findall(r"^hosted_gc_modern: keeping fixture (.+) \(FERUN_HOSTED_TEST_KEEP=1\)$",
                       data.decode("utf-8", errors="replace"), re.MULTILINE)
    if len(roots) != 1:
        raise ValueError("expected exactly one hosted_gc_modern KEEP root")
    return roots[0]


def fixture_snapshot(mount, root, workspace, target, audit, report):
    if (not mount or not root or not report or os.path.dirname(root) != mount
            or not os.path.basename(root).startswith("ferun-hosted-gc-modern-")
            or workspace != os.path.join(root, "workspace")
            or target != os.path.join(workspace, "target")
            or audit != os.path.join(root, "gc-audit.jsonl")
            or os.path.commonpath((root, report)) == root):
        raise ValueError("not the exact kept root/workspace/target/audit and external report")
    # Keep the root open for the audit read, and open descendants relative to it.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with open_dir(mount) as mountfd:
        rootfd = os.open(os.path.basename(root), flags, dir_fd=mountfd)
        try:
            workfd = os.open("workspace", flags, dir_fd=rootfd)
            try:
                targetfd = os.open("target", flags, dir_fd=workfd)
                try:
                    identities = {key + "_identity": identity(os.fstat(fd))
                                  for key, fd in (("mount", mountfd), ("root", rootfd),
                                                  ("workspace", workfd), ("target", targetfd))}
                finally:
                    os.close(targetfd)
            finally:
                os.close(workfd)
            audit_data, identities["audit_identity"] = read_at(rootfd, "gc-audit.jsonl")
        finally:
            os.close(rootfd)
    report_data, identities["report_identity"] = read_file(report)
    rows = [json.loads(line) for line in audit_data.decode("utf-8").splitlines()]
    if not rows or any(not isinstance(row, dict) or row.get("schema") != "ferun.audit/v1"
                       or row.get("command") != "gc" or not isinstance(row.get("action"), str)
                       for row in rows):
        raise ValueError("kept audit has no rows or contains a malformed GC row")
    doc = json.loads(report_data.decode("utf-8"))
    if (not isinstance(doc, dict) or doc.get("schema") != "ferun.report/v1"
            or doc.get("command") != "gc" or doc.get("mode") != "apply"
            or doc.get("roots") != [target] or not isinstance(doc.get("config"), dict)
            or doc["config"].get("audit") != audit or doc.get("audit_path") != audit):
        raise ValueError("captured GC report does not attest the exact target and audit")
    return audit_data, report_data, rows, doc, identities


def same_objects(left, right):
    return all(isinstance(left.get(key), dict) and isinstance(right.get(key), dict)
               and all(type(left[key].get(field)) is int and left[key][field] == right[key].get(field)
                       for field in ("dev", "ino"))
               for key in ("mount_identity", "root_identity", "workspace_identity",
                           "target_identity", "audit_identity", "report_identity"))


def identity(info):
    return {
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "mode": int(info.st_mode),
        "nlink": int(info.st_nlink),
        "size": int(info.st_size),
        "mtime_ns": int(info.st_mtime_ns),
    }


def option(argv, name):
    positions = [index for index, value in enumerate(argv) if value == name]
    if len(positions) != 1 or positions[0] + 1 >= len(argv):
        return None
    return argv[positions[0] + 1]


def main(argv):
    directory = option(argv, "--directory")
    phase = option(argv, "--phase")
    arm = option(argv, "--arm")
    mode = option(argv, "--mode")
    mount = option(argv, "--mount")
    report = option(argv, "--report")
    try:
        separator = argv.index("--")
    except ValueError:
        separator = -1
    product = argv[separator + 1:] if separator >= 0 else []
    errors = []
    if not directory or not os.path.isabs(directory):
        raise ValueError("immediate control directory is missing/not absolute")
    validator = os.path.join(directory, "gc-evidence-validator.py")
    output = os.path.join(directory, "immediate-control.json")
    workspace = option(product, "--worktree")
    audit = option(product, "--audit")
    target = None
    try:
        gc_index = product.index("gc")
    except ValueError:
        gc_index = -1
    if gc_index >= 0 and gc_index + 1 < len(product):
        candidate = product[gc_index + 1]
        if isinstance(candidate, str) and not candidate.startswith("-"):
            target = candidate
    root = None
    try:
        root = kept_root(option(argv, "--keep-log") or "")
        if gc_index != 0 or os.getcwd() != workspace or report != os.path.join(directory, "fixture-gc-modern-report.json"):
            raise ValueError("unexpected fixture gc invocation, cwd, or report output")
        audit_data, report_data, rows, report_doc, identities = fixture_snapshot(
            mount, root, workspace, target, audit, report)
    except (OSError, ValueError) as error:
        payload = {
            "schema": "ferun.scenario-one.immediate-negative-control/v1",
            "ok": False,
            "pending": True,
            "fixture_complete": False,
            "control_pass": False,
            "error": str(error),
            "phase": phase,
            "arm": arm,
            "mode": mode,
            "fixture_root": root,
            "fixture_mount": mount,
            "fixture_workspace": workspace,
            "fixture_target": target,
            "fixture_audit_path": audit,
            "fixture_report_path": report,
            "baseline_validation": None,
            "negative_validation": None,
            "evidence_path": output,
        }
        write_new(output, json_bytes(payload))
        return 3
    audit_sha_before = digest(audit_data)
    report_sha_before = digest(report_data)
    replay = os.path.join(directory, "replay")
    with open_dir(directory) as fd:
        os.mkdir("replay", mode=0o700, dir_fd=fd)
    replay_hashes = {}

    def preserve(name, data):
        path = os.path.join(replay, name)
        write_new(path, data)
        replay_hashes[name] = digest(data)
        return path

    original_copy = preserve("original-audit.jsonl", audit_data)
    validate = runpy.run_path(validator)["validate"]
    baseline = validate(audit, report, target, require_nonempty_audit=True,
                        audit_data=audit_data, report_data=report_data)
    baseline_rc = 0 if baseline["ok"] else 3
    baseline_evidence = preserve("baseline-evidence.json", json_bytes(baseline))
    baseline_ok = bool(baseline.get("ok"))
    nonempty = bool(baseline.get("nonempty_audit"))
    mutation_count = int(baseline.get("mutation_count") or 0)
    proof_count = int(baseline.get("requested_proof_count") or 0)
    if baseline_rc != 0 or not baseline_ok or not nonempty or mutation_count <= 0 or proof_count <= 0:
        errors.append("real baseline did not validate as nonempty with evict-incremental proof")
    negative_evidence = None
    negative = {}
    negative_rc = None
    exact_literal_only = False
    if not errors:
        altered = dict(rows[0], action="not-a-product-action")
        altered_audit = audit_data.rstrip(b"\r\n") + b"\n" + json.dumps(altered).encode() + b"\n"
        copy_audit = preserve("unknown-action-audit.json", altered_audit)
        report_doc["config"]["audit"] = report_doc["audit_path"] = copy_audit
        altered_report = json_bytes(report_doc)
        copy_report = preserve("unknown-action-report.json", altered_report)
        negative = validate(copy_audit, copy_report, target, require_nonempty_audit=True,
                            audit_data=altered_audit, report_data=altered_report)
        negative_rc = 0 if negative["ok"] else 3
        negative_evidence = preserve("unknown-action-evidence.json", json_bytes(negative))
        literal = "unsupported GC audit action 'not-a-product-action'"
        exact_literal_only = (negative_rc == 3 and len(negative["errors"]) == 1
                              and literal in negative["errors"][0])
        if not exact_literal_only:
            errors.append("unknown replay did not yield exactly the unsupported literal")
    audit_after, report_after, _, _, identities_after = fixture_snapshot(
        mount, root, workspace, target, audit, report)
    audit_sha_after, report_sha_after = digest(audit_after), digest(report_after)
    real_evidence_unmodified = (
        audit_sha_before == audit_sha_after
        and report_sha_before == report_sha_after and same_objects(identities, identities_after)
    )
    if not real_evidence_unmodified:
        errors.append("original audit/report bytes changed during immediate validation")
    ok = not errors and exact_literal_only and real_evidence_unmodified
    payload = {
        "schema": "ferun.scenario-one.immediate-negative-control/v1",
        "ok": ok,
        "pending": True,
        "fixture_complete": False,
        "control_pass": False,
        "executed_before_fixture_rebuild": True,
        "error": "; ".join(errors) if errors else None,
        "phase": phase,
        "arm": arm,
        "mode": mode,
        "fixture_root": root,
        "fixture_mount": mount,
        "fixture_workspace": workspace,
        "fixture_target": target,
        "fixture_audit_path": audit,
        "fixture_report_path": report,
        **identities,
        "replay_sha256": replay_hashes,
        "baseline_validation": {
            "exit_code": baseline_rc,
            "ok": baseline_ok,
            "nonempty_audit": nonempty,
            "mutation_count": mutation_count,
            "requested_proof_count": proof_count,
            "errors": list(baseline.get("errors") or []),
            "evidence_path": baseline_evidence,
        },
        "altered_action": "not-a-product-action",
        "literal_name_required": True,
        "only_unsupported_action_error": exact_literal_only,
        "negative_validation": {
            "exit_code": negative_rc,
            "ok": bool(negative.get("ok")),
            "errors": list(negative.get("errors") or []),
            "evidence_path": negative_evidence,
        },
        "original_audit_copy_path": original_copy,
        "original_audit_copy_sha256": replay_hashes["original-audit.jsonl"],
        "real_audit_sha256_before": audit_sha_before,
        "real_audit_sha256_after": audit_sha_after,
        "real_report_sha256_before": report_sha_before,
        "real_report_sha256_after": report_sha_after,
        "real_evidence_unmodified": real_evidence_unmodified,
        "fabricated_product_report": False,
        "synthetic_positive_baseline": False,
        "evidence_path": output,
    }
    write_new(output, json_bytes(payload))
    return 0 if ok else 3


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--tee-report":
            with new_file(sys.argv[2]) as stream:
                while chunk := sys.stdin.buffer.read1(1 << 20):
                    stream.write(chunk)
                    sys.stdout.buffer.write(chunk)
        else:
            raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError) as error:
        print(f"fixture evidence: {error}", file=sys.stderr)
        raise SystemExit(3)
PY
)"

# Exact product-managed slim-debuginfo block and its pinned digest.  The
# installer, not this harness, writes the block; verification recomputes the
# bytes from the installed CARGO_HOME config.
INSTALL_PROFILE_SHA256_PIN="cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24"
INSTALL_PROFILE_SHA256="${SCENARIO_INSTALL_PROFILE_SHA256:-$INSTALL_PROFILE_SHA256_PIN}"
case "$INSTALL_PROFILE_SHA256" in
  *[!0-9a-f]*|'') echo "SCENARIO_INSTALL_PROFILE_SHA256 must be 64 lowercase hex" >&2; exit 2 ;;
esac
[ "${#INSTALL_PROFILE_SHA256}" -eq 64 ] ||
  { echo "SCENARIO_INSTALL_PROFILE_SHA256 must be 64 lowercase hex" >&2; exit 2; }
[ "$INSTALL_PROFILE_SHA256" = "$INSTALL_PROFILE_SHA256_PIN" ] ||
  { echo "SCENARIO_INSTALL_PROFILE_SHA256 does not match the pinned product block" >&2; exit 2; }
LAUNCHD_WAIT_SECONDS="${SCENARIO_LAUNCHD_WAIT_SECONDS:-180}"
case "$LAUNCHD_WAIT_SECONDS" in
  ''|*[!0-9]*) echo "SCENARIO_LAUNCHD_WAIT_SECONDS must be a positive integer" >&2; exit 2 ;;
esac
[ "$LAUNCHD_WAIT_SECONDS" -ge 1 ] ||
  { echo "SCENARIO_LAUNCHD_WAIT_SECONDS must be a positive integer" >&2; exit 2; }
PREFLIGHT_BUDGET_SECONDS="${SCENARIO_PREFLIGHT_BUDGET_SECONDS:-600}"
case "$PREFLIGHT_BUDGET_SECONDS" in
  ''|*[!0-9]*) echo "SCENARIO_PREFLIGHT_BUDGET_SECONDS must be a non-negative integer" >&2; exit 2 ;;
esac
PREFLIGHT_RESERVE_SECONDS="${SCENARIO_PREFLIGHT_RESERVE_SECONDS:-90}"
case "$PREFLIGHT_RESERVE_SECONDS" in
  ''|*[!0-9]*) echo "SCENARIO_PREFLIGHT_RESERVE_SECONDS must be a non-negative integer" >&2; exit 2 ;;
esac

PREFLIGHT_PROCESS_PY="$(cat <<'PY'
import os, signal, subprocess, sys, time

deadline, cap = map(int, sys.argv[1:3])
remaining = deadline - time.time()
if cap:
    remaining = min(remaining, cap)
end = time.monotonic() + remaining

def interrupted(signum, _):
    raise SystemExit(128 + signum)

for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, interrupted)

if remaining > 0:
    child = subprocess.Popen(sys.argv[3:], start_new_session=True)
    done = False
    try:
        rc = child.wait(timeout=max(0, end - time.monotonic()))
        done = True
        raise SystemExit(rc if rc >= 0 else 128 - rc)
    except subprocess.TimeoutExpired:
        pass
    finally:
        if not done:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
print("preflight command deadline reached; cleanup/upload reserve protected", file=sys.stderr)
raise SystemExit(124)
PY
)"

LAUNCHD_RUN_PY="$(cat <<'PY'
import hashlib, json, os, plistlib, re, stat, subprocess, sys, time
from pathlib import Path

LABEL_RE = re.compile(
    r"^io\.github\.ferun\.maintenance\.([0-9a-f]{32})\.(stdout|stderr)\.log$"
)
WINDOW_NS = 3600 * 1_000_000_000


def deadline(now, wait, start, budget, reserve):
    end = min(now + wait, start + budget - reserve) if budget else now + wait
    if end <= now:
        raise ValueError("whole preflight budget exhausted (cleanup/upload reserve protected)")
    return end


def real(value):
    return os.path.realpath(value) if isinstance(value, str) and os.path.isabs(value) else None


def launch_status(args, timeout):
    # Status-only: never read or retain launchctl stdout/stderr.  The exact
    # numeric exit status is the only authority here.
    completed = subprocess.run(
        ["/bin/launchctl", *args], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=timeout,
    )
    return completed.returncode


def log_snapshot(path, uid, expected):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError as error:
        raise ValueError(f"receipt-owned scheduler log is missing: {path}") from error
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError(f"owned scheduler log is not a regular file: {path}")
        if meta.st_uid != uid:
            raise ValueError(f"owned scheduler log is not owned by UID {uid}: {path}")
        if meta.st_nlink != 1:
            raise ValueError(f"owned scheduler log is not singly linked: {path}")
        if not isinstance(expected, dict):
            raise ValueError(f"receipt-owned scheduler log identity is not an object: {path}")
        if expected.get("path") != path:
            raise ValueError(f"owned scheduler log path differs from the receipt: {path}")
        for key, observed in (("device", meta.st_dev), ("inode", meta.st_ino),
                              ("mode", meta.st_mode)):
            stored = expected.get(key)
            if type(stored) is not int or stored != observed:
                raise ValueError(
                    f"owned scheduler log {key} differs from the receipt: {path}"
                )
        data = stream.read(meta.st_size)
        if len(data) != meta.st_size:
            raise ValueError(f"owned scheduler log was truncated while reading: {path}")
        return (meta.st_dev, meta.st_ino), data


FORBIDDEN_TRIGGERS = (
    "RunAtLoad", "KeepAlive", "WatchPaths", "QueueDirectories",
    "StartOnMount", "StartCalendarInterval", "MachServices", "Sockets",
    "LaunchEvents", "LaunchActions",
)


def receipt_ownership(receipt_path, definition_path, inputs_path, service,
                      stdout, stderr):
    """Verify the internal install receipt before any launchctl action.

    The receipt is the durable authority for the GUI UID, fixed argv/inputs,
    exact rendered definition bytes and the receipt-bound log identities.
    Every artifact is opened with O_NOFOLLOW and checked on the opened FD;
    nothing here trusts a ``launchctl print`` payload.
    """
    uid = os.getuid()
    try:
        receipt = json.loads(read_launchd_private_file(receipt_path))
    except (OSError, ValueError) as error:
        raise ValueError(f"install receipt unreadable or untrusted: {error}") from error
    if not isinstance(receipt, dict):
        raise ValueError("install receipt is not an object")
    if receipt.get("schema") != "ferun.install.receipt/v1":
        raise ValueError("install receipt schema is not ferun.install.receipt/v1")
    if receipt.get("pending") is not False:
        raise ValueError("install receipt is not complete (pending is not false)")
    if receipt.get("inputs") != inputs_path:
        raise ValueError("install receipt inputs differ from the installed inputs")
    ferun = receipt.get("ferun_executable")
    if not isinstance(ferun, str) or not os.path.isabs(ferun):
        raise ValueError("install receipt ferun_executable is not absolute")
    argv = receipt.get("argv")
    if (not isinstance(argv, list) or len(argv) != 4
            or not all(isinstance(item, str) for item in argv)
            or argv[0] != ferun or argv[1] != "maintain" or argv[2] != "--inputs"
            or argv[3] != inputs_path):
        raise ValueError(
            "install receipt argv is not the fixed [ferun, maintain, --inputs, inputs] contract"
        )
    scheduler = receipt.get("scheduler")
    if not isinstance(scheduler, dict):
        raise ValueError("install receipt has no scheduler record")
    files = scheduler.get("files")
    if not isinstance(files, list) or len(files) != 1:
        raise ValueError("install receipt scheduler.files is not exactly one definition")
    entry = files[0]
    if not isinstance(entry, dict):
        raise ValueError("install receipt scheduler.files[0] is not an object")
    if real(entry.get("path")) != real(definition_path):
        raise ValueError("install receipt scheduler.files[0].path differs from the installed definition")
    launchd_argv = entry.get("launchd_argv")
    if launchd_argv != argv:
        raise ValueError("install receipt launchd_argv differs from the fixed receipt argv")
    contents = entry.get("contents")
    if (not isinstance(contents, list) or not contents
            or not all(type(byte) is int and 0 <= byte <= 255 for byte in contents)):
        raise ValueError("install receipt scheduler.files[0].contents is not a byte array")
    stored_sha = entry.get("sha256")
    if not isinstance(stored_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", stored_sha):
        raise ValueError("install receipt scheduler.files[0].sha256 is not a hex digest")
    definition_bytes = bytes(contents)
    if hashlib.sha256(definition_bytes).hexdigest() != stored_sha:
        raise ValueError("install receipt scheduler.files[0].contents do not hash to sha256")
    evidence = entry.get("launchd_evidence")
    if not isinstance(evidence, dict):
        raise ValueError("install receipt scheduler.files[0].launchd_evidence is absent")
    for key, expected in (
        ("service_target", service),
        ("stdout_path", stdout),
        ("stderr_path", stderr),
    ):
        if evidence.get(key) != expected:
            raise ValueError(f"install receipt launchd_evidence.{key} differs from the owned {key}")
    match = re.fullmatch(r"gui/([0-9]+)/(.+)", service)
    if not match:
        raise ValueError(f"service target is not gui/<uid>/<label>: {service!r}")
    if match.group(1) != str(uid):
        raise ValueError(f"service target is not the exact GUI UID {uid}: {service!r}")
    label = match.group(2)
    nonces = []
    for path, kind in ((stdout, "stdout"), (stderr, "stderr")):
        match = LABEL_RE.fullmatch(os.path.basename(path))
        if not match:
            raise ValueError(f"{kind} path is not a receipt-owned log: {path!r}")
        nonces.append(match.group(1))
    if nonces[0] != nonces[1]:
        raise ValueError("receipt-owned stdout/stderr nonces differ")
    if f"io.github.ferun.maintenance.{nonces[0]}" != label:
        raise ValueError("receipt-owned log nonce differs from the service label")
    if entry.get("launchd_nonce") != nonces[0]:
        raise ValueError("install receipt launchd_nonce differs from the owned log nonce")
    stdout_log = evidence.get("stdout_log")
    stderr_log = evidence.get("stderr_log")
    for log, path, kind in ((stdout_log, stdout, "stdout"), (stderr_log, stderr, "stderr")):
        if not isinstance(log, dict) or log.get("path") != path:
            raise ValueError(f"install receipt launchd_evidence.{kind}_log differs from the owned log")
        for key in ("device", "inode", "mode"):
            if type(log.get(key)) is not int:
                raise ValueError(f"install receipt launchd_evidence.{kind}_log.{key} is not an integer")
    # Open the exact definition with no-follow and compare the opened bytes.
    try:
        fd = os.open(definition_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError(f"installed definition is unreadable: {error}")
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError(f"installed definition is not a regular file: {definition_path}")
        if meta.st_uid != uid:
            raise ValueError(f"installed definition is not owned by UID {uid}: {definition_path}")
        if meta.st_nlink != 1:
            raise ValueError(f"installed definition is not singly linked: {definition_path}")
        if meta.st_size > 1048576 or meta.st_size != len(definition_bytes):
            raise ValueError("installed definition size differs from the receipt contents")
        opened = stream.read(meta.st_size)
        if len(opened) != meta.st_size:
            raise ValueError("installed definition was truncated while reading")
    if opened != definition_bytes:
        raise ValueError("installed definition bytes differ from the receipt contents")
    digest = hashlib.sha256(opened).hexdigest()
    if digest != stored_sha:
        raise ValueError("installed definition digest differs from the receipt sha256")
    try:
        document = plistlib.loads(opened)
    except (plistlib.InvalidFileException, ValueError) as error:
        raise ValueError(f"installed definition is not a readable plist: {error}")
    if not isinstance(document, dict):
        raise ValueError("installed definition plist is not a dictionary")
    if document.get("Label") != label:
        raise ValueError("installed definition Label differs from the receipt-owned label")
    if document.get("ProgramArguments") != launchd_argv:
        raise ValueError("installed definition ProgramArguments differ from the receipt argv")
    if document.get("StandardOutPath") != stdout:
        raise ValueError("installed definition StandardOutPath differs from the receipt log")
    if document.get("StandardErrorPath") != stderr:
        raise ValueError("installed definition StandardErrorPath differs from the receipt log")
    if document.get("StartInterval") != 3600:
        raise ValueError("installed definition is not the exact hourly StartInterval=3600 job")
    for key in FORBIDDEN_TRIGGERS:
        if key in document:
            raise ValueError(f"installed definition has an extra automatic trigger: {key}")
    # Independent exact identity for both logs on freshly opened FDs.
    for path, log in ((stdout, stdout_log), (stderr, stderr_log)):
        log_snapshot(path, uid, log)
    return {
        "uid": uid,
        "label": label,
        "nonce": nonces[0],
        "definition_sha256": digest,
        "stdout_log": stdout_log,
        "stderr_log": stderr_log,
        "state_dir": verify_state_dir(stdout, uid),
    }


def verify_state_dir(stdout, uid):
    """Return the canonical Ferun state dir that owns an owned scheduler log.

    The scheduler log path is receipt-bound and lives directly inside the
    private state directory; its real parent is the verified Support directory.
    """
    parent = os.path.dirname(stdout)
    resolved = os.path.realpath(parent)
    try:
        meta = os.stat(resolved)
    except OSError as error:
        raise ValueError(f"verified Ferun state dir is unreadable: {error}") from error
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError(f"verified Ferun state dir is not a directory: {resolved}")
    if meta.st_uid != uid:
        raise ValueError(f"verified Ferun state dir is not owned by UID {uid}")
    if meta.st_mode & 0o077 != 0:
        raise ValueError(f"verified Ferun state dir is not owner-only: {resolved}")
    return resolved


def exclusive_anchor(value):
    text = str(value)
    if not re.fullmatch(r"[0-9]+", text):
        raise ValueError("exclusive kickstart window anchor is unknown")
    anchor = int(text)
    if anchor <= 0:
        raise ValueError("exclusive kickstart window anchor is unknown")
    return anchor


def exclusive_window(anchor, where):
    elapsed = time.monotonic_ns() - anchor
    if elapsed < 0 or elapsed >= WINDOW_NS:
        raise ValueError(
            f"exclusive kickstart window is unknown or not strictly <3600s at {where}; "
            "an automatic hourly run may have fired"
        )
    return elapsed


def validate_envelope(fresh, worktree, target, audit, sidecar, directory=None,
                      state_dir=None):
    """Return the one complete successful envelope, or None while partial.

    The default product path emits one compact summary line and publishes the
    complete `ferun.maintenance/v1` report under the private report directory.
    Older baseline binaries emit the complete envelope directly. Both shapes
    are accepted; the caller always receives the exact full envelope bytes.

    `directory` is the raw-artifact logs dir (used only for legacy relative
    names); `state_dir` is the verified receipt's actual Support directory that
    owns `maintenance-reports/`.
    """
    text = fresh.decode("utf-8", "strict")
    stripped = text.strip()
    if not stripped:
        return None
    decoder = json.JSONDecoder()
    try:
        document, end = decoder.raw_decode(stripped)
    except json.JSONDecodeError:
        if stripped.endswith("}"):
            raise ValueError("fresh maintenance stdout is not one complete JSON envelope")
        return None
    if stripped[end:].strip():
        raise ValueError("fresh maintenance stdout appended more than one envelope")
    if not isinstance(document, dict):
        raise ValueError("fresh maintenance stdout is not a JSON object")
    summary = None
    if document.get("schema") == "ferun.maintenance.summary/v1":
        if len(fresh) > 1024:
            raise ValueError("maintenance summary exceeds the 1024-byte budget")
        if document.get("status") not in ("ok", "refused"):
            raise ValueError("maintenance summary status is not ok/refused")
        report = document.get("report")
        if not isinstance(report, str) or not report:
            raise ValueError("maintenance summary has no report path")
        if state_dir is None:
            raise ValueError("maintenance summary report needs its verified state directory")
        report_path = None
        for base in (state_dir,):
            allowed = os.path.join(base, "maintenance-reports")
            if document.get("report_relative") is True:
                if os.path.basename(report) != report:
                    raise ValueError("relative maintenance summary report escapes its directory")
                candidate = os.path.join(allowed, report)
            else:
                if not os.path.isabs(report):
                    raise ValueError("maintenance summary report path is not absolute")
                candidate = report
            if (os.path.dirname(os.path.realpath(candidate))
                    != os.path.realpath(allowed)):
                continue
            report_path = candidate
            break
        if report_path is None:
            raise ValueError(
                "maintenance summary report is outside the verified report directory"
            )
        if os.path.islink(report_path) or not os.path.isfile(report_path):
            raise ValueError("maintenance summary report is not a regular file")
        with open(report_path, "rb") as stream:
            envelope = stream.read()
        summary = document
        text = envelope.decode("utf-8", "strict")
        stripped = text.strip()
        if not stripped:
            raise ValueError("maintenance summary report is empty")
        try:
            document, end = decoder.raw_decode(stripped)
        except json.JSONDecodeError:
            raise ValueError("maintenance summary report is not one complete JSON envelope")
        if stripped[end:].strip():
            raise ValueError("maintenance summary report appended more than one envelope")
        if not isinstance(document, dict):
            raise ValueError("maintenance summary report is not a JSON object")
    else:
        envelope = fresh
    if document.get("schema") != "ferun.maintenance/v1":
        raise ValueError("fresh maintenance envelope schema is not ferun.maintenance/v1")
    targets = document.get("targets")
    if not isinstance(targets, list) or len(targets) != 1 or not isinstance(targets[0], dict):
        raise ValueError("fresh maintenance envelope is not exactly one target")
    target_row = targets[0]
    if (real(target_row.get("worktree")) != real(worktree)
            or real(target_row.get("target")) != real(target)):
        raise ValueError("fresh maintenance envelope worktree/target does not match this invocation")
    gc = target_row.get("gc")
    dedupe = target_row.get("dedupe")
    for report, command, status, complete in (
        (gc, "gc", "applied", True),
        (dedupe, "dedupe", "refused", False),
    ):
        if (not isinstance(report, dict) or report.get("schema") != "ferun.report/v1"
                or report.get("schema_version") != 1 or report.get("command") != command
                or report.get("mode") != "apply" or report.get("status") != status
                or report.get("complete") is not complete
                or report.get("roots") != [real(target)]):
            raise ValueError(
                f"fresh maintenance envelope {command} is not the expected {status} report"
            )
    if (real(gc.get("audit_path")) != real(audit)
            or not os.path.isfile(audit) or os.path.islink(audit)):
        raise ValueError("fresh maintenance GC report does not match an actual audit")
    outcomes = target_row.get("outcomes")
    if not isinstance(outcomes, list) or len(outcomes) != 2 or not isinstance(outcomes[1], dict):
        raise ValueError("fresh maintenance envelope lacks the two pinned outcomes")
    refused = outcomes[1]
    if (real(refused.get("evidence_path")) != real(sidecar)
            or not os.path.isfile(sidecar) or os.path.islink(sidecar)
            or refused.get("refusal") != dedupe.get("refusal")):
        raise ValueError("fresh maintenance dedupe report does not match the proof sidecar")
    expected_refused = any(
        isinstance(outcome, dict)
        and outcome.get("outcome") in ("refused", "refused-no-change")
        for outcome in outcomes
    )
    if summary is not None:
        expected_status = "refused" if expected_refused else "ok"
        if summary.get("status") != expected_status:
            raise ValueError("maintenance summary status does not match its report")
    expected = {
        "schema": "ferun.maintenance.evidence/v1", "schema_version": 1,
        "kind": "refused-no-change", "operation": "dedupe",
        "worktree": target_row["worktree"], "target": target_row["target"],
        "refusal": refused.get("refusal"), "zero_change": refused.get("zero_change"),
    }
    with open(sidecar, encoding="utf-8") as stream:
        row = stream.readline()
        if not row.endswith("\n") or stream.read(1) or json.loads(row) != expected:
            raise ValueError("fresh maintenance proof sidecar is not exactly one matching refusal row")
    return {
        "envelope_sha256": hashlib.sha256(envelope).hexdigest(),
        "envelope_bytes": envelope,
        "summary": summary,
        "summary_bytes": len(fresh) if summary is not None else 0,
        "envelope_worktree": target_row["worktree"],
        "envelope_target": target_row["target"],
        "envelope_audit": gc.get("audit_path"),
        "sidecar": sidecar,
    }


def run(service, index, directory, stdout, stderr, wait, start, budget, reserve,
        receipt_path, definition_path, inputs_path, audit_path, sidecar_path,
        worktree, target, anchor_ns):
    directory = Path(directory)
    owned = receipt_ownership(
        receipt_path, definition_path, inputs_path, service, stdout, stderr
    )
    if os.path.lexists(audit_path) or os.path.lexists(sidecar_path):
        raise ValueError("maintenance audit or proof sidecar already exists before the run")
    anchor = exclusive_anchor(anchor_ns)
    now = time.time()
    end = deadline(now, wait, start, budget, reserve)
    monotonic_end = time.monotonic() + (end - now)

    def remaining(where):
        left = min(end - time.time(), monotonic_end - time.monotonic())
        elapsed = exclusive_window(anchor, where)
        if left <= 0:
            raise ValueError("launchd deadline reached without one verified maintenance envelope")
        return min(left, (WINDOW_NS - elapsed) / 1e9)

    uid = owned["uid"]
    domain = f"gui/{uid}"
    proof = None
    data = b""
    domain_rc = target_rc = kickstart_rc = None
    try:
        domain_rc = launch_status(["print", domain], remaining("before GUI domain probe"))
        if domain_rc != 0:
            raise ValueError(
                f"GUI domain {domain} is not present (launchctl print exited {domain_rc})"
            )
        target_rc = launch_status(["print", service], remaining("before exact target probe"))
        if target_rc != 0:
            raise ValueError(
                f"receipt-owned service {service} is not present "
                f"(launchctl print exited {target_rc})"
            )
        # Exactly one receipt-owned kickstart; no direct maintain, no fallback.
        identity, prefix = log_snapshot(stdout, uid, owned["stdout_log"])
        log_snapshot(stderr, uid, owned["stderr_log"])
        window_before = exclusive_window(anchor, "before kickstart")
        kickstart_rc = launch_status(["kickstart", service], remaining("before kickstart"))
        if kickstart_rc != 0:
            raise ValueError(f"launchctl kickstart exited {kickstart_rc}")
        while True:
            remaining("awaiting completion")
            after_identity, data = log_snapshot(stdout, uid, owned["stdout_log"])
            if after_identity != identity:
                raise ValueError("owned launchd stdout rotated (device/inode changed)")
            if not data.startswith(prefix):
                raise ValueError("owned launchd stdout was truncated or rewritten")
            fresh = data[len(prefix):]
            proof = validate_envelope(
                fresh, worktree, target, audit_path, sidecar_path, directory,
                state_dir=owned["state_dir"],
            )
            if proof is not None:
                break
            time.sleep(min(1, remaining("awaiting completion")))
    finally:
        # Capture the receipt stderr log even when the run proof fails.
        (directory / f"maintenance-{index}.stderr").write_bytes(
            log_snapshot(stderr, uid, owned["stderr_log"])[1]
        )
    remaining("final measured observation")
    (directory / f"maintenance-{index}.appended.json").write_bytes(proof["envelope_bytes"])
    if proof["summary"] is not None:
        (directory / f"maintenance-{index}.summary.json").write_bytes(fresh)
    window_final = exclusive_window(anchor, "final measured observation")
    result = {
        "schema": "ferun.scenario-one.launchd-status-proof/v1",
        "service_target": service,
        "domain": domain,
        "receipt_uid": owned["uid"],
        "receipt_label": owned["label"],
        "receipt_nonce": owned["nonce"],
        "definition_sha256": owned["definition_sha256"],
        "domain_print_exit_code": domain_rc,
        "target_print_exit_code": target_rc,
        "kickstart_exit_code": kickstart_rc,
        "kickstart_count": 1,
        "log_dev": identity[0],
        "log_ino": identity[1],
        "stdout_bytes_before": len(prefix),
        "stdout_bytes_after": len(data),
        "fresh_bytes": len(data) - len(prefix),
        "summary_bytes": proof["summary_bytes"],
        "envelope_sha256": proof["envelope_sha256"],
        "envelope_worktree": proof["envelope_worktree"],
        "envelope_target": proof["envelope_target"],
        "envelope_audit": proof["envelope_audit"],
        "proof_sidecar_present": True,
        "direct_maintain_invocation": False,
        "kickstart_window_anchor_ns": anchor,
        "kickstart_window_elapsed_before_ns": window_before,
        "kickstart_window_elapsed_final_ns": window_final,
        "kickstart_window_limit_ns": WINDOW_NS,
    }
    print(json.dumps(result, sort_keys=True))


try:
    mode, service, *args = sys.argv[1:]
    if mode != "run":
        raise ValueError(f"unknown launchd helper mode: {mode!r}")
    (index, directory, stdout, stderr, wait, start, budget, reserve,
     receipt_path, definition_path, inputs_path, audit_path, sidecar_path,
     worktree, target, anchor_ns) = args
    run(service, index, directory, stdout, stderr,
        int(wait), int(start), int(budget), int(reserve),
        receipt_path, definition_path, inputs_path, audit_path, sidecar_path,
        worktree, target, anchor_ns)
except (OSError, ValueError, subprocess.TimeoutExpired) as error:
    raise SystemExit(str(error))
PY
)"

# Inert, preflight-safe parser for the product install report.  It reads only
# the supplied JSON plus the already-installed config/hook bytes; it never
# calls launchctl, ferun, or a scheduler.
INSTALL_REPORT_PY="$(cat <<'PY'
import hashlib
import json
import os
import re
import sys

SCHEMA = "ferun.install/v1"
MANAGED_BLOCK = (
    b"# >>> ferun-managed slim-debuginfo v1 begin >>>\n"
    b"[profile.dev]\n"
    b"debug = \"line-tables-only\"\n"
    b"\n"
    b"[profile.dev.package.\"*\"]\n"
    b"debug = false\n"
    b"# <<< ferun-managed slim-debuginfo v1 end <<<\n"
)
LABEL_RE = re.compile(
    r"^io\.github\.ferun\.maintenance\.([0-9a-f]{32})\.(stdout|stderr)\.log$"
)


def options(argv):
    values = {}
    index = 0
    while index < len(argv):
        key = argv[index]
        if not key.startswith("--") or index + 1 >= len(argv):
            raise SystemExit(f"invalid argument: {key}")
        values[key[2:]] = argv[index + 1]
        index += 2
    required = (
        "report", "pin", "ferun", "hook-root", "inputs", "cargo",
        "cargo-home", "home", "state-dir", "mode", "inputs-worktree",
        "inputs-target", "inputs-audit",
    )
    for key in required:
        if key not in values:
            raise SystemExit(f"missing --{key}")
    return values


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv):
    values = options(argv)
    errors = []
    payload = {
        "schema": "ferun.scenario-one.install-contract/v1",
        "ok": False,
        "errors": errors,
    }
    try:
        with open(values["report"], encoding="utf-8") as stream:
            report = json.load(stream)
    except Exception as err:
        errors.append(f"install report unreadable: {err}")
        report = {}
    if not isinstance(report, dict):
        errors.append("install report is not an object")
        report = {}

    def absolute(key, value):
        if not isinstance(value, str) or not os.path.isabs(value):
            errors.append(f"{key} is not an absolute path: {value!r}")
            return None
        return value

    pin = values["pin"]
    ferun = absolute("ferun", values["ferun"])
    hook_root = absolute("hook-root", values["hook-root"])
    inputs = absolute("inputs", values["inputs"])
    cargo = absolute("cargo", values["cargo"])
    cargo_home = absolute("cargo-home", values["cargo-home"])
    home = absolute("home", values["home"])
    state_dir = absolute("state-dir", values["state-dir"])
    mode = values["mode"]
    if mode not in ("basic", "members"):
        errors.append(f"mode must be basic or members, got {mode!r}")

    if report.get("schema") != SCHEMA:
        errors.append(f"schema {report.get('schema')!r} != {SCHEMA!r}")
    if report.get("action") != "install":
        errors.append(f"action {report.get('action')!r} != 'install'")
    argv_contract = report.get("argv")
    if (not isinstance(argv_contract, list) or len(argv_contract) != 4
            or argv_contract[1:] != ["maintain", "--inputs", inputs]
            or argv_contract[0] != ferun):
        errors.append(
            "argv is not the fixed [ferun, maintain, --inputs, inputs] contract: "
            f"{argv_contract!r}"
        )
    if report.get("inputs") != inputs:
        errors.append(f"report inputs {report.get('inputs')!r} != {inputs!r}")
    if report.get("maintenance_apply_supported") is not True:
        errors.append("maintenance_apply_supported is not true on this host")

    hook = report.get("hook") if isinstance(report.get("hook"), dict) else {}
    expected_hook = os.path.join(hook_root, "post-checkout")
    hook_path = absolute("hook.hook_path", hook.get("hook_path"))
    if hook_path != expected_hook:
        errors.append(f"hook_path {hook_path!r} != {expected_hook!r}")
    if hook.get("hooks_dir") != hook_root:
        errors.append(f"hooks_dir {hook.get('hooks_dir')!r} != {hook_root!r}")
    if hook.get("set_global_hooks_path") is not True:
        errors.append("the install did not set the isolated global core.hooksPath")
    observed_reuse_flag = None
    if hook_path and os.path.isfile(hook_path):
        observed = sha256(hook_path)
        if observed != hook.get("sha256"):
            errors.append(
                f"hook sha256 {observed} != reported {hook.get('sha256')!r}"
            )
        try:
            text = open(hook_path, encoding="utf-8").read()
        except Exception as err:
            errors.append(f"hook unreadable: {err}")
            text = ""
        reuse_match = re.search(
            r"^local_reuse_flag='([^']*)'$", text, re.MULTILINE
        )
        observed_reuse_flag = reuse_match.group(1) if reuse_match else None
        allowed_reuse_flags = (
            ("--no-local-reuse", "")
            if mode == "basic"
            else ("--reuse-members",)
        )
        if observed_reuse_flag not in allowed_reuse_flags:
            errors.append(
                f"hook local_reuse_flag {observed_reuse_flag!r} is not one of "
                f"{allowed_reuse_flags!r} for mode {mode!r}; an omitted flag "
                "means cold, never member reuse"
            )
        for marker in (
            f"ferun_executable='{ferun}'",
            f"maintenance_inputs='{inputs}'",
            f"pinned_cargo='{cargo}'",
        ):
            if marker not in text:
                errors.append(f"hook is missing {marker!r}")
    else:
        errors.append(f"owned hook is absent: {hook_path!r}")

    profile = report.get("profile") if isinstance(report.get("profile"), dict) else {}
    profile_path = os.path.join(cargo_home, "config.toml")
    if profile.get("path") != profile_path:
        errors.append(f"profile.path {profile.get('path')!r} != {profile_path!r}")
    if profile.get("sha256") != pin:
        errors.append(
            f"profile pin {profile.get('sha256')!r} != {pin!r}"
        )
    if profile.get("installed") is not True:
        errors.append("profile.installed is not true")
    if os.path.isfile(profile_path):
        actual = open(profile_path, "rb").read()
        if actual != MANAGED_BLOCK:
            errors.append(
                "installed CARGO_HOME config is not exactly the managed block"
            )
        if hashlib.sha256(MANAGED_BLOCK).hexdigest() != pin:
            errors.append("the harness's managed block does not hash to the pin")
    else:
        errors.append(f"installed config is absent: {profile_path!r}")

    inputs_doc = {}
    try:
        with open(inputs, encoding="utf-8") as stream:
            inputs_doc = json.load(stream)
    except Exception as err:
        errors.append(f"inputs manifest unreadable: {err}")
    if inputs_doc.get("schema") != "ferun.maintenance.inputs/v1":
        errors.append("inputs schema is not ferun.maintenance.inputs/v1")
    targets = inputs_doc.get("targets")
    if not isinstance(targets, list) or len(targets) != 1:
        errors.append("inputs must name exactly one donor tuple at install")
    else:
        target = targets[0] if isinstance(targets[0], dict) else {}
        for key, expected in (
            ("worktree", values["inputs-worktree"]),
            ("target", values["inputs-target"]),
            ("cargo", values["cargo"]),
            ("audit", values["inputs-audit"]),
        ):
            if target.get(key) != expected:
                errors.append(
                    f"inputs.{key} {target.get(key)!r} != {expected!r}"
                )

    scheduler = (
        report.get("scheduler")
        if isinstance(report.get("scheduler"), dict) else {}
    )
    if scheduler.get("platform") != "launchd":
        errors.append(f"scheduler.platform {scheduler.get('platform')!r} != 'launchd'")
    if scheduler.get("registered") is not True:
        errors.append("scheduler.registered is not true")
    stdout_path = absolute("scheduler.stdout_path", scheduler.get("stdout_path"))
    stderr_path = absolute("scheduler.stderr_path", scheduler.get("stderr_path"))
    service_target = scheduler.get("service_target")
    label = None
    uid = None
    if stdout_path:
        match = LABEL_RE.match(os.path.basename(stdout_path))
        if not match:
            errors.append(f"stdout_path is not a receipt-owned log: {stdout_path!r}")
        else:
            label = f"io.github.ferun.maintenance.{match.group(1)}"
            if match.group(2) != "stdout":
                errors.append("scheduler stdout_path is not the stdout artifact")
    if stderr_path:
        match = LABEL_RE.match(os.path.basename(stderr_path))
        if not match:
            errors.append(f"stderr_path is not a receipt-owned log: {stderr_path!r}")
        elif label and f"io.github.ferun.maintenance.{match.group(1)}" != label:
            errors.append("stdout/stderr nonces differ")
    if stdout_path and state_dir and os.path.dirname(stdout_path) != state_dir:
        errors.append("stdout_path is not anchored in the receipt state directory")
    if stderr_path and state_dir and os.path.dirname(stderr_path) != state_dir:
        errors.append("stderr_path is not anchored in the receipt state directory")
    if stdout_path and stderr_path and stdout_path == stderr_path:
        errors.append("stdout_path and stderr_path are identical")
    if isinstance(service_target, str):
        match = re.match(r"^gui/([0-9]+)/(.+)$", service_target)
        if not match:
            errors.append(f"service_target is not gui/<uid>/<label>: {service_target!r}")
        else:
            uid = match.group(1)
            if label and match.group(2) != label:
                errors.append("service_target label differs from the log label")
    else:
        errors.append("service_target is absent from the receipt JSON")
    files = scheduler.get("files")
    if not isinstance(files, list) or len(files) != 1:
        errors.append("scheduler.files must contain exactly one owned definition")
    else:
        definition = files[0]
        expected_dir = os.path.join(home or "", "Library", "LaunchAgents")
        if not isinstance(definition, str) or not definition.startswith(expected_dir + os.sep):
            errors.append(f"scheduler definition is not under {expected_dir!r}")
        if isinstance(definition, str) and os.path.basename(definition) != (
            "io.github.ferun.maintenance.plist"
        ):
            errors.append("scheduler definition has the wrong fixed name")
    receipt = absolute("receipt", report.get("receipt"))
    if receipt and state_dir and os.path.dirname(receipt) != state_dir:
        errors.append("receipt is not under the state directory")

    # The receipt is the durable authority for the launchd definition.  The
    # public report must not be believed if the receipt disagrees.
    receipt_doc = {}
    try:
        with open(receipt, encoding="utf-8") as stream:
            receipt_doc = json.load(stream)
    except Exception as err:
        errors.append(f"install receipt unreadable: {err}")
    if isinstance(receipt_doc, dict):
        if receipt_doc.get("schema") != "ferun.install.receipt/v1":
            errors.append("receipt schema is not ferun.install.receipt/v1")
        if receipt_doc.get("pending") is not False:
            errors.append("receipt is not complete (pending is not false)")
        if receipt_doc.get("argv") != argv_contract:
            errors.append("receipt argv differs from the public report argv")
        if receipt_doc.get("inputs") != inputs:
            errors.append("receipt inputs differ from the installed inputs")
        if receipt_doc.get("ferun_executable") != ferun:
            errors.append("receipt ferun_executable differs")
        if receipt_doc.get("cargo") != cargo:
            errors.append("receipt cargo differs")
        if bool(receipt_doc.get("no_local_reuse")) != (mode == "basic"):
            errors.append("receipt no_local_reuse differs from the arm mode")
        receipt_hook = receipt_doc.get("hook")
        if not isinstance(receipt_hook, dict):
            errors.append("receipt has no hook record")
        else:
            contents = receipt_hook.get("contents")
            if (not isinstance(contents, list)
                    or not all(type(byte) is int and 0 <= byte <= 255
                               for byte in contents)):
                errors.append("receipt hook contents is not a byte array")
            elif hashlib.sha256(bytes(contents)).hexdigest() != receipt_hook.get("sha256"):
                errors.append("receipt hook contents do not hash to its stored sha256")
        receipt_profile = receipt_doc.get("profile")
        if not isinstance(receipt_profile, dict):
            errors.append("receipt has no profile record")
        else:
            if receipt_profile.get("inserted_sha256") != pin:
                errors.append("receipt profile inserted_sha256 differs from the pin")
            inserted = receipt_profile.get("inserted")
            if (not isinstance(inserted, list)
                    or not all(type(byte) is int and 0 <= byte <= 255
                               for byte in inserted)):
                errors.append("receipt profile inserted is not a byte array")
            elif bytes(inserted) != MANAGED_BLOCK:
                errors.append("receipt profile inserted bytes are not the managed block")
        receipt_scheduler = receipt_doc.get("scheduler")
        if not isinstance(receipt_scheduler, dict):
            errors.append("receipt has no scheduler record")
        else:
            receipt_files = receipt_scheduler.get("files")
            if not isinstance(receipt_files, list) or len(receipt_files) != 1:
                errors.append("receipt scheduler.files is not exactly one definition")
            else:
                evidence = receipt_files[0].get("launchd_evidence")
                if not isinstance(evidence, dict):
                    errors.append("receipt scheduler.files[0].launchd_evidence is absent")
                else:
                    for key in ("service_target", "stdout_path", "stderr_path"):
                        if evidence.get(key) != scheduler.get(key):
                            errors.append(
                                f"receipt launchd_evidence.{key} "
                                f"{evidence.get(key)!r} != report {scheduler.get(key)!r}"
                            )

    payload.update({
        "ok": not errors,
        "service_target": service_target,
        "receipt_label": label,
        "uid": uid,
        "stdout_path": stdout_path,
        "stderr_path": stderr_path,
        "hook_path": hook_path,
        "hook_sha256": hook.get("sha256"),
        "install_reuse_flag": observed_reuse_flag,
        "member_reuse_enabled": observed_reuse_flag == "--reuse-members",
        "member_reuse_source": (
            "installed hook local_reuse_flag (never inferred from omission)"
        ),
        "profile_path": profile_path,
        "profile_sha256": profile.get("sha256"),
        "receipt": receipt,
        "state_dir": state_dir,
        "argv": argv_contract,
    })
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if values.get("out"):
        with open(values["out"], "w", encoding="utf-8") as stream:
            stream.write(text)
    sys.stdout.write(text)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 3
    return 0
if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

# Inert parser for the exact post-Git hook seed evidence line.  It reconciles
# the Git boundary with the hook's own df observations and refuses a silent
# best-effort failure (missing line, nonzero seed, wrong recipient/donor).
HOOK_EVIDENCE_PY="$(cat <<'PY'
import hashlib
import json
import os
import stat as stat_module
import sys

PREFIX = "FERUN_HOOK_SEED_EVIDENCE "
SCHEMA = "ferun.hook.seed-evidence/v1"
SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"


def real(path):
    return os.path.realpath(path) if isinstance(path, str) and path else None


def options(argv):
    values = {}
    index = 0
    while index < len(argv):
        key = argv[index]
        if not key.startswith("--") or index + 1 >= len(argv):
            raise SystemExit(f"invalid argument: {key}")
        values[key[2:]] = argv[index + 1]
        index += 2
    for key in (
        "stderr", "recipient", "donor", "before-git", "after-git",
        "mode", "index", "profile-pin", "cargo-home",
    ):
        if key not in values:
            raise SystemExit(f"missing --{key}")
    return values


def regular_bytes(path):
    try:
        info = os.lstat(path)
    except OSError as error:
        return None, f"{path}: {error}"
    if not stat_module.S_ISREG(info.st_mode):
        return None, f"{path}: not a regular file"
    with open(path, "rb") as stream:
        return stream.read(), None


def validate_df_evidence(evidence, name, scalar, errors):
    value = evidence.get(name)
    if not isinstance(value, dict):
        errors.append(f"{name} is not a df evidence object")
        return None
    samples = value.get("samples_used_kib")
    used = value.get("used_kib")
    read_count = value.get("read_count")
    drift = value.get("drift_kib")
    if (not isinstance(samples, list) or len(samples) < 2
            or any(type(item) is not int or item < 0 for item in samples)):
        errors.append(
            f"{name}.samples_used_kib is not at least two non-negative integers"
        )
        samples = []
    if type(used) is not int or used < 0:
        errors.append(f"{name}.used_kib is not a non-negative integer")
        used = None
    if type(read_count) is not int or read_count < 2:
        errors.append(f"{name}.read_count is not an integer >= 2")
        read_count = None
    if type(drift) is not int or drift < 0:
        errors.append(f"{name}.drift_kib is not a non-negative integer")
        drift = None
    if samples and used is not None and samples[-1] != used:
        errors.append(f"{name}.used_kib does not equal the final df sample")
    if len(samples) >= 2 and samples[-1] != samples[-2]:
        errors.append(
            f"{name}.samples_used_kib does not end with consecutive equal readings"
        )
    if samples and drift is not None and drift != max(samples) - min(samples):
        errors.append(f"{name}.drift_kib is not the exact peak-to-peak drift")
    if samples and read_count is not None and read_count < len(samples):
        errors.append(f"{name}.read_count is smaller than the retained samples")
    if used is not None and type(scalar) is int and used != scalar:
        errors.append(
            f"{name}.used_kib {used} != hook scalar {scalar}"
        )
    return value


def main(argv):
    values = options(argv)
    errors = []
    evidence = None
    diagnostics = []
    try:
        with open(values["stderr"], encoding="utf-8", errors="replace") as stream:
            all_lines = list(stream)
        lines = [line for line in all_lines if line.startswith(PREFIX)]
        diagnostics = [
            line.strip() for line in all_lines
            if line.startswith(PREFIX.strip() + "_DIAGNOSTIC ")
        ]
    except OSError as error:
        lines = []
        errors.append(f"hook stderr unreadable: {error}")
    if len(lines) != 1:
        errors.append(
            f"expected exactly one {PREFIX.strip()} line, found {len(lines)}"
        )
        for diagnostic in diagnostics[:4]:
            errors.append(f"hook diagnostic: {diagnostic}")
    if lines:
        try:
            evidence = json.loads(lines[0][len(PREFIX):])
        except Exception as error:
            errors.append(f"hook evidence is not JSON: {error}")
    if not isinstance(evidence, dict):
        evidence = {}

    recipient = os.path.realpath(values["recipient"])
    donor = os.path.realpath(values["donor"])
    target = os.path.join(recipient, "target")
    donor_target = os.path.join(donor, "target")
    before_git = int(values["before-git"])
    after_git = int(values["after-git"])
    mode = values["mode"]
    install_reuse_flag = values.get("install-reuse-flag")
    if install_reuse_flag is not None:
        if install_reuse_flag not in (
            "--reuse-members", "--no-local-reuse", ""
        ):
            errors.append(
                f"install reuse flag {install_reuse_flag!r} is not a known "
                "install hook flag"
            )
        flag_mode = (
            "members" if install_reuse_flag == "--reuse-members" else "basic"
        )
        if flag_mode != mode:
            errors.append(
                f"install hook flag {install_reuse_flag!r} describes "
                f"{flag_mode!r} while the caller expected {mode!r}; omission "
                "is cold and never means member reuse"
            )
    index = int(values["index"])
    profile_pin = values["profile-pin"]
    expected_cargo_home = values["cargo-home"]
    if not os.path.isabs(expected_cargo_home):
        raise SystemExit("--cargo-home must be an absolute path")
    expected_cargo_home = os.path.realpath(expected_cargo_home)

    if evidence.get("schema") != SCHEMA:
        errors.append(f"schema {evidence.get('schema')!r} != {SCHEMA!r}")
    reported_cargo_home = evidence.get("effective_cargo_home")
    if not isinstance(reported_cargo_home, str):
        errors.append("effective_cargo_home is absent or not a string")
    elif reported_cargo_home != expected_cargo_home:
        errors.append(
            f"effective_cargo_home {reported_cargo_home!r} "
            f"!= canonical measured CARGO_HOME {expected_cargo_home!r}"
        )
    elif os.path.realpath(reported_cargo_home) != reported_cargo_home:
        errors.append(
            f"effective_cargo_home {reported_cargo_home!r} is not canonical"
        )
    reported_worktree = evidence.get("worktree")
    reported_donor = evidence.get("donor")
    if not isinstance(reported_worktree, str) or (
        os.path.realpath(reported_worktree) != recipient
    ):
        errors.append(f"evidence worktree {reported_worktree!r} != {recipient!r}")
    if not isinstance(reported_donor, str) or (
        os.path.realpath(reported_donor) != donor
    ):
        errors.append(f"evidence donor {reported_donor!r} != {donor!r}")
    used_before = evidence.get("used_before_kib")
    used_after = evidence.get("used_after_kib")
    if type(used_before) is not int or used_before < 0:
        errors.append("used_before_kib is not a non-negative integer")
    if type(used_after) is not int or used_after < 0:
        errors.append("used_after_kib is not a non-negative integer")
    before_df = validate_df_evidence(
        evidence, "before_df", used_before, errors
    )
    after_df = validate_df_evidence(
        evidence, "after_df", used_after, errors
    )
    seed_exit = evidence.get("seed_exit_code")
    if seed_exit != 0:
        errors.append(f"seed_exit_code {seed_exit!r} != 0")

    seed = evidence.get("seed")
    if not isinstance(seed, dict):
        errors.append("evidence seed is not the actual seed JSON object")
        seed = {}
    if not isinstance(seed.get("schema"), str) or not seed["schema"].startswith(
        "ferun.seed/"
    ):
        errors.append(f"seed schema is not a ferun.seed/* report: {seed.get('schema')!r}")
    if real(seed.get("destination_worktree")) != recipient:
        errors.append(
            f"seed destination_worktree {seed.get('destination_worktree')!r} "
            f"!= {recipient!r}"
        )
    if real(seed.get("donor_worktree")) != donor:
        errors.append(
            f"seed donor_worktree {seed.get('donor_worktree')!r} != {donor!r}"
        )
    expected_mode = "basic" if mode == "basic" else "members"
    if seed.get("mode") != expected_mode:
        errors.append(
            f"seed mode {seed.get('mode')!r} != expected {expected_mode!r}"
        )
    if install_reuse_flag is not None:
        flag_seed_mode = (
            "members" if install_reuse_flag == "--reuse-members" else "basic"
        )
        if seed.get("mode") != flag_seed_mode:
            errors.append(
                f"child seed mode {seed.get('mode')!r} does not follow the "
                f"actual installed hook flag {install_reuse_flag!r}; omission "
                "is cold and never means member reuse"
            )
    if seed.get("complete") is not True:
        errors.append("seed complete is not true")
    published = seed.get("published_target")
    if not isinstance(published, str) or os.path.realpath(published) != target:
        errors.append(f"seed published_target {published!r} != {target!r}")
    if seed.get("whole_target_clone") is not True:
        errors.append("seed whole_target_clone is not true")
    admitted = seed.get("admitted")
    excluded = seed.get("excluded")
    reasons = seed.get("reasons")
    if type(admitted) is not int or admitted < 0:
        errors.append("seed admitted is not a non-negative integer")
        admitted = 0
    if type(excluded) is not int or excluded < 0:
        errors.append("seed excluded is not a non-negative integer")
        excluded = 0
    if not isinstance(reasons, dict) or any(
        not isinstance(key, str) or type(value) is not int or value < 0
        for key, value in (reasons or {}).items()
    ):
        errors.append("seed reasons is not a string->non-negative-int object")
        reasons = {}
    if sum((reasons or {}).values()) != excluded:
        errors.append("seed reasons total does not equal excluded")
    structured_zero = bool(
        admitted == 0 and excluded > 0 and reasons
    )
    if mode == "members" and admitted <= 0:
        errors.append(
            f"members seed admitted {admitted} (excluded {excluded}); this is "
            "a no-op, not member reuse"
        )

    tag_path = os.path.join(target, "CACHEDIR.TAG")
    donor_tag_path = os.path.join(donor_target, "CACHEDIR.TAG")
    tag_bytes, tag_error = regular_bytes(tag_path)
    donor_bytes, donor_error = regular_bytes(donor_tag_path)
    if tag_error:
        errors.append(f"recipient tag: {tag_error}")
    if donor_error:
        errors.append(f"donor tag: {donor_error}")
    tag_signature_ok = (
        tag_bytes is not None and tag_bytes.split(b"\n", 1)[0] == SIGNATURE
    )
    donor_signature_ok = (
        donor_bytes is not None and donor_bytes.split(b"\n", 1)[0] == SIGNATURE
    )
    if tag_bytes is not None and not tag_signature_ok:
        errors.append("recipient CACHEDIR.TAG signature is not authentic")
    if donor_bytes is not None and not donor_signature_ok:
        errors.append("donor CACHEDIR.TAG signature is not authentic")
    if tag_bytes is not None and donor_bytes is not None and tag_bytes != donor_bytes:
        errors.append("recipient CACHEDIR.TAG bytes differ from the donor tag")
    regular_files = 0
    regular_bytes_total = 0
    if os.path.isdir(target):
        for root, dirs, names in os.walk(target):
            dirs.sort()
            for name in sorted(names):
                path = os.path.join(root, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if stat_module.S_ISREG(info.st_mode):
                    regular_files += 1
                    regular_bytes_total += info.st_size
    else:
        errors.append(f"seed target is absent: {target!r}")
    if regular_files == 0:
        errors.append("seed target has no regular files (no-op is not a pass)")

    if type(used_before) is int and type(used_after) is int:
        worktree_delta = used_before - before_git
        seed_delta = used_after - used_before
        git_delta = after_git - before_git
        overhead = after_git - used_after
        if git_delta != worktree_delta + seed_delta + overhead:
            errors.append("outer Git delta does not reconcile with the hook phases")
    else:
        worktree_delta = seed_delta = git_delta = overhead = None

    effective_reuse_flag = install_reuse_flag
    if effective_reuse_flag is None:
        effective_reuse_flag = (
            "--reuse-members" if mode == "members" else "--no-local-reuse"
        )
    payload = {
        "schema": "ferun.scenario-one.hook-accounting/v1",
        "ok": not errors,
        "errors": errors,
        "index": index,
        "mode": mode,
        "recipient": recipient,
        "donor": donor,
        "effective_cargo_home": reported_cargo_home,
        "expected_effective_cargo_home": expected_cargo_home,
        "hook_evidence_schema": evidence.get("schema"),
        "hook_evidence_prefix": PREFIX.strip(),
        "hook_diagnostics": diagnostics[:8],
        "used_before_kib": used_before,
        "used_after_kib": used_after,
        "before_df": before_df,
        "after_df": after_df,
        "before_git_kib": before_git,
        "after_git_kib": after_git,
        "worktree_delta_kib": worktree_delta,
        "seed_delta_kib": seed_delta,
        "git_delta_kib": git_delta,
        "overhead_kib": overhead,
        "overhead_note": (
            "after_git_kib - used_after_kib; attributed separately, never "
            "folded into the worktree or seed phase"
        ),
        "seed_exit_code": seed_exit,
        "seed": seed,
        "structured_no_candidate": structured_zero,
        "target": target,
        "target_exists": os.path.isdir(target),
        "seeded_regular_files": regular_files,
        "seeded_target_bytes": regular_bytes_total,
        "published_tree_cachedir_tag_path": tag_path,
        "published_tree_cachedir_tag_sha256": (
            hashlib.sha256(tag_bytes).hexdigest() if tag_bytes is not None else None
        ),
        "published_tree_cachedir_tag_signature_ok": tag_signature_ok,
        "donor_cachedir_tag_path": donor_tag_path,
        "donor_cachedir_tag_sha256": (
            hashlib.sha256(donor_bytes).hexdigest()
            if donor_bytes is not None else None
        ),
        "donor_cachedir_tag_signature_ok": donor_signature_ok,
        "tag_bytes_identical": (
            tag_bytes is not None and donor_bytes is not None
            and tag_bytes == donor_bytes
        ),
        "tag_verified": bool(
            tag_signature_ok and donor_signature_ok
            and tag_bytes is not None and donor_bytes is not None
            and tag_bytes == donor_bytes
        ),
        "install_profile_sha256": profile_pin,
        "install_reuse_flag": install_reuse_flag,
        "child_seed_mode": seed.get("mode"),
        "child_seed_reuse_members": seed.get("mode") == "members",
        "enablement_proof": (
            "actual installed hook local_reuse_flag plus child seed mode; "
            "omission is cold and is never treated as member reuse"
        ),
        "raw_stderr_path": os.path.abspath(values["stderr"]),
        "no_manual_seed": True,
        "source": "git-post-checkout-hook",
    }
    if values.get("seed-out"):
        seed_record = {
            "schema": "ferun.scenario-one.seed/v1",
            "index": index,
            "arm": "ferun" if mode == "basic" else "ferun-members",
            "source": "git-post-checkout-hook",
            "destination": recipient,
            "donor": donor,
            "argv": [
                "git", "worktree", "add", "...", "post-checkout hook",
                "ferun", "seed", "--json",
            ] + ([effective_reuse_flag] if effective_reuse_flag else []),
            "no_local_reuse": mode == "basic",
            "reuse_members": mode == "members",
            "local_reuse_flag": effective_reuse_flag or None,
            "ferun_hosted_trial_env": False,
            "exit_code": 0 if seed_exit == 0 else seed_exit,
            "used_kib_before": used_before,
            "used_kib_after": used_after,
            "before_df": before_df,
            "after_df": after_df,
            "growth_kib": seed_delta,
            "worktree_delta_kib": worktree_delta,
            "git_delta_kib": git_delta,
            "overhead_kib": overhead,
            "dot_d_found": None,
            "dot_d_clone_evidence": None,
            "freshness_withheld_cold_rebuild_expected": True,
            "seed_stdout_json_valid": bool(seed),
            "admitted": admitted,
            "excluded": excluded,
            "reasons": reasons,
            "counts_disjoint": True,
            "counts_scope": "local path packages, including nonmembers",
            "structured_no_candidate": structured_zero,
            "a_mode": seed.get("mode"),
            "a_complete": seed.get("complete"),
            "a_status": seed.get("status"),
            "a_reason_code": seed.get("reason"),
            "published_target": published,
            "published_target_exists": os.path.isdir(target),
            "expected_published_target": target,
            "published_target_matches_expected": (
                isinstance(published, str)
                and os.path.realpath(published) == target
            ),
            "expected_seed_mode": expected_mode,
            "whole_target_clone": seed.get("whole_target_clone"),
            "whole_target_clone_present": seed.get("whole_target_clone") is not None,
            "whole_target_clone_source": "hook-evidence-seed-json",
            "whole_target_clone_required": True,
            "a_reported_tag": seed.get("tag"),
            "a_reported_tag_used_as_proof": False,
            "published_tree_cachedir_tag_path": tag_path,
            "published_tree_cachedir_tag_exists": tag_bytes is not None,
            "published_tree_cachedir_tag_signature_ok": tag_signature_ok,
            "published_tree_cachedir_tag_sha256": (
                hashlib.sha256(tag_bytes).hexdigest()
                if tag_bytes is not None else None
            ),
            "donor_cachedir_tag_path": donor_tag_path,
            "donor_cachedir_tag_exists": donor_bytes is not None,
            "donor_cachedir_tag_signature_ok": donor_signature_ok,
            "donor_cachedir_tag_sha256": (
                hashlib.sha256(donor_bytes).hexdigest()
                if donor_bytes is not None else None
            ),
            "tag_bytes_identical": payload["tag_bytes_identical"],
            "tag_verified": payload["tag_verified"],
            "tag_errors": errors,
            "seeded_regular_files": regular_files,
            "seeded_target_kib": (
                (regular_bytes_total + 1023) // 1024
            ),
            "no_op_seed": regular_files == 0,
            "install_profile_sha256": profile_pin,
            "effective_cargo_home": reported_cargo_home,
            "expected_effective_cargo_home": expected_cargo_home,
            "raw_stderr_path": os.path.abspath(values["stderr"]),
            "raw_stdout_path": None,
            "raw_stdout_preserved": False,
            "raw_stderr_preserved": os.path.isfile(values["stderr"]),
            "hook_evidence": evidence,
        }
        with open(values["seed-out"], "w", encoding="utf-8") as stream:
            json.dump(seed_record, stream, indent=2, sort_keys=True)
            stream.write("\n")

    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if values.get("out"):
        with open(values["out"], "w", encoding="utf-8") as stream:
            stream.write(text)
    sys.stdout.write(text)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 3
    return 0
if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

# Inert verifier for Task1's additive per-target outcomes.  A refusal is never
# an execution; the measured modern dedupe is accepted only as the proven
# report-only-modern-layout zero change with equal BLAKE3 before/after state.
OUTCOMES_VERIFY_PY="$(cat <<'PY'
import json
import os
import re
import sys

BLAKE3_HEX = re.compile(r"^[0-9a-f]{64}$")


def options(argv):
    values = {}
    index = 0
    while index < len(argv):
        key = argv[index]
        if not key.startswith("--") or index + 1 >= len(argv):
            raise SystemExit(f"invalid argument: {key}")
        values[key[2:]] = argv[index + 1]
        index += 2
    for key in ("outcomes", "target"):
        if key not in values:
            raise SystemExit(f"missing --{key}")
    return values


def real(path):
    return os.path.realpath(path) if isinstance(path, str) and path else None


def hash_state(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} is not an object")
    algorithm = value.get("algorithm")
    if algorithm not in ("blake3", "blake3-anchored-metadata-v1"):
        raise ValueError(
            f"{label}.algorithm is not blake3 or blake3-anchored-metadata-v1"
        )
    digest = value.get("digest")
    if not isinstance(digest, str) or not BLAKE3_HEX.match(digest):
        raise ValueError(f"{label}.digest is not 64 lowercase hex")
    for key in ("entries", "files", "directories", "links", "bytes", "locks"):
        count = value.get(key)
        if type(count) is not int or count < 0:
            raise ValueError(f"{label}.{key} is not a non-negative integer")
    return value


def main(argv):
    values = options(argv)
    target = values["target"]
    errors = []
    outcomes = None
    try:
        with open(values["outcomes"], encoding="utf-8") as stream:
            outcomes = json.load(stream)
    except Exception as error:
        errors.append(f"outcomes unreadable: {error}")
    if not isinstance(outcomes, list) or not outcomes:
        errors.append("outcomes is not a non-empty list")
        outcomes = []
    if [row.get("operation") for row in outcomes if isinstance(row, dict)] != ["gc", "dedupe"]:
        errors.append("expected exactly the gc and dedupe outcomes in product order")
    executed = 0
    refused = 0
    for outcome in outcomes:
        if not isinstance(outcome, dict):
            errors.append("outcome is not an object")
            continue
        operation = outcome.get("operation")
        kind = outcome.get("outcome")
        if not isinstance(operation, str) or not operation:
            errors.append("outcome.operation is not a non-empty string")
            continue
        if kind not in ("executed", "refused-no-change"):
            errors.append(f"outcome {operation!r} has unknown outcome {kind!r}")
            continue
        refusal = outcome.get("refusal")
        zero_change = outcome.get("zero_change")
        is_dedupe = operation == "dedupe"
        if kind == "refused-no-change":
            refused += 1
            if not is_dedupe:
                errors.append("measured GC must be executed")
            evidence_path = outcome.get("evidence_path")
            if not isinstance(evidence_path, str) or not os.path.isabs(evidence_path):
                errors.append("refused outcome has no absolute evidence_path")
            if not isinstance(refusal, dict):
                errors.append(f"refused outcome {operation!r} has no refusal object")
            else:
                if refusal.get("operation") != operation:
                    errors.append(f"refusal.operation differs for {operation!r}")
                if real(refusal.get("target")) != real(target):
                    errors.append(f"refusal.target differs for {operation!r}")
                for key in ("reason", "detail"):
                    if not isinstance(refusal.get(key), str) or not refusal[key]:
                        errors.append(
                            f"refusal.{key} is not a non-empty string for {operation!r}"
                        )
                if is_dedupe and refusal.get("reason") != (
                    "report-only-modern-layout"
                ):
                    errors.append(
                        "dedupe refused for an unaccepted reason: "
                        f"{refusal.get('reason')!r}"
                    )
        else:
            executed += 1
            if refusal is not None or zero_change is not None or "evidence_path" in outcome:
                errors.append(f"executed outcome {operation!r} also carries refusal evidence")
            if is_dedupe:
                errors.append(
                    "dedupe was reported executed; the measured modern path "
                    "only accepts proven report-only-modern-layout zero change"
                )
        if zero_change is not None:
            try:
                if not isinstance(zero_change, dict):
                    raise ValueError("zero_change is not an object")
                if zero_change.get("operation") != operation:
                    raise ValueError("zero_change.operation differs from the outcome")
                if real(zero_change.get("target")) != real(target):
                    raise ValueError("zero_change.target differs from the measured target")
                if zero_change.get("scope") != [real(target)]:
                    raise ValueError("zero_change.scope is not the canonical measured root array")
                if zero_change.get("includes_roots_and_locks") is not True:
                    raise ValueError("zero_change.includes_roots_and_locks is not true")
                before = hash_state(zero_change.get("before"), "zero_change.before")
                after = hash_state(zero_change.get("after"), "zero_change.after")
                if zero_change.get("equal") is not True:
                    raise ValueError("zero_change.equal is not true")
                if before != after:
                    raise ValueError(
                        "zero_change before/after hashes differ despite equal=true"
                    )
            except ValueError as error:
                errors.append(f"{operation}: {error}")
        if is_dedupe and zero_change is None:
            errors.append("dedupe outcome has no proven zero_change block")
    payload = {
        "schema": "ferun.scenario-one.outcomes-verification/v1",
        "ok": not errors,
        "errors": errors,
        "target": target,
        "outcomes": outcomes,
        "outcome_count": len(outcomes),
        "executed_count": executed,
        "refused_count": refused,
        "refused_is_executed": False,
        "dedupe_executed_accepted": False,
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if values.get("out"):
        with open(values["out"], "w", encoding="utf-8") as stream:
            stream.write(text)
    sys.stdout.write(text)
    for error in errors:
        print(error, file=sys.stderr)
    return 0 if not errors else 3
if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

# Shared prompt: a B binary must advertise both the maintain subcommand and
# its --inputs flag.  A's global `--help` shortcut can exit 0 for any leading
# token, so exit status alone is not evidence.
maintain_help_supports() {
  local help_text="${1:-}"
  printf '%s\n' "$help_text" |
    grep -Eq '(^|[[:space:]])maintain([[:space:]]|$)' &&
    printf '%s\n' "$help_text" | grep -q -- '--inputs'
}
if [ "${1:-}" = "--incremental-probe" ]; then
  [ "$#" -ge 5 ] || {
    echo "usage: $0 --incremental-probe WORKTREE BUILD_LOG CARGO_HOME ARM [DETAIL]" >&2
    exit 2
  }
  shift
  incremental_logical_json "$@"
  exit $?
fi
if [ "${1:-}" = "--loose-diagnostic" ]; then
  shift
  exec "$PYTHON" -c "$LOOSE_DIAGNOSTIC_PY" "$@"
fi
if [ "${1:-}" = "--maintain-probe" ]; then
  [ "$#" -eq 2 ] || {
    echo "usage: $0 --maintain-probe ABS_FERUN" >&2
    exit 2
  }
  maintain_probe_help="$("$2" maintain --help 2>&1 || true)"
  if maintain_help_supports "$maintain_probe_help"; then
    printf '%s\n' "$maintain_probe_help"
    exit 0
  fi
  printf '%s\n' "$maintain_probe_help" >&2
  exit 3
fi
if [ "${1:-}" = "--gc-evidence" ]; then
  shift
  exec "$PYTHON" -c "$GC_EVIDENCE_PY" "$@"
fi
if [ "${1:-}" = "--install-report-verify" ]; then
  shift
  exec "$PYTHON" -c "$INSTALL_REPORT_PY" "$@"
fi
if [ "${1:-}" = "--hook-evidence-verify" ]; then
  shift
  exec "$PYTHON" -c "$HOOK_EVIDENCE_PY" "$@"
fi
if [ "${1:-}" = "--maintenance-outcomes-verify" ]; then
  shift
  exec "$PYTHON" -c "$OUTCOMES_VERIFY_PY" "$@"
fi


ARM="${1:-}"
case "$ARM" in
  stock|fork|ferun|ferun-members) ;;
  # Inert test seams handled after the fork helpers are defined; they never
  # mount, install, or touch the runner state.
  --fork-asset-verify|--hosted-artifact-verify) ;;
  *)
    echo "usage: $0 <stock|fork|ferun|ferun-members>" >&2
    exit 2
    ;;
esac

PYTHON="${PYTHON:-python3}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# Hosted-only launchd evidence helpers; no writes until a capture is invoked.
. "$SCRIPT_DIR/launchd-evidence.sh"
LEPTOS_URL="https://github.com/leptos-rs/leptos.git"
LEPTOS_TAG="v0.8.12"
LEPTOS_COMMIT="7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d"
WORKTREES="${SCENARIO_WORKTREES:-5}"
case "$WORKTREES" in
  2|3|4|5) ;;
  *)
    echo "SCENARIO_WORKTREES must be 2..5, got: $WORKTREES" >&2
    exit 2
    ;;
esac
export SCENARIO_WORKTREES="$WORKTREES"
WORKSPACE_SOURCE="${SCENARIO_WORKSPACE_SOURCE:-leptos}"
case "$WORKSPACE_SOURCE" in
  leptos|fixture) ;;
  *)
    echo "SCENARIO_WORKSPACE_SOURCE must be leptos or fixture, got: $WORKSPACE_SOURCE" >&2
    exit 2
    ;;
esac
PREFLIGHT="${SCENARIO_PREFLIGHT:-0}"
case "$PREFLIGHT" in
  0|1) ;;
  *)
    echo "SCENARIO_PREFLIGHT must be 0 or 1, got: $PREFLIGHT" >&2
    exit 2
    ;;
esac
FIXTURE_WORKSPACE_DIR="${SCENARIO_FIXTURE_DIR:-$SCRIPT_DIR/../fixtures/scenario-one-workspace}"
FIXTURE_REPO=""
RUST_VERSION="1.100.1"
# Explicit runner input.  `ci` preserves the historical CI=1 behavior (no
# -C incremental in measured Cargo calls).  `on` sets CARGO_INCREMENTAL=1 on
# every measured Cargo invocation and requires actual -C incremental flags on
# local workspace units while reporting (not enabling) registry-unit scope.
INCREMENTAL_MODE="${FERUN_SCENARIO_INCREMENTAL:-ci}"
case "$INCREMENTAL_MODE" in
  ci|on) ;;
  *)
    echo "FERUN_SCENARIO_INCREMENTAL must be ci or on, got: $INCREMENTAL_MODE" >&2
    exit 2
    ;;
esac
# The debug-provenance A mapping is a separate explicit treatment, default
# off.  `on` means an exact recipient file:line stop with rendered source is
# required for the same selected probes both before and after donor removal in
# the measured opt-in ferun-members cell; `off` keeps observed probe evidence
# but never claims an A6 positive from a no-hit or from mapping-off evidence.
A_MAPPING_MODE="${FERUN_SCENARIO_A_MAPPING:-off}"
case "$A_MAPPING_MODE" in
  off|on) ;;
  *)
    echo "FERUN_SCENARIO_A_MAPPING must be off or on, got: $A_MAPPING_MODE" >&2
    exit 2
    ;;
esac
export FERUN_SCENARIO_A_MAPPING="$A_MAPPING_MODE"

FORK_REPO="huacnlee/cargo"
FORK_TAG="v0.103.0-2"
FORK_ASSET="cargo-0.103.0-2-x86_64-apple-darwin.tar.gz"
FORK_SHA256="7d1574659a66ebf179808ff371d89bc3be8ba67734b598029deeb7b3d01bfc8a"
# Exact factory-pinned public release asset.  Fork setup must not consult the
# GitHub API (unauthenticated API calls from fork jobs can return HTTP 403);
# this URL plus the archive digest are the only fork-asset source of truth.
FORK_ASSET_URL="https://github.com/$FORK_REPO/releases/download/$FORK_TAG/$FORK_ASSET"
FORK_FETCH_ATTEMPTS="${SCENARIO_FORK_FETCH_ATTEMPTS:-5}"
FORK_FETCH_DELAY="${SCENARIO_FORK_FETCH_DELAY:-2}"
case "$FORK_FETCH_ATTEMPTS" in
  ''|*[!0-9]*) echo "SCENARIO_FORK_FETCH_ATTEMPTS must be a positive integer" >&2; exit 2 ;;
esac
[ "$FORK_FETCH_ATTEMPTS" -ge 1 ] ||
  { echo "SCENARIO_FORK_FETCH_ATTEMPTS must be a positive integer" >&2; exit 2; }
case "$FORK_FETCH_DELAY" in
  ''|*[!0-9]*) echo "SCENARIO_FORK_FETCH_DELAY must be a non-negative integer" >&2; exit 2 ;;
esac

sha256_file() { shasum -a 256 "$1" | awk '{print $1}'; }

# Download the exact pinned asset, retrying only HTTP 403/429/5xx and bounded
# transport failures.  The final effective URL and HTTP status are printed on
# failure so a hosted log names the literal response rather than just an exit
# code.  Nothing is installed here; callers validate the digest and archive
# before extraction, and the fork arm installs only after fork_asset_prepare.
fork_asset_download() {
  local url="$1" dest="$2" attempt=1 delay="$FORK_FETCH_DELAY"
  local raw_status curl_rc http_code effective retryable
  local final_url="$url" final_status="000"
  local part="$dest.part.$$" err="$dest.err.$$"
  mkdir -p "$(dirname "$dest")" || return 1
  rm -f "$dest"
  while [ "$attempt" -le "$FORK_FETCH_ATTEMPTS" ]; do
    rm -f "$part" "$err"
    if raw_status="$(curl -sS -L --proto '=https' \
      --connect-timeout 20 --max-time 300 \
      -o "$part" -w '%{http_code}\n%{url_effective}' "$url" 2>"$err")"; then
      curl_rc=0
    else
      curl_rc=$?
    fi
    http_code="${raw_status%%$'\n'*}"
    effective="${raw_status#*$'\n'}"
    [ "$effective" != "$raw_status" ] || effective=""
    http_code="${http_code:-000}"
    effective="${effective:-$url}"
    final_url="$effective"
    final_status="$http_code"
    if [ "$curl_rc" -eq 0 ]; then
      case "$http_code" in
        2??)
          mv -f "$part" "$dest" || return 1
          rm -f "$err"
          return 0
          ;;
      esac
    fi
    retryable=0
    if [ "$curl_rc" -ne 0 ]; then
      case "$curl_rc" in
        6|7|16|18|28|35|52|55|56) retryable=1 ;;
      esac
    else
      case "$http_code" in
        000|403|429|5??) retryable=1 ;;
      esac
    fi
    if [ "$retryable" -eq 1 ] && [ "$attempt" -lt "$FORK_FETCH_ATTEMPTS" ]; then
      sleep "$delay"
      delay=$((delay * 2))
      [ "$delay" -le 30 ] || delay=30
      attempt=$((attempt + 1))
      continue
    fi
    break
  done
  rm -f "$part"
  printf 'fork asset download failed after %s attempt(s): url=%s status=%s\n' \
    "$attempt" "$final_url" "$final_status" >&2
  [ ! -s "$err" ] || sed 's/^/curl: /' "$err" >&2
  rm -f "$err"
  return 1
}

# An archive is safe only when it has exactly one member, plain file `cargo`.
# That rejects absolute paths, `..`, directories, links, and extra payloads
# before tar writes anything.
fork_asset_validate_archive() {
  local archive="$1" members listing
  members="$(tar -tzf "$archive")" || {
    printf 'fork asset archive is not readable: %s\n' "$archive" >&2
    return 1
  }
  if [ "$members" != "cargo" ]; then
    printf 'fork asset archive is unsafe: expected exactly one cargo member, got: %s\n' \
      "$members" >&2
    return 1
  fi
  listing="$(tar -tvzf "$archive")" || return 1
  case "$listing" in
    -*) ;;
    *)
      printf 'fork asset archive cargo member is not a regular file: %s\n' "$listing" >&2
      return 1
      ;;
  esac
  return 0
}

fork_asset_prepare() {
  local url="$1" expected="$2" archive="$3" extract="$4"
  local observed payload
  fork_asset_download "$url" "$archive" || return $?
  observed="$(sha256_file "$archive")" || return 1
  if [ "$observed" != "$expected" ]; then
    printf 'fork asset SHA-256 mismatch: %s != %s\n' "$observed" "$expected" >&2
    return 1
  fi
  fork_asset_validate_archive "$archive" || return 1
  rm -rf "$extract"
  mkdir -p "$extract" || return 1
  tar -xzf "$archive" -C "$extract" cargo || return 1
  payload="$extract/cargo"
  if [ ! -f "$payload" ] || [ -L "$payload" ] || [ ! -x "$payload" ]; then
    printf 'fork asset cargo payload is not an executable regular file: %s\n' \
      "$payload" >&2
    return 1
  fi
  return 0
}

# Subshell-local failure: print the reason without writing the report twice.
# The outer fork block turns the nonzero status into the single blocked event.
fork_block() {
  printf 'BLOCKED: %s\n' "$*" >&2
  exit 1
}

# Inert verifier for the compile job's published artifact.  The expected
# digests come from the producer job output, not from the uploaded checksum
# file, so a replaced artifact cannot describe itself as valid.  Consumers run
# this before any executable is placed on PATH or handed to the harness.
hosted_artifact_verify() {
  if [ "$#" -ne 3 ]; then
    echo "usage: $0 --hosted-artifact-verify DIR FERUN_SHA256 TEST_SHA256_CSV" >&2
    return 2
  fi
  "$PYTHON" - "$1" "$2" "$3" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

SHA256 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_TEST_NAMES = (
    "hosted_seed_env",
    "hosted_gc_modern",
    "hosted_gc_loose",
    "hosted_maintenance",
    "hosted_seed_platforms",
)


def digest(path):
    sha = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def executable(path):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK)


def main(root, expected_ferun, expected_tests):
    errors = []
    ferun = os.path.join(root, "ferun")
    actual_ferun = None
    if not os.path.isabs(root):
        errors.append(f"artifact root is not absolute: {root!r}")
    if not SHA256.fullmatch(expected_ferun or ""):
        errors.append("producer Ferun digest is missing or not 64 lowercase hex")
    elif not executable(ferun):
        errors.append(f"published Ferun is missing or not executable: {ferun}")
    else:
        actual_ferun = digest(ferun)
        if actual_ferun != expected_ferun:
            errors.append(
                f"published Ferun digest {actual_ferun} != producer {expected_ferun}"
            )
    expected_by_name = {}
    for entry in filter(None, (expected_tests or "").split(",")):
        name, separator, expected = entry.partition("=")
        if not separator or not name or "/" in name or name in (".", ".."):
            errors.append(f"invalid test digest entry: {entry!r}")
            continue
        if name in expected_by_name:
            errors.append(f"duplicate test digest entry: {name}")
            continue
        if not SHA256.fullmatch(expected):
            errors.append(f"{name} digest is not 64 lowercase hex")
            continue
        expected_by_name[name] = expected
    expected_names = set(EXPECTED_TEST_NAMES)
    missing = sorted(expected_names - set(expected_by_name))
    extra = sorted(set(expected_by_name) - expected_names)
    if missing:
        errors.append(f"producer test digest allowlist is missing: {missing}")
    if extra:
        errors.append(f"producer test digest allowlist has unexpected entries: {extra}")
    if len(expected_by_name) != len(EXPECTED_TEST_NAMES):
        errors.append(
            "producer test digest allowlist must contain exactly "
            f"{len(EXPECTED_TEST_NAMES)} executables"
        )
    tests = {}
    for name in EXPECTED_TEST_NAMES:
        expected = expected_by_name.get(name)
        if expected is None:
            continue
        path = os.path.join(root, name)
        if not executable(path):
            errors.append(f"published {name} is missing or not executable: {path}")
            continue
        actual = digest(path)
        if actual != expected:
            errors.append(f"published {name} digest {actual} != producer {expected}")
        tests[name] = {"sha256": actual, "path": path}
    payload = {
        "schema": "ferun.scenario-one.hosted-artifact-verification/v1",
        "ok": not errors,
        "errors": errors,
        "root": root,
        "ferun": {"path": ferun, "sha256": actual_ferun},
        "tests": tests,
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    sys.stdout.write(text)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 3
    return 0


raise SystemExit(main(*sys.argv[1:]))
PY
}

if [ "${1:-}" = "--hosted-artifact-verify" ]; then
  shift
  hosted_artifact_verify "$@"
  exit $?
fi

if [ "${1:-}" = "--fork-asset-verify" ]; then
  shift
  [ "$#" -eq 3 ] || {
    echo "usage: $0 --fork-asset-verify URL SHA256 ARCHIVE" >&2
    exit 2
  }
  fork_asset_prepare "$1" "$2" "$3" "$3.extract" || exit $?
  printf 'observed_sha256=%s\npayload_sha256=%s\n' \
    "$(sha256_file "$3")" "$(sha256_file "$3.extract/cargo")"
  exit 0
fi

IMAGE_SIZE="${SCENARIO_IMAGE_SIZE:-12g}"
MIN_HOST_FREE_MIB="${SCENARIO_MIN_HOST_FREE_MIB:-4096}"
MIN_MOUNT_FREE_MIB="${SCENARIO_MIN_MOUNT_FREE_MIB:-1536}"
FIXTURE_IMAGE_SIZE="${SCENARIO_FIXTURE_IMAGE_SIZE:-4g}"
MIN_FIXTURE_HOST_FREE_MIB="${SCENARIO_MIN_FIXTURE_HOST_FREE_MIB:-2048}"

: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
: "${HOME:?HOME must be set}"

REAL_HOME="$HOME"
DOMAIN="gui/$(id -u)"
RUNNER_TEMP_REAL="$(cd "$RUNNER_TEMP" && pwd -P)"
BASE="$RUNNER_TEMP_REAL/scenario-one/$ARM"
MOUNT=""
REPORT_DIR="$BASE/report"
RAW_DIR="$BASE/raw"
LOGS="$REPORT_DIR/logs"
# Isolated measured HOME on the host system volume (not the image).  The hosted
# launchd bootstrap refuses a HOME on a volume with Owners Disabled (diagnostic
# run 47684144713: rc0 on the system volume Owners Enabled, rc5 on the image
# Owners Disabled with the log literal `bad ownership`).  MEASURED_HOME is
# created owner-private 0700.  The effective CARGO_HOME and TMP stay on the
# image at their exact prior paths so the df identity and cached registry/git/
# target directories are unchanged; explicit effective variables are used,
# never .cargo/tmp symlinks.
MEASURED_HOME="$BASE/measured-home"
HOST_BUILD="$BASE/host"
FERUN_A_REPO="${FERUN_A_REPO:-https://github.com/bigtomcat6/ferun.git}"
FERUN_A_COMMIT="${FERUN_A_COMMIT:-}"
# The B maintenance implementation is pinned by the workflow launch.  This
# script only consumes the pinned absolute binary and its `maintain --inputs`
# contract; it never installs, seeds or applies a local B build.
FERUN_B_COMMIT="${FERUN_B_COMMIT:-}"

CONTRACT_INSTALL='ferun install --inputs <absolute ferun.maintenance.inputs/v1 file> --hook-root <absolute Git root> --cargo <absolute real stock Cargo> [--reuse-members|--no-local-reuse] --json'
CONTRACT_SEED='installed Git post-checkout hook runs ferun seed <absolute destination worktree> --donor <absolute donor worktree> --cargo <absolute real stock Cargo> [--reuse-members|--no-local-reuse] (member reuse is cold unless the explicit --reuse-members flag is passed)'
CONTRACT_GC='ferun gc <absolute workspace/target> --worktree <absolute workspace> --cargo <absolute real stock Cargo> --apply --audit <outside-target measured root file> --json'
CONTRACT_MAINTAIN='ABS_FERUN maintain --inputs <absolute owner-controlled ferun.maintenance.inputs/v1 file>'
MAINTAIN_SUPPORTED=""

STATUS="running"
REASON=""
INSTALL_ATTEMPTED=0
INSTALL_ACTIVE=0
INSTALL_REUSE_FLAG=""
INSTALL_MEMBER_REUSE=0
INSTALL_DEFINITION=""
INSTALL_SERVICE_TARGET=""
INSTALL_RECEIPT_LABEL=""
INSTALL_STDOUT_PATH=""
INSTALL_STDERR_PATH=""
INSTALL_RECEIPT=""
INSTALL_HOOK_PATH=""
INSTALL_PROFILE_PATH=""
# Monotonic anchor captured immediately before the fresh install.  It is set
# once per arm and never reset per build; every kickstart/final observation
# must remain strictly below the installed job's 3600s automatic interval.
JOB_INSTALL_MONOTONIC_NS=""
# Set when EXIT uninstall cannot confirm the exact launchd absence; the
# measured volume is then retained instead of detached.
MEASURED_CLEANUP_UNKNOWN=0
MAINTENANCE_INPUTS="$BASE/maintenance/inputs.json"
WORKTREE_SEED_KIB=()
ferun_arm=0
FERUN_BIN=""
# Hosted compile job output.  When these are supplied the harness runs the
# already-built binary and hosted test executables directly; it must not fall
# back to a per-cell `cargo build`/`cargo test` rebuild.  A direct manual run
# may explicitly opt into the old local build with SCENARIO_ALLOW_LOCAL_BUILD=1.
FERUN_HOSTED_BINARY="${FERUN_HOSTED_BINARY:-}"
FERUN_HOSTED_BINARY_SHA256="${FERUN_HOSTED_BINARY_SHA256:-}"
FERUN_HOSTED_COMMIT="${FERUN_HOSTED_COMMIT:-}"
FERUN_HOSTED_TEST_DIR="${FERUN_HOSTED_TEST_DIR:-}"
SCENARIO_HOSTED_SOURCE="${SCENARIO_HOSTED_SOURCE:-}"
SCENARIO_ALLOW_LOCAL_BUILD="${SCENARIO_ALLOW_LOCAL_BUILD:-0}"
case "$SCENARIO_ALLOW_LOCAL_BUILD" in
  0|1) ;;
  *)
    echo "SCENARIO_ALLOW_LOCAL_BUILD must be 0 or 1, got: $SCENARIO_ALLOW_LOCAL_BUILD" >&2
    exit 2
    ;;
esac
if [ -n "$FERUN_HOSTED_BINARY" ] || [ -n "$FERUN_HOSTED_TEST_DIR" ]; then
  if [ -z "$FERUN_HOSTED_BINARY" ] || [ -z "$FERUN_HOSTED_TEST_DIR" ]; then
    echo "FERUN_HOSTED_BINARY and FERUN_HOSTED_TEST_DIR must be supplied together" >&2
    exit 2
  fi
fi
FORK_CARGO=""
STOCK_CARGO=""
STOCK_RUSTC=""
STOCK_RUSTDOC=""
STOCK_BIN=""
STOCK_RUSTC_VERSION=""
STOCK_HOST_TRIPLE=""
STOCK_CARGO_VERSION=""
FORK_VERSION=""
FORK_ARCH=""
FIXTURE_MOUNT=""
FIXTURE_HOME=""
FIXTURE_TARGET=""
FIXTURE_TMP=""
FIXTURE_ST_DEV=""
MEASUREMENT_DEVICE=""
MEASUREMENT_ST_DEV=""
FIXTURE_BINDING=""
MEASUREMENT_BINDING=""
ACCOUNTING_EXPECTED_DEVICE=""
ACCOUNTING_EXPECTED_ST_DEV=""
METADATA_DELTA_KIB=0
MANIFEST_HELPER="$BASE/manifest-delta.py"
FIXTURE_EXPECTED_IGNORED_CASES=4
HOSTED_GC_MODERN_TEST="hosted_gc_modern"
HOSTED_GC_LOOSE_TEST="hosted_gc_loose"
HOSTED_MAINTENANCE_TEST="hosted_maintenance"
HOSTED_MAINTENANCE_CASE="maintain_reports_positive_gc_and_proved_dedupe_refusal"
# A3 exact case supplied by the verified shared PR4 artifact.  It runs once in
# the same fixture phase, on the disposable fixture APFS volume, with the same
# runner environment; no rebuild or separate workflow is used.
HOSTED_MAINTENANCE_PARENT_PATHS_CASE="hosted_maintenance_ignores_parent_cargo_target_and_build_dirs"
HOSTED_MAINTENANCE_ENV_EVIDENCE_MARKER="FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE status=passed test=hosted_maintenance_ignores_parent_cargo_target_and_build_dirs local_target=target locks=3 parent_target_untouched=true parent_build_untouched=true ferun_exit=1 test_exit=0"
# The real test emits this exact literal and returns early when the caller did
# not set GITHUB_ACTIONS=true.  Seeing it is an environment skip, never a pass.
HOSTED_MAINTENANCE_SKIP="skipping: set GITHUB_ACTIONS=true to run the hosted maintenance regression"
# Exact assertion marker the delivered A hosted regression emits only after all
# of its evict-incremental assertions pass, followed by `audit_rows=<positive
# count>`.  A missing marker (including an environment skip), audit_rows=0, or
# report-only output is not mutation evidence and never becomes supported proof.
HOSTED_GC_MODERN_EVIDENCE_MARKER="FERUN_HOSTED_GC_EVIDENCE action=evict-incremental status=evicted"
# Exact succeeded assertion from the pinned `hosted_gc_loose` test.  Both the
# deleted object count and audit row count must be positive; the marker alone
# is not proof.  The exact case also contains the separate deleted-.o LLDB
# source-line probe and the full call-stack source-line regression, so it is
# selected by name rather than by any ignored-test default.
HOSTED_GC_LOOSE_CASE="ordinary_cli_gc_apply_prunes_embedded_loose_object"
HOSTED_GC_LOOSE_EVIDENCE_MARKER="FERUN_HOSTED_LOOSE_EVIDENCE action=remove-loose-object status=evicted"
# Exact APFS df assertion emitted by the pinned `hosted_gc_modern` test.  The
# direction spelling is `up` (lowercase) in tests/hosted_gc_modern.rs.
HOSTED_GC_MODERN_DF_MARKER="FERUN_HOSTED_GC_EVIDENCE df_direction="
# `unset` means the add happened before the post-fetch checkpoint (or was not
# measured); a real post-fetch delta may be any signed integer, including a
# negative one.  Entries 1..N-1 are set only for just-in-time adds after it.
WORKTREE_ADD_KIB=()
for ((worktree_index = 0; worktree_index < WORKTREES; worktree_index++)); do
  WORKTREE_ADD_KIB[worktree_index]="unset"
done

log() { printf '%s\n' "$*"; }
note() { printf '%s\n' "$*" >> "$REPORT_DIR/notes.txt"; }

mkdir -p "$BASE" "$REPORT_DIR" "$LOGS" "$RAW_DIR/logs" "$REPORT_DIR/builds" \
  "$REPORT_DIR/seed" "$REPORT_DIR/gc" "$REPORT_DIR/df" "$REPORT_DIR/manifests" \
  "$BASE/maintenance"

# Fixture source: build a real tiny Git commit from the tracked preflight
# workspace.  Only the source object store changes; the build, seed,
# maintenance, manifest, marker, and evidence-validator paths are identical.
if [ "$WORKSPACE_SOURCE" = "fixture" ]; then
  [ -d "$FIXTURE_WORKSPACE_DIR" ] ||
    block "tracked scenario-one fixture directory is absent: $FIXTURE_WORKSPACE_DIR"
  FIXTURE_WORKSPACE_DIR="$(cd "$FIXTURE_WORKSPACE_DIR" && pwd -P)"
  SCENARIO_FIXTURE_DIR="$FIXTURE_WORKSPACE_DIR"
  export SCENARIO_FIXTURE_DIR
  FIXTURE_REPO="$BASE/fixture.git"
  FIXTURE_INDEX="$BASE/fixture.index"
  rm -rf "$FIXTURE_REPO" "$FIXTURE_INDEX"
  {
    git init --quiet --bare "$FIXTURE_REPO"
    GIT_INDEX_FILE="$FIXTURE_INDEX" git --git-dir="$FIXTURE_REPO" \
      --work-tree="$FIXTURE_WORKSPACE_DIR" add -A
    FIXTURE_TREE="$(GIT_INDEX_FILE="$FIXTURE_INDEX" \
      git --git-dir="$FIXTURE_REPO" --work-tree="$FIXTURE_WORKSPACE_DIR" \
      write-tree)"
    FIXTURE_PREPARED_COMMIT="$(
      printf '%s\n' 'scenario-one tracked fixture' |
        GIT_AUTHOR_NAME=ferun-fixture \
        GIT_AUTHOR_EMAIL=ferun-fixture@example.invalid \
        GIT_AUTHOR_DATE='2000-01-01T00:00:00Z' \
        GIT_COMMITTER_NAME=ferun-fixture \
        GIT_COMMITTER_EMAIL=ferun-fixture@example.invalid \
        GIT_COMMITTER_DATE='2000-01-01T00:00:00Z' \
        git --git-dir="$FIXTURE_REPO" commit-tree "$FIXTURE_TREE"
    )"
    git --git-dir="$FIXTURE_REPO" update-ref \
      "refs/tags/scenario-one-fixture" "$FIXTURE_PREPARED_COMMIT"
  } > "$RAW_DIR/logs/fixture-prep.log" 2>&1 || {
    tail -n 60 "$RAW_DIR/logs/fixture-prep.log" >&2 || true
    block "could not prepare the tracked scenario-one fixture Git commit; log=$RAW_DIR/logs/fixture-prep.log"
  }
  LEPTOS_URL="fixture:scenario-one-workspace"
  LEPTOS_TAG="scenario-one-fixture"
  LEPTOS_COMMIT="$FIXTURE_PREPARED_COMMIT"
  note "preflight source is the tracked fixture $FIXTURE_WORKSPACE_DIR at $LEPTOS_COMMIT; formal source remains pinned Leptos."
fi

note "scenario-one runs through manual dispatch, plus the separate temporary exact-branch activation commit when deployed; Ferun arms build the single public B commit $FERUN_B_COMMIT (descends A $FERUN_A_COMMIT) for seed, maintain, and hosted tests."

cat > "$MANIFEST_HELPER" <<'PY'
#!/usr/bin/env python3
"""Focused before/after stat manifests for scenario-one build evidence.

Only lstat is used; file contents are never read and symlinks are never
followed.  Outputs live outside the measured APFS image.  Identities are
(dev, ino) and are counted once, so hardlinks collapse.  New/rewritten files
are identified by dev/ino/mtime_ns/ctime_ns/size.  Read-only dependency
routes are snapshotted but excluded from retained counts.  This is logical
stat evidence; it is not write traffic, physical APFS allocation, and not
anything created and deleted between snapshots.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import time

CATEGORIES = [
    "dsym",
    "incremental",
    "fingerprint_depinfo",
    "target_debug_uplift",
    "rlib_rmeta_dylib",
    "loose_object",
    "unclassified",
]

CATEGORY_PRECEDENCE = [
    "dsym: any path component ends with .dSYM",
    "incremental: path contains /incremental/",
    "fingerprint_depinfo: path contains a .fingerprint component or basename ends with .d",
    "target_debug_uplift: regular file directly inside an actual Cargo profile root (worktree target/debug or a fork build dir's <workspace>/debug or shared-deps/debug)",
    "rlib_rmeta_dylib: basename ends with .rlib, .rmeta, or .dylib",
    "loose_object: basename ends with .o outside incremental and outside an uplift path",
    "unclassified: anything else",
]

LIMITATIONS = [
    "Logical stat sizes only; not physical APFS allocation and not write traffic.",
    "Objects created and deleted between snapshots are unmeasured, not zero.",
    "Read-only registry/git dependency routes are snapshotted but excluded from retained counts.",
    "Identity is (dev, ino) and is counted once; hardlinks collapse.",
    "Symlinks are never followed; only regular files are recorded; contents are not read.",
    "Manifest capture writes only outside the measured APFS image.",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--entries", required=True)
    snap.add_argument("--meta", required=True)
    snap.add_argument("--arm", required=True)
    snap.add_argument("--index", type=int, required=True)
    snap.add_argument("--phase", required=True, choices=("before", "after"))
    snap.add_argument("--worktree-target", required=True)
    snap.add_argument("--fork-targets")
    snap.add_argument("--tmp-dir", required=True)
    snap.add_argument("--registry", required=True)
    snap.add_argument("--git", required=True)
    delta = sub.add_parser("diff")
    delta.add_argument("--before", required=True)
    delta.add_argument("--before-meta", required=True)
    delta.add_argument("--after", required=True)
    delta.add_argument("--after-meta", required=True)
    delta.add_argument("--out", required=True)
    delta.add_argument("--arm", required=True)
    delta.add_argument("--index", type=int, required=True)
    return parser.parse_args()


def root_specs(args: argparse.Namespace) -> list[dict]:
    roots = [
        {
            "kind": "worktree-target",
            "path": args.worktree_target,
            "counted": True,
            "reason": None,
        }
    ]
    if args.fork_targets:
        roots.append(
            {
                "kind": "fork-shared-targets",
                "path": args.fork_targets,
                "counted": True,
                "reason": None,
            }
        )
    roots.extend(
        [
            {
                "kind": "build-tmp",
                "path": args.tmp_dir,
                "counted": True,
                "reason": None,
            },
            {
                "kind": "dependency-registry",
                "path": args.registry,
                "counted": False,
                "reason": (
                    "read-only dependency download route after prefetch; "
                    "not counted"
                ),
            },
            {
                "kind": "dependency-git",
                "path": args.git,
                "counted": False,
                "reason": (
                    "read-only dependency checkout route after prefetch; "
                    "not counted"
                ),
            },
        ]
    )
    return roots


def profile_roots_for(kind: str, path: str) -> list[str]:
    found = []
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return found
    if kind == "worktree-target":
        candidate = os.path.join(path, "debug")
        if os.path.isdir(candidate) and not os.path.islink(candidate):
            found.append(candidate)
    elif kind == "fork-shared-targets":
        try:
            names = sorted(os.listdir(path))
        except OSError:
            names = []
        for name in names:
            candidate = os.path.join(path, name, "debug")
            if os.path.isdir(candidate) and not os.path.islink(candidate):
                found.append(candidate)
        candidate = os.path.join(path, "debug")
        if os.path.isdir(candidate) and not os.path.islink(candidate):
            found.append(candidate)
    return found


def collect_profile_roots(roots: list[dict]) -> set[str]:
    found: set[str] = set()
    for root in roots:
        if isinstance(root, dict):
            found.update(
                profile_roots_for(str(root.get("kind")), str(root.get("path")))
            )
    return found


def walk_regular(root: str):
    if not root or not os.path.isdir(root) or os.path.islink(root):
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not os.path.islink(os.path.join(dirpath, name))
        )
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            yield {
                "path": path,
                "root": None,
                "dev": int(info.st_dev),
                "ino": int(info.st_ino),
                "size": int(info.st_size),
                "mtime_ns": int(info.st_mtime_ns),
                "ctime_ns": int(info.st_ctime_ns),
                "mode": int(info.st_mode),
                "nlink": int(info.st_nlink),
            }


def snapshot(args: argparse.Namespace) -> int:
    roots = root_specs(args)
    entry_count = 0
    identities: dict[tuple[int, int], dict] = {}
    counted_ids: set[tuple[int, int]] = set()
    excluded_ids: set[tuple[int, int]] = set()
    with open(args.entries, "w", encoding="utf-8") as stream:
        for spec in roots:
            root = spec["path"]
            exists = bool(root) and os.path.isdir(root) and not os.path.islink(root)
            spec["exists"] = exists
            spec["profile_roots"] = (
                profile_roots_for(spec["kind"], root) if exists else []
            )
            spec["entry_count"] = 0
            if not exists:
                continue
            for entry in walk_regular(root):
                entry["root"] = spec["kind"]
                stream.write(json.dumps(entry, sort_keys=True) + "\n")
                entry_count += 1
                spec["entry_count"] += 1
                key = (entry["dev"], entry["ino"])
                identities.setdefault(key, entry)
                if spec["counted"]:
                    counted_ids.add(key)
                else:
                    excluded_ids.add(key)
    meta = {
        "schema": "ferun.scenario-one.manifest/v1",
        "schema_version": 1,
        "arm": args.arm,
        "index": args.index,
        "phase": args.phase,
        "generated_unix": time.time(),
        "entries_path": os.path.abspath(args.entries),
        "entry_count": entry_count,
        "identity_count": len(identities),
        "duplicate_identity_entries": entry_count - len(identities),
        "logical_bytes_by_identity": sum(
            entry["size"] for entry in identities.values()
        ),
        "logical_bytes_counted_roots": sum(
            entry["size"]
            for key, entry in identities.items()
            if key in counted_ids
        ),
        "logical_bytes_excluded_read_only": sum(
            entry["size"]
            for key, entry in identities.items()
            if key in excluded_ids
        ),
        "roots": roots,
        "profile_roots": sorted(collect_profile_roots(roots)),
        "identity_fields": ["dev", "ino", "mtime_ns", "ctime_ns", "size"],
        "follows_symlinks": False,
        "reads_file_contents": False,
        "hardlinks_collapsed_by_identity": True,
        "limitations": LIMITATIONS,
    }
    with open(args.meta, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return 0


def is_uplift(path: str, profile_roots: set[str]) -> bool:
    return os.path.dirname(path) in profile_roots


def prefer_entry(
    current: dict,
    candidate: dict,
    counted: dict[str, bool],
    profile_roots: set[str],
) -> dict:
    current_counted = bool(counted.get(current.get("root"), False))
    candidate_counted = bool(counted.get(candidate.get("root"), False))
    if current_counted != candidate_counted:
        return candidate if candidate_counted else current
    if is_uplift(current["path"], profile_roots) != is_uplift(
        candidate["path"], profile_roots
    ):
        return (
            candidate
            if is_uplift(candidate["path"], profile_roots)
            else current
        )
    if len(current["path"]) != len(candidate["path"]):
        return candidate if len(candidate["path"]) < len(current["path"]) else current
    return candidate if candidate["path"] < current["path"] else current


def load_entries(
    path: str, counted: dict[str, bool], profile_roots: set[str]
) -> tuple[dict, int, int]:
    entries: dict[tuple[int, int], dict] = {}
    lines = 0
    duplicates = 0
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            lines += 1
            entry = json.loads(line)
            key = (int(entry["dev"]), int(entry["ino"]))
            if key in entries:
                duplicates += 1
                entries[key] = prefer_entry(
                    entries[key], entry, counted, profile_roots
                )
            else:
                entries[key] = entry
    return entries, lines, duplicates


def categorize(path: str, profile_roots: set[str]) -> str:
    normalized = path.replace(os.sep, "/")
    parts = [part for part in normalized.split("/") if part]
    basename = parts[-1] if parts else ""
    if any(part.endswith(".dSYM") for part in parts):
        return "dsym"
    if "/incremental/" in normalized:
        return "incremental"
    if any(part == ".fingerprint" for part in parts) or basename.endswith(".d"):
        return "fingerprint_depinfo"
    if is_uplift(path, profile_roots):
        return "target_debug_uplift"
    if basename.endswith((".rlib", ".rmeta", ".dylib")):
        return "rlib_rmeta_dylib"
    if basename.endswith(".o"):
        return "loose_object"
    return "unclassified"


def empty_categories() -> dict[str, dict[str, int]]:
    return {name: {"files": 0, "bytes": 0} for name in CATEGORIES}


def diff(args: argparse.Namespace) -> int:
    before_meta = json.load(open(args.before_meta, encoding="utf-8"))
    after_meta = json.load(open(args.after_meta, encoding="utf-8"))
    roots = after_meta.get("roots") or []
    counted = {
        str(root.get("kind")): bool(root.get("counted"))
        for root in roots
        if isinstance(root, dict)
    }
    profile_roots = {
        str(path) for path in (after_meta.get("profile_roots") or [])
    }
    if not profile_roots:
        profile_roots = collect_profile_roots(roots)
    before, before_lines, before_duplicates = load_entries(
        args.before, counted, profile_roots
    )
    after, after_lines, after_duplicates = load_entries(
        args.after, counted, profile_roots
    )

    categories = empty_categories()
    per_root: dict[str, dict[str, int]] = {}
    new_files = new_bytes = 0
    rewritten_files = rewritten_bytes = 0
    removed_files = removed_bytes = 0
    rewritten_by_fields: dict[str, int] = {}
    excluded_new_files = excluded_new_bytes = 0
    excluded_rewritten_files = excluded_rewritten_bytes = 0
    retained_ids: set[tuple[int, int]] = set()

    for root in roots:
        if isinstance(root, dict) and root.get("kind"):
            per_root[str(root["kind"])] = {"files": 0, "bytes": 0}

    for key, entry in after.items():
        is_counted = bool(counted.get(str(entry.get("root")), False))
        previous = before.get(key)
        if previous is None:
            changed = None
        else:
            changed = tuple(
                name
                for name in ("size", "mtime_ns", "ctime_ns")
                if int(previous.get(name, -1)) != int(entry.get(name, -2))
            )
        if not is_counted:
            if previous is None:
                excluded_new_files += 1
                excluded_new_bytes += int(entry["size"])
            elif changed:
                excluded_rewritten_files += 1
                excluded_rewritten_bytes += int(entry["size"])
            continue
        if previous is None:
            new_files += 1
            new_bytes += int(entry["size"])
        elif changed:
            rewritten_files += 1
            rewritten_bytes += int(entry["size"])
            key_name = "+".join(changed)
            rewritten_by_fields[key_name] = rewritten_by_fields.get(key_name, 0) + 1
        else:
            continue
        retained_ids.add(key)
        category = categorize(entry["path"], profile_roots)
        categories[category]["files"] += 1
        categories[category]["bytes"] += int(entry["size"])
        root_kind = str(entry.get("root"))
        if root_kind in per_root:
            per_root[root_kind]["files"] += 1
            per_root[root_kind]["bytes"] += int(entry["size"])

    for key, entry in before.items():
        if not bool(counted.get(str(entry.get("root")), False)):
            continue
        if key not in after:
            removed_files += 1
            removed_bytes += int(entry["size"])

    retained_bytes = sum(
        int(after[key]["size"]) for key in retained_ids if key in after
    )
    payload = {
        "schema": "ferun.scenario-one.manifest-delta/v1",
        "schema_version": 1,
        "arm": args.arm,
        "index": args.index,
        "delta_path": os.path.abspath(args.out),
        "before": os.path.abspath(args.before),
        "before_meta": os.path.abspath(args.before_meta),
        "after": os.path.abspath(args.after),
        "after_meta": os.path.abspath(args.after_meta),
        "before_entry_lines": before_lines,
        "after_entry_lines": after_lines,
        "before_duplicate_identity_entries": before_duplicates,
        "after_duplicate_identity_entries": after_duplicates,
        "before_identity_count": len(before),
        "after_identity_count": len(after),
        "counted_roots": [
            str(r.get("kind")) for r in roots if r.get("counted")
        ],
        "profile_roots": sorted(profile_roots),
        "excluded_read_only_roots": [
            str(r.get("kind")) for r in roots if not r.get("counted")
        ],
        "retained": {
            "files": len(retained_ids),
            "logical_bytes": retained_bytes,
            "new_files": new_files,
            "new_logical_bytes": new_bytes,
            "rewritten_files": rewritten_files,
            "rewritten_logical_bytes": rewritten_bytes,
            "rewritten_by_changed_fields": rewritten_by_fields,
        },
        "removed_before_snapshot_identities": {
            "files": removed_files,
            "logical_bytes": removed_bytes,
        },
        "excluded_read_only_mutations": {
            "new_files": excluded_new_files,
            "new_logical_bytes": excluded_new_bytes,
            "rewritten_files": excluded_rewritten_files,
            "rewritten_logical_bytes": excluded_rewritten_bytes,
        },
        "categories": categories,
        "per_counted_root": per_root,
        "category_precedence": CATEGORY_PRECEDENCE,
        "identity_fields": ["dev", "ino", "mtime_ns", "ctime_ns", "size"],
        "follows_symlinks": False,
        "reads_file_contents": False,
        "hardlinks_collapsed_by_identity": True,
        "logical_bytes_used_as_freed": False,
        "unmeasured": {
            "actual_write_traffic": "unmeasured",
            "physical_allocation": "unmeasured",
            "transient_or_deleted_during_build": "unmeasured",
        },
        "limitations": LIMITATIONS,
    }
    with open(args.out, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return 0


def main() -> int:
    args = parse_args()
    if args.command == "snapshot":
        return snapshot(args)
    return diff(args)


if __name__ == "__main__":
    sys.exit(main())
PY
chmod 0644 "$MANIFEST_HELPER"

# Bounded, fail-closed df accounting.  Every accounting sample syncs first,
# then reads df and the path's actual device until two consecutive reads agree
# on both used KiB and the expected device.  Raw samples, read count and the
# peak-to-peak drift are retained beside the stable value.  A path that never
# stabilizes is a hard failure; there is no single-read fallback.
DF_SAMPLE_PY="$(cat <<'PY'
import argparse
import json
import os
import subprocess
import sys
import time


def read_df(path):
    completed = subprocess.run(
        ["/bin/df", "-kP", path],
        capture_output=True, text=True, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"/bin/df -kP {path!r} exited {completed.returncode}: "
            f"{completed.stderr.strip()}"
        )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if len(lines) < 2:
        raise RuntimeError(f"/bin/df -kP {path!r} produced no filesystem line")
    fields = lines[-1].split()
    if len(fields) < 3:
        raise RuntimeError(f"/bin/df -kP {path!r} has too few fields")
    try:
        used = int(fields[2])
    except ValueError as error:
        raise RuntimeError(
            f"/bin/df -kP {path!r} used column is not an integer: {fields[2]!r}"
        ) from error
    if used < 0:
        raise RuntimeError(f"/bin/df -kP {path!r} reported negative used KiB")
    return fields[0], used


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--expected-device", default="")
    parser.add_argument("--expected-st-dev", default="")
    parser.add_argument("--max-reads", type=int, default=12)
    parser.add_argument("--interval-ms", type=int, default=50)
    args = parser.parse_args(argv)
    if args.max_reads < 2 or args.max_reads > 64:
        raise SystemExit("--max-reads must be between 2 and 64")
    if args.interval_ms < 0 or args.interval_ms > 1000:
        raise SystemExit("--interval-ms must be between 0 and 1000")
    path = os.path.realpath(args.path)
    expected_device = args.expected_device
    expected_st_dev = None
    if args.expected_st_dev:
        try:
            expected_st_dev = int(args.expected_st_dev)
        except ValueError:
            raise SystemExit("--expected-st-dev must be an integer") from None
    if not os.path.isdir(path) or os.path.islink(args.path):
        raise SystemExit(f"df sample path is not an exact real directory: {args.path!r}")

    os.sync()
    samples = []
    devices = []
    stable = False
    error = None
    try:
        for _ in range(args.max_reads):
            device, used = read_df(path)
            st_dev = int(os.stat(path).st_dev)
            if expected_st_dev is not None and st_dev != expected_st_dev:
                raise RuntimeError(
                    f"df sample path device {st_dev} != expected {expected_st_dev}"
                )
            if expected_device and device != expected_device:
                raise RuntimeError(
                    f"df device {device!r} != expected {expected_device!r}"
                )
            samples.append(used)
            devices.append(device)
            if (len(samples) >= 2 and samples[-1] == samples[-2]
                    and devices[-1] == devices[-2]
                    and (not expected_device or devices[-1] == expected_device)
                    and (expected_st_dev is None or st_dev == expected_st_dev)):
                stable = True
                break
            time.sleep(args.interval_ms / 1000.0)
    except (OSError, RuntimeError, subprocess.SubprocessError) as caught:
        error = str(caught)
    if not stable and error is None:
        error = (
            "df did not produce two consecutive equal used KiB readings on "
            "the expected device within the bounded read count"
        )

    payload = {
        "schema": "ferun.scenario-one.df-sample/v1",
        "label": args.label,
        "path": path,
        "ok": stable and error is None,
        "stable": stable,
        "error": error,
        "expected_device": expected_device or (devices[0] if devices else None),
        "expected_st_dev": expected_st_dev,
        "device": devices[-1] if devices else None,
        "samples_used_kib": samples,
        "used_kib": samples[-1] if samples else None,
        "read_count": len(samples),
        "drift_kib": (max(samples) - min(samples)) if samples else None,
        "max_reads": args.max_reads,
        "interval_ms": args.interval_ms,
        "synced_before_sampling": True,
        "consecutive_same_used_required": 2,
        "raw_samples": [
            {"device": device, "used_kib": used}
            for device, used in zip(devices, samples)
        ],
        "note": (
            "sync, then bounded df -kP reads until two consecutive used KiB "
            "values agree on the expected device; unstable is fail-closed"
        ),
    }
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(payload, sort_keys=True))
    return 0 if payload["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

# Verify a disposable APFS volume before any benchmark state is written.  This
# records the raw attach/mount/diskutil/mdutil observations, refuses a system
# volume or another user's mount, installs the two metadata/index sentinels,
# and proves with a bounded probe that the FSEvents source journal stays
# unchanged.  The only mutations are the two sentinels and `mdutil -i off` on
# this disposable volume; no erase, index rebuild, or other disk operation is
# performed.
VOLUME_VERIFY_PY="$(cat <<'PY'
import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

SENTINELS = (".metadata_never_index", os.path.join(".fseventsd", "no_log"))
NOFOLLOW = os.O_NOFOLLOW
DIRECTORY = os.O_DIRECTORY
DISK = re.compile(r"/dev/disk[0-9]+(?:s[0-9]+)*\Z")
HDIUTIL = "/usr/bin/hdiutil"
DISKUTIL_EVIDENCE_FIELDS = (
    "MountPoint",
    "DeviceIdentifier",
    "DeviceNode",
    "FilesystemType",
    "FilesystemName",
    "FilesystemUserVisibleName",
    "FileSystemPersonality",
    "WholeDisk",
    "ParentWholeDisk",
)


def observed_diskutil(report):
    if not isinstance(report, dict):
        return {"value": repr(report)}
    return {field: report.get(field) for field in DISKUTIL_EVIDENCE_FIELDS}


def run(argv):
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError as error:
        return {
            "argv": list(argv),
            "returncode": 127,
            "stdout": "",
            "stderr": str(error),
        }
    return {
        "argv": list(argv),
        "returncode": completed.returncode,
        "stdout": completed.stdout[-16384:],
        "stderr": completed.stderr[-16384:],
    }


# Pure mdutil decision seam.  This is deliberately independent of the volume
# authority (which a separate slice rewrites): it only interprets the documented
# `/usr/bin/mdutil -s` output contract.  A zero exit plus "disabled" or
# "not indexed" in stdout+stderr is the only accepted disabled evidence; a
# non-zero exit is never accepted, even when the text claims success.
def mdutil_reports_disabled(result):
    combined = (result.get("stdout", "") + result.get("stderr", "")).lower()
    return result.get("returncode") == 0 and (
        "disabled" in combined or "not indexed" in combined
    )


def diskutil(path):
    try:
        completed = subprocess.run(
            ["/usr/sbin/diskutil", "info", "-plist", path],
            capture_output=True, check=False,
        )
    except OSError as error:
        return None, {"error": str(error)}
    if completed.returncode != 0:
        return None, {
            "argv": ["/usr/sbin/diskutil", "info", "-plist", path],
            "returncode": completed.returncode,
            "stderr": completed.stderr.decode("utf-8", "replace")[-4096:],
        }
    try:
        value = plistlib.loads(completed.stdout)
    except Exception as error:
        return None, {"error": str(error)}
    return value, {
        "argv": ["/usr/sbin/diskutil", "info", "-plist", path],
        "returncode": 0,
    }


def mount_source(mount):
    completed = subprocess.run(["/sbin/mount"], capture_output=True, text=True, check=True)
    rows = [line for line in completed.stdout.splitlines()
            if " on " in line and line.split(" on ", 1)[1].rsplit(" (", 1)[0] == mount]
    if len(rows) > 1:
        raise ValueError(f"ambiguous live mount at {mount}: observed {rows!r}")
    if rows:
        return rows[0].split(" on ", 1)[0], rows[0]
    return None, None


def whole_disk(*values):
    for value in values:
        if isinstance(value, str):
            match = re.search(r"disk[0-9]+", value)
            if match:
                return match.group(0)
    return None


def identity(info):
    return {
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "mode": int(info.st_mode),
        "nlink": int(info.st_nlink),
        "size": int(info.st_size),
        "mtime_ns": int(info.st_mtime_ns),
    }


def open_dir_nofollow(path, *, trusted=False):
    flags = os.O_RDONLY | DIRECTORY | NOFOLLOW
    if (not path.startswith("/") or os.path.normpath(path) != path or path.startswith("//")
            or any(ord(char) < 32 for char in path)):
        raise ValueError(f"not a canonical absolute directory: {path!r}")
    fd = os.open("/", flags)
    current = "/"
    try:
        for part in ["", *path.split("/")[1:]]:
            if part:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                current = os.path.join(current, part)
            info = os.fstat(fd)
            if trusted:
                if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
                    raise ValueError(
                        f"untrusted directory ancestry: {current!r}; "
                        f"uid={info.st_uid!r} euid={os.geteuid()!r} "
                        f"mode={info.st_mode:o}"
                    )
                # Darwin ACLs may grant rights despite the POSIX mode bits.
                rows = subprocess.check_output(["/bin/ls", "-blde", current], text=True).splitlines()
                if any(not re.fullmatch(r"\s*\d+: (?:user|group):\S+ (?:inherited )?deny [\w,]+", row)
                       for row in rows[1:]):
                    raise ValueError(
                        f"untrusted directory ACL: {current!r}; observed {rows!r}"
                    )
        return fd, identity(info)
    except BaseException:
        os.close(fd)
        raise


def binding_matches(fd, saved):
    try:
        current = identity(os.fstat(fd))
    except OSError:
        return False
    return current["dev"] == saved["dev"] and current["ino"] == saved["ino"]


def key(info):
    return f'{info["dev"]}:{info["ino"]}'


def mounted_entity(entities, mount):
    if not isinstance(entities, list) or not all(isinstance(row, dict) for row in entities):
        raise ValueError(
            f"missing disk-image system-entities: mount={mount!r} "
            f"observed={entities!r}"
        )
    # An APFS attach normally includes unmounted partition/container devices.
    mounted = [row for row in entities if row.get("mount-point") == mount]
    if len(mounted) != 1 or not DISK.fullmatch(str(mounted[0].get("dev-entry", ""))):
        raise ValueError(
            "disk image does not have exactly the requested mounted entity: "
            f"mount={mount!r} mounted={mounted!r} "
            f"entities={[(row.get('dev-entry'), row.get('mount-point')) for row in entities]!r}"
        )
    return mounted[0]["dev-entry"]


def image_rows():
    rows = plistlib.loads(subprocess.check_output([HDIUTIL, "info", "-plist"]))["images"]
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"invalid hdiutil image inventory: observed={rows!r}")
    return rows


def private_parent(args):
    parent = os.path.dirname(args.mount)
    if os.path.dirname(args.image) != parent or args.image != os.path.normpath(args.image):
        raise ValueError(
            "image and mount must share the private parent: "
            f"image={args.image!r} image_parent={os.path.dirname(args.image)!r} "
            f"mount={args.mount!r} mount_parent={parent!r} "
            f"image_canonical={args.image == os.path.normpath(args.image)!r}"
        )
    fd, info = open_dir_nofollow(parent, trusted=True)
    uid = os.fstat(fd).st_uid
    if (uid != os.geteuid() or info["mode"] & 0o077
            or key(info) != args.parent_id):
        os.close(fd)
        raise ValueError(
            "private mount parent binding changed: "
            f"expected {args.parent_id!r} actual {key(info)!r}; "
            f"uid={uid!r} euid={os.geteuid()!r} mode={info['mode']:o}"
        )
    return fd


def backing_identity(args, parent_fd):
    info = os.stat(os.path.basename(args.image), dir_fd=parent_fd, follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or info.st_dev != os.fstat(parent_fd).st_dev):
        raise ValueError(
            "backing image is not a private regular file: "
            f"mode={info.st_mode:o} regular={stat.S_ISREG(info.st_mode)!r} "
            f"nlink={info.st_nlink!r} uid={info.st_uid!r} euid={os.geteuid()!r} "
            f"dev={info.st_dev!r} parent_dev={os.fstat(parent_fd).st_dev!r}"
        )
    return key(identity(info))


def unmounted(args, parent_fd):
    fd = os.open(os.path.basename(args.mount), os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=parent_fd)
    try:
        actual = key(identity(os.fstat(fd)))
        if actual != args.empty_id:
            raise ValueError(
                "mountpoint or image is no longer the saved unattached pair: "
                f"expected_empty_binding={args.empty_id!r} actual_binding={actual!r}"
            )
        entries = os.listdir(fd)
        if entries:
            raise ValueError(
                "mountpoint or image is no longer the saved unattached pair: "
                f"expected_empty_binding={args.empty_id!r} actual_binding={actual!r} "
                f"entries={entries!r}"
            )
        live_source = mount_source(args.mount)[0]
        if live_source is not None:
            raise ValueError(
                "mountpoint or image is no longer the saved unattached pair: "
                f"expected_empty_binding={args.empty_id!r} actual_binding={actual!r} "
                f"live_mount_source={live_source!r}"
            )
        image_paths = [row.get("image-path") for row in image_rows()]
        if args.image in image_paths:
            raise ValueError(
                "mountpoint or image is no longer the saved unattached pair: "
                f"expected_empty_binding={args.empty_id!r} actual_binding={actual!r} "
                f"image_inventory_paths={image_paths!r}"
            )
    finally:
        os.close(fd)


def clone_probe(fd, revalidate):
    # fclonefileat keeps the copy and its removal on the proven directory FD.
    # Fresh, exclusive names avoid following or overwriting existing files.
    from uuid import uuid4
    source = f".cow-probe-{uuid4().hex}"
    clone = source + ".clone"
    revalidate()
    item = os.open(source, os.O_RDWR | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600, dir_fd=fd)
    cloned = False
    try:
        os.write(item, b"ferun scenario one cow probe\n")
        revalidate()
        fclone = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).fclonefileat
        fclone.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        if fclone(item, fd, os.fsencode(clone), 0) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        cloned = True
    finally:
        os.close(item)
        revalidate()
        if cloned:
            os.unlink(clone, dir_fd=fd)
        revalidate()
        os.unlink(source, dir_fd=fd)


def volume_operation(args):
    if args.action == "prepare":
        fd, _ = open_dir_nofollow(args.mount, trusted=True)
        try:
            parent = tempfile.mkdtemp(prefix="private-volume-", dir=args.mount)
            base = os.path.basename(parent)
            child = os.open(base, os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=fd)
            try:
                os.mkdir("apfs", 0o700, dir_fd=child)
                empty = os.stat("apfs", dir_fd=child, follow_symlinks=False)
                print(f"{base} {key(identity(os.fstat(child)))} {key(identity(empty))}")
            finally:
                os.close(child)
        finally:
            os.close(fd)
        return 0

    parent_fd = private_parent(args)
    try:
        if args.action in ("create", "attach"):
            unmounted(args, parent_fd)
            if args.action == "create":
                existing = lstat_at(parent_fd, os.path.basename(args.image))
                if existing is not None:
                    raise ValueError(
                        "refusing to overwrite an existing image: "
                        f"path={args.image!r} observed {existing!r}"
                    )
                subprocess.run([HDIUTIL, "create", "-quiet", "-type", "SPARSE", "-size", args.size,
                                "-fs", "APFS", "-volname", args.volname, args.image], check=True)
                print(backing_identity(args, parent_fd))
            else:
                actual_image_id = backing_identity(args, parent_fd)
                if actual_image_id == args.image_id:
                    subprocess.run([HDIUTIL, "attach", "-plist", "-nobrowse", "-mountpoint",
                                    args.mount, args.image], check=True)
                else:
                    raise ValueError(
                        "backing image changed before attach: "
                        f"expected_image_id={args.image_id!r} "
                        f"actual_image_id={actual_image_id!r}"
                    )
            return 0

        device, mount_id = args.binding.split(" ")
        fd, saved = open_dir_nofollow(args.mount)
        try:
            actual_binding = key(saved)
            if not DISK.fullmatch(device) or actual_binding != mount_id:
                raise ValueError(
                    "saved volume binding changed: "
                    f"expected_device={device!r} expected_binding={mount_id!r} "
                    f"actual_binding={actual_binding!r}"
                )
            if args.action == "clone-probe":
                clone_probe(fd, lambda: volume_authority(args, device, fd, saved))
            else:
                volume_authority(args, device, fd, saved)
        finally:
            # A live FD may keep this volume busy during detach.
            os.close(fd)
        if args.action == "detach":
            subprocess.run([HDIUTIL, "detach", device], check=True)
            unmounted(args, parent_fd)
            reopened = private_parent(args)
            try:
                actual_image_id = backing_identity(args, reopened)
                if actual_image_id != args.image_id:
                    raise ValueError(
                        "backing image changed after detach: "
                        f"expected_image_id={args.image_id!r} "
                        f"actual_image_id={actual_image_id!r}"
                    )
                os.unlink(os.path.basename(args.image), dir_fd=reopened)
            finally:
                os.close(reopened)
        return 0
    finally:
        os.close(parent_fd)


def fsid_int(value):
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def statvfs_fsid(path, fd=None):
    """Return the statvfs f_fsid for a verified directory.

    The measured volume reuses the already-open mount FD (os.fstatvfs).  System
    and Data are opened through the same canonical no-follow directory bracket
    before fstatvfs, so the identity comes from the same kernel object that the
    path resolves to now.  There is no st_dev fallback: an unavailable
    fstatvfs or a missing/unparseable f_fsid fails closed.
    """
    close = fd is None
    if close:
        fd, _ = open_dir_nofollow(path)
    try:
        try:
            info = os.fstatvfs(fd)
        except (AttributeError, OSError) as error:
            raise ValueError(
                f"cannot read statvfs f_fsid for {path}: "
                f"{type(error).__name__}: {error}"
            ) from error
        fsid = fsid_int(getattr(info, "f_fsid", None))
        if fsid is None:
            raise ValueError(
                f"statvfs f_fsid is missing for {path}: "
                f"observed={getattr(info, 'f_fsid', None)!r}"
            )
        return fsid
    finally:
        if close:
            os.close(fd)


def require_backing_identity(actual_image_id, expected_image_id, message):
    """Pure fail-fast guard for the saved backing image identity."""
    if actual_image_id != expected_image_id:
        raise ValueError(
            f"{message}: expected_image_id={expected_image_id!r} "
            f"actual_image_id={actual_image_id!r}"
        )


def require_image_membership(device, mount, images, claims):
    """Pure fail-fast guard for the saved image/mount relationship.

    The same helper runs in the staged live collection (before mount/disk
    probes) and in the replayed decision over collected observations.
    """
    image_matches = len(images)
    claim_matches = len(claims)
    if (len(images) != 1 or claims != images or mounted_entity(
            images[0].get("system-entities"), mount) != device):
        raise ValueError(
            "live mounted entity does not belong uniquely to the saved backing image: "
            f"device={device!r} mount={mount!r} "
            f"image_matches={image_matches} claim_matches={claim_matches} "
            f"images={images!r} claims={claims!r}"
        )
    unexpected_mounts = [
        (row.get("dev-entry"), row.get("mount-point"))
        for row in images[0]["system-entities"]
        if row.get("mount-point") not in (None, mount)
    ]
    if unexpected_mounts:
        raise ValueError(
            "private image has an unexpected additional mounted volume: "
            f"observed {unexpected_mounts!r}"
        )


def collect_volume_authority(args, device, mount_fd, saved):
    """Collect the live volume observations for the pure decision seam.

    Every filesystem, process and FD read lives here.  The returned mapping is
    plain data: the decision below performs no I/O and can be replayed from
    captured evidence without mounting anything.  The initial backing identity
    and the image membership are validated with the same pure helpers the
    decision uses, before any inventory, mount or disk probe runs, so a changed
    image or a foreign mount fails fast with the original ordering.
    """
    parent_fd = private_parent(args)
    try:
        actual_image_id = backing_identity(args, parent_fd)
        require_backing_identity(
            actual_image_id, args.image_id,
            "saved backing image identity changed",
        )
        rows = image_rows()
        images = [row for row in rows if row.get("image-path") == args.image]
        claims = [row for row in rows if any(
            item.get("dev-entry") == device or item.get("mount-point") == args.mount
            for item in row.get("system-entities", []))]
        require_image_membership(device, args.mount, images, claims)
        source, mount_line = mount_source(args.mount)
        info, info_raw = diskutil(args.mount)
        root, root_raw = diskutil("/")
        data, data_raw = diskutil("/System/Volumes/Data")
        reports = (
            (args.mount, info, info_raw),
            ("/", root, root_raw),
            ("/System/Volumes/Data", data, data_raw),
        )
        # The measured volume shares the saved mount FD.  System and Data use
        # the same nofollow-verified path bracket.  f_fsid is the filesystem
        # identity; st_dev stays the path/FD identity and accounting value.
        fsids = {args.mount: statvfs_fsid(args.mount, mount_fd)}
        for path in ("/", "/System/Volumes/Data"):
            fsids[path] = statvfs_fsid(path)
        st_devs = {args.mount: int(saved["dev"])}
        for path in ("/", "/System/Volumes/Data"):
            st_devs[path] = int(os.stat(path).st_dev)
        node_observations = {}
        for path, report, _ in reports:
            node = None
            if isinstance(report, dict):
                identifier = report.get("DeviceIdentifier")
                if isinstance(identifier, str):
                    node = f"/dev/{identifier}"
            blocked = False
            rdev = None
            if isinstance(node, str) and DISK.fullmatch(node):
                try:
                    device_info = os.stat(node, follow_symlinks=False)
                except OSError:
                    device_info = None
                if device_info is not None:
                    blocked = stat.S_ISBLK(device_info.st_mode)
                    rdev = int(device_info.st_rdev)
            node_observations[path] = {
                "node": node,
                "DeviceNode": report.get("DeviceNode") if isinstance(report, dict) else None,
                "block": blocked,
                "rdev": rdev,
            }
        # A lookup relative to the old parent FD alone misses pathname replacement.
        current, _ = open_dir_nofollow(args.mount)
        try:
            actual_image_id_after = backing_identity(args, parent_fd)
            current_info = os.fstat(current)
            current_binding = key(identity(current_info))
            current_matches = binding_matches(current, saved)
            current_uid = int(current_info.st_uid)
            writable = os.access(args.mount, os.W_OK)
            mount_fd_matches = binding_matches(mount_fd, saved)
        finally:
            os.close(current)
        return {
            "mount": args.mount,
            "image": args.image,
            "image_id": args.image_id,
            "device": device,
            "saved": saved,
            "euid": os.geteuid(),
            "actual_image_id": actual_image_id,
            "actual_image_id_after": actual_image_id_after,
            "images": images,
            "claims": claims,
            "source": source,
            "mount_line": mount_line,
            "reports": reports,
            "fsids": fsids,
            "st_devs": st_devs,
            "nodes": node_observations,
            "mount_fd_matches": mount_fd_matches,
            "current": {
                "binding": current_binding,
                "matches": current_matches,
                "uid": current_uid,
                "writable": writable,
            },
        }
    finally:
        os.close(parent_fd)


def volume_authority_decision(observations):
    """Pure, fail-closed decision over collected volume observations.

    This is the production authority comparison.  It never opens a path, calls
    a subprocess or reads a device; the hosted replay feeds it the same plain
    mapping built from captured evidence.  Three filesystem identities are
    compared by their statvfs f_fsid; st_dev is retained only for the path/FD
    binding and accounting returned to the caller.
    """
    mount = observations["mount"]
    device = observations["device"]
    require_backing_identity(
        observations["actual_image_id"], observations["image_id"],
        "saved backing image identity changed",
    )
    require_image_membership(
        device, mount, observations["images"], observations["claims"]
    )
    source = observations["source"]
    mount_line = observations["mount_line"]
    nodes = []
    fsids = []
    wholes = []
    for path, report, report_raw in observations["reports"]:
        observed = observed_diskutil(report)
        if not isinstance(report, dict) or report.get("MountPoint") != path:
            raise ValueError(
                f"no exact diskutil mount identity for {path}: "
                f"observed {json.dumps(observed, sort_keys=True, default=repr)} "
                f"raw {json.dumps(report_raw, sort_keys=True, default=repr)}"
            )
        node = f'/dev/{report.get("DeviceIdentifier")}'
        if not DISK.fullmatch(node) or report.get("DeviceNode") != node:
            raise ValueError(
                f"no diskutil device identity for {path}: "
                f"expected_node={node!r} "
                f"observed DeviceIdentifier={report.get('DeviceIdentifier')!r} "
                f"DeviceNode={report.get('DeviceNode')!r}"
            )
        # macOS 26 omits FileSystemPersonality from `diskutil info
        # -plist`; FilesystemType is the authoritative APFS key. Missing,
        # differently-cased, or otherwise wrong values fail closed.
        filesystem_type = report.get("FilesystemType")
        if filesystem_type != "apfs":
            raise ValueError(
                f"not an APFS volume: {path}; "
                f"FilesystemType={filesystem_type!r}; "
                f"observed {json.dumps(observed, sort_keys=True, default=repr)}"
            )
        fsid = observations["fsids"].get(path)
        node_observation = observations["nodes"].get(path, {})
        if fsid is None:
            raise ValueError(
                f"filesystem statvfs f_fsid is missing for {path}: "
                f"observed {observations['fsids'].get(path)!r}"
            )
        if not node_observation.get("block") or node_observation.get("rdev") != fsid:
            raise ValueError(
                f"diskutil device does not match the filesystem f_fsid for {path}: "
                f"node={node!r} block={node_observation.get('block')!r} "
                f"st_rdev={node_observation.get('rdev')!r} "
                f"filesystem_f_fsid={fsid!r}"
            )
        nodes.append((node, observations["st_devs"][path]))
        fsids.append(fsid)
        wholes.append(whole_disk(node))
    if (source != device or nodes[0][0] != device or len({node for node, _ in nodes}) != 3
            or len(set(fsids)) != 3 or wholes[0] in wholes[1:]):
        raise ValueError(
            "disposable mount is not distinct from System and Data: "
            f"mount_source={source!r} device={device!r} "
            f"nodes={nodes!r} fsids={fsids!r} whole_disks={wholes!r}"
        )
    require_backing_identity(
        observations["actual_image_id_after"], observations["image_id"],
        "mount path does not match the saved writable nofollow directory",
    )
    if not observations["mount_fd_matches"]:
        raise ValueError(
            "mount path does not match the saved writable nofollow directory: "
            f"saved_binding={key(observations['saved'])!r} mount_fd_matches=False"
        )
    current = observations["current"]
    if not current["matches"]:
        raise ValueError(
            "mount path does not match the saved writable nofollow directory: "
            f"saved_binding={key(observations['saved'])!r} "
            f"actual_binding={current['binding']!r}"
        )
    if current["uid"] != observations["euid"]:
        raise ValueError(
            "mount path does not match the saved writable nofollow directory: "
            f"actual_uid={current['uid']!r} euid={observations['euid']!r}"
        )
    if not current["writable"]:
        raise ValueError(
            "mount path does not match the saved writable nofollow directory: "
            f"path={mount!r} writable=False "
            f"uid={current['uid']!r} euid={observations['euid']!r}"
        )
    _mount, info, info_raw = observations["reports"][0]
    return {
        "source": source,
        "mount_line": mount_line,
        "info": info,
        "info_raw": info_raw,
        "nodes": nodes,
        "fsids": fsids,
        "wholes": wholes,
    }


def volume_authority(args, device, mount_fd, saved):
    return volume_authority_decision(
        collect_volume_authority(args, device, mount_fd, saved)
    )


def fixture_directories(measured_dev, exclusions, requests, create=False):
    def beneath(path, root):
        return path == root or path.startswith(root + "/")

    def inspect(anchor, expected, path, allow_missing, make):
        folded = path.casefold()
        if (not path or os.path.normpath(path) != path or not beneath(path, anchor)
                or any(ord(char) < 32 for char in path)
                or any(beneath(folded, denied.casefold()) or beneath(denied.casefold(), folded)
                       for denied in exclusions)):
            raise ValueError(
                f"fixture write path outside its allowed scope: path={path!r} "
                f"anchor={anchor!r} exclusions={exclusions!r}"
            )
        fd, saved = open_dir_nofollow(anchor)
        try:
            if key(saved) != expected or str(saved["dev"]) == measured_dev:
                raise ValueError(
                    f"fixture write anchor changed or is measured: anchor={anchor!r} "
                    f"expected={expected!r} actual={key(saved)!r} "
                    f"dev={saved['dev']!r} measured_dev={measured_dev!r}"
                )
            for part in path[len(anchor):].strip("/").split("/") if path != anchor else ():
                try:
                    child = os.open(part, os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    if not allow_missing:
                        raise
                    if not make:
                        return None
                    os.mkdir(part, 0o700, dir_fd=fd)
                    child = os.open(part, os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
                saved = identity(os.fstat(fd))
                if str(saved["dev"]) != expected.split(":", 1)[0]:
                    raise ValueError(
                        f"fixture write path changed devices: path={path!r} "
                        f"expected_dev={expected.split(':', 1)[0]!r} "
                        f"actual_dev={saved['dev']!r}"
                    )
            reopened, current = open_dir_nofollow(path)
            os.close(reopened)
            if key(current) != key(saved):
                raise ValueError(
                    f"fixture write path changed during nofollow walk: path={path!r} "
                    f"expected={key(saved)!r} actual={key(current)!r}"
                )
            return {"path": path, **current}
        finally:
            os.close(fd)

    if not requests:
        raise ValueError("no required fixture write paths")
    for anchor, expected, path, missing in requests:
        inspect(anchor, expected, path, create and missing == "create", False)
    return sorted((inspect(anchor, expected, path, create and missing == "create", True)
                   for anchor, expected, path, missing in requests), key=lambda row: row["path"])


def lstat_at(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except OSError:
        return None


def create_sentinel_file(directory, name, payload):
    existing = lstat_at(directory, name)
    if existing is not None:
        if not stat.S_ISREG(existing.st_mode) or stat.S_ISLNK(existing.st_mode):
            raise ValueError(
                f"sentinel is not a regular file: name={name!r} "
                f"mode={existing.st_mode:o} "
                f"regular={stat.S_ISREG(existing.st_mode)!r} "
                f"symlink={stat.S_ISLNK(existing.st_mode)!r}"
            )
        return {
            "path": name,
            "created": False,
            "identity": identity(existing),
            "sha256": None,
        }
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW,
        0o644,
        dir_fd=directory,
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            info = os.fstat(stream.fileno())
    except Exception:
        try:
            os.unlink(name, dir_fd=directory)
        except OSError:
            pass
        raise
    return {
        "path": name,
        "created": True,
        "identity": identity(info),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def install_sentinels(mount_fd, revalidate):
    meta = create_sentinel_file(
        mount_fd, ".metadata_never_index",
        b"ferun scenario-one disposable volume sentinel\n",
    )
    events_info = lstat_at(mount_fd, ".fseventsd")
    if events_info is None:
        revalidate()
        os.mkdir(".fseventsd", 0o700, dir_fd=mount_fd)
    elif not stat.S_ISDIR(events_info.st_mode) or stat.S_ISLNK(events_info.st_mode):
        raise ValueError(
            ".fseventsd is not a real directory: "
            f"mode={events_info.st_mode:o} "
            f"dir={stat.S_ISDIR(events_info.st_mode)!r} "
            f"symlink={stat.S_ISLNK(events_info.st_mode)!r}"
        )
    events_fd = os.open(
        ".fseventsd", os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=mount_fd
    )
    try:
        revalidate()
        events_dev = os.fstat(events_fd).st_dev
        mount_dev = os.fstat(mount_fd).st_dev
        if events_dev != mount_dev:
            raise ValueError(
                ".fseventsd is on a different volume: "
                f"events_dev={events_dev!r} mount_dev={mount_dev!r}"
            )
        no_log = create_sentinel_file(
            events_fd, "no_log",
            b"ferun scenario-one disposable volume sentinel\n",
        )
    finally:
        os.close(events_fd)
    return [meta, dict(no_log, path=".fseventsd/no_log")]


def snapshot_fsevents(mount_fd):
    info = lstat_at(mount_fd, ".fseventsd")
    if info is None or not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return None, None
    events_fd = os.open(
        ".fseventsd", os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=mount_fd
    )
    try:
        rows = []
        no_log = None
        for name in sorted(os.listdir(events_fd)):
            child = lstat_at(events_fd, name)
            if child is None:
                continue
            item = {"name": name}
            item.update(identity(child))
            if name == "no_log":
                no_log = item
                continue
            rows.append(item)
    finally:
        os.close(events_fd)
    return rows, no_log


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--mount", required=True)
    parser.add_argument("--label")
    parser.add_argument("--attach-log")
    parser.add_argument("--out")
    parser.add_argument("--action", default="verify",
                        choices=("prepare", "create", "attach", "verify", "check", "detach",
                                 "clone-probe", "directory-id", "fixture-paths"))
    parser.add_argument("--image", default="")
    parser.add_argument("--image-id", default="")
    parser.add_argument("--parent-id", default="")
    parser.add_argument("--empty-id", default="")
    parser.add_argument("--binding", default="")
    parser.add_argument("--size")
    parser.add_argument("--volname")
    parser.add_argument("--measured-dev")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--path", nargs=4, action="append", default=[])
    parser.add_argument("--create-dirs", action="store_true")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args(argv)
    authority_errors = (OSError, ValueError, KeyError, TypeError, AttributeError,
                        subprocess.SubprocessError, plistlib.InvalidFileException)
    if args.action != "verify":
        try:
            if args.action == "directory-id":
                fd, current = open_dir_nofollow(args.mount)
                os.close(fd)
                print(key(current))
                return 0
            if args.action == "fixture-paths":
                rows = fixture_directories(args.measured_dev, args.exclude, args.path, args.create_dirs)
                print(json.dumps({"schema": "ferun.scenario-one.fixture-paths/v1",
                                  "path_count": len(rows), "nonempty": bool(rows),
                                  "entries": rows, "follows_symlinks": False}))
                return 0
            return volume_operation(args)
        except authority_errors as error:
            print(f"volume {args.action} refused: {error}", file=sys.stderr)
            return 3
    mount = args.mount
    errors = []
    attached = b""
    attach_devices = []
    mount_fd = None
    saved = info = diskutil_raw = {}
    device = source = mount_line = st_dev = root_st_dev = data_st_dev = None
    fsid = root_fsid = data_fsid = None
    root_device = data_device = mount_whole = owner_uid = None
    excluded_wholes = []
    try:
        with open(args.attach_log, "rb") as stream:
            attached = stream.read()
        entities = plistlib.loads(attached)["system-entities"]
        device = mounted_entity(entities, mount)
        attach_devices = sorted({row["dev-entry"] for row in entities if "dev-entry" in row})
        mount_fd, saved = open_dir_nofollow(mount)
        authority = volume_authority(args, device, mount_fd, saved)
        source = authority["source"]
        mount_line = authority["mount_line"]
        info = authority["info"]
        diskutil_raw = authority["info_raw"]
        nodes = authority["nodes"]
        fsids = authority["fsids"]
        groups = authority["wholes"]
        (_, st_dev), (root_device, root_st_dev), (data_device, data_st_dev) = nodes
        fsid, root_fsid, data_fsid = fsids
        mount_whole, *excluded_wholes = groups
        owner_uid = os.fstat(mount_fd).st_uid
    except authority_errors as error:
        errors.append(f"disposable volume authority did not verify: {error}")
        if mount_fd is not None:
            os.close(mount_fd)

    payload = {
        "schema": "ferun.scenario-one.volume-verification/v1",
        "label": args.label,
        "ok": False,
        "errors": errors,
        "aborted_before_mutation": bool(errors),
        "mount": mount,
        "source_device": source,
        "mount_line": mount_line,
        "st_dev": st_dev,
        "system_st_dev": root_st_dev,
        "data_st_dev": data_st_dev,
        "fsid": fsid,
        "system_fsid": root_fsid,
        "data_fsid": data_fsid,
        "filesystem_identity_basis": "statvfs f_fsid",
        "non_system_identity": not errors,
        "owner_uid": owner_uid,
        "euid": os.geteuid(),
        "owner_matches_euid": owner_uid == os.geteuid(),
        "filesystem_personality": info.get("FileSystemPersonality"),
        "diskutil_device_identifier": info.get("DeviceIdentifier"),
        "system_device_identifier": root_device.removeprefix("/dev/") if root_device else None,
        "data_device_identifier": data_device.removeprefix("/dev/") if data_device else None,
        "mount_whole_disk": mount_whole,
        "excluded_whole_disks": sorted(excluded_wholes),
        "diskutil": info,
        "diskutil_raw": diskutil_raw,
        "attach_log": args.attach_log,
        "attach_log_devices": sorted(set(attach_devices)),
        "attach_log_has_mountpoint": device is not None,
        "attach_log_sha256": hashlib.sha256(attached).hexdigest() if attached else None,
        "image": args.image,
        "image_id": args.image_id,
        "saved_binding": None,
        "binding_revalidated_before_mdutil": False,
        "sentinels": [],
        "sentinels_required": list(SENTINELS),
        "mdutil_before": None,
        "mdutil_off": None,
        "mdutil_after": None,
        "mdutil_disabled": False,
        "source_fsevents_journal_probe": {
            "attempted": bool(args.probe),
            "feasible": False,
            "observation": "not_observed",
            "conclusion": "inconclusive",
            "proven_globally": False,
            "scope": "bounded-1s-observation-only",
            "no_log_before": None,
            "no_log_after": None,
            "no_log_unchanged": None,
        },
        "source_journal_probe_feasible": False,
        "source_journal_unchanged": None,
        "source_journal_conclusion": "inconclusive",
        "source_journal_proven_globally": False,
        "no_erase_or_index_rebuild": True,
        "mutations": [],
    }
    def finish():
        with open(args.out, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
        print(json.dumps(payload, sort_keys=True))
        return 0 if payload["ok"] else 3

    if errors:
        return finish()

    def revalidate():
        volume_authority(args, device, mount_fd, saved)

    def mdutil(*argv):
        revalidate()
        result = run([*argv, mount])
        revalidate()
        return result

    payload["saved_binding"] = saved
    try:
        revalidate()
        payload["aborted_before_mutation"] = False
        try:
            payload["sentinels"] = install_sentinels(mount_fd, revalidate)
            payload["mutations"].append(
                "created .metadata_never_index and .fseventsd/no_log sentinels"
            )
        except (OSError, ValueError) as error:
            errors.append(f"cannot install metadata/index sentinels: {error}")
        if errors:
            pass
        else:
            revalidate()
            payload["binding_revalidated_before_mdutil"] = True
            mdutil_before = mdutil("/usr/bin/mdutil", "-s")
            payload["mdutil_before"] = mdutil_before
            already_disabled = mdutil_reports_disabled(mdutil_before)
            mdutil_off = None
            mdutil_after = mdutil_before
            if not already_disabled:
                mdutil_off = mdutil("/usr/bin/mdutil", "-i", "off")
                if mdutil_off["returncode"] != 0 and shutil.which("sudo"):
                    mdutil_off = mdutil("/usr/bin/sudo", "-n", "/usr/bin/mdutil", "-i", "off")
                mdutil_after = mdutil("/usr/bin/mdutil", "-s")
                payload["mutations"].append(
                    "disabled Spotlight indexing on this disposable volume only"
                )
            payload["mdutil_off"] = mdutil_off
            payload["mdutil_after"] = mdutil_after
            mdutil_disabled = mdutil_reports_disabled(mdutil_after)
            payload["mdutil_disabled"] = mdutil_disabled
            if not mdutil_disabled:
                errors.append(
                    "mdutil -s did not successfully report disabled/not indexed"
                )

        probe = payload["source_fsevents_journal_probe"]
        if args.probe and not errors:
            revalidate()
            before, no_log_before = snapshot_fsevents(mount_fd)
            probe["no_log_before"] = no_log_before
            if before is None:
                probe["reason"] = "no .fseventsd directory to observe"
            else:
                revalidate()
                try:
                    probe_fd = os.open(".ferun-volume-probe",
                                       os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW,
                                       0o600, dir_fd=mount_fd)
                except OSError as error:
                    probe["reason"] = f"probe failed: {error}"
                else:
                    with os.fdopen(probe_fd, "wb") as stream:
                        stream.write(b"bounded source-journal probe\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                        time.sleep(1.0)
                        revalidate()
                        current = os.stat(".ferun-volume-probe", dir_fd=mount_fd, follow_symlinks=False)
                        expected_probe = key(identity(os.fstat(stream.fileno())))
                        actual_probe = key(identity(current))
                        if actual_probe != expected_probe:
                            raise ValueError(
                                "journal probe path was replaced; refusing unlink: "
                                f"expected={expected_probe!r} actual={actual_probe!r}"
                            )
                        os.unlink(".ferun-volume-probe", dir_fd=mount_fd)
                    after, no_log_after = snapshot_fsevents(mount_fd)
                    probe["no_log_after"] = no_log_after
                    probe["feasible"] = True
                    probe["observation"] = "unchanged" if before == after else "changed"
                    probe["journal_unchanged"] = before == after
                    probe["no_log_unchanged"] = no_log_before == no_log_after and no_log_before is not None
                    if before != after:
                        errors.append("FSEvents journal changed during bounded observation")
                    if not probe["no_log_unchanged"]:
                        errors.append("no_log sentinel changed during bounded observation")
        payload["source_journal_probe_feasible"] = probe["feasible"]
        payload["source_journal_unchanged"] = probe.get("journal_unchanged")
        payload["source_journal_conclusion"] = "inconclusive"

        revalidate()
    except authority_errors as error:
        errors.append(f"volume mutation stopped: {error}")
    finally:
        os.close(mount_fd)

    payload["errors"] = errors
    payload["ok"] = not errors
    return finish()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

# Full nofollow stat manifest for the measured volume around hosted fixtures.
# Paths are relative to the manifest root.  The before/after comparison is
# exact on path/type/dev/ino/size/mtime_ns/nlink; a difference is persisted and
# fails even when df happens to be equal.
FIXTURE_MANIFEST_PY="$(cat <<'PY'
import argparse
import json
import os
import stat
import sys


def entries(root):
    rows = []
    stack = [""]
    while stack:
        relative = stack.pop()
        directory = os.path.join(root, relative) if relative else root
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as error:
            raise SystemExit(f"manifest walk failed at {directory!r}: {error}") from error
        for child in children:
            path = os.path.join(directory, child.name)
            rel = os.path.join(relative, child.name) if relative else child.name
            try:
                info = os.lstat(path)
            except OSError as error:
                raise SystemExit(f"manifest lstat failed at {path!r}: {error}") from error
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                kind = "symlink"
            elif stat.S_ISDIR(mode):
                kind = "dir"
            elif stat.S_ISREG(mode):
                kind = "file"
            else:
                kind = "other"
            rows.append({
                "path": rel,
                "type": kind,
                "dev": int(info.st_dev),
                "ino": int(info.st_ino),
                "size": int(info.st_size),
                "mtime_ns": int(info.st_mtime_ns),
                "nlink": int(info.st_nlink),
            })
            if kind == "dir":
                stack.append(rel)
    rows.sort(key=lambda item: item["path"])
    return rows


def load(path):
    with open(path, encoding="utf-8") as stream:
        document = json.load(stream)
    if (not isinstance(document, dict)
            or document.get("schema") != "ferun.scenario-one.fixture-manifest/v1"
            or not isinstance(document.get("entries"), list)
            or not isinstance(document.get("root_dev"), int)
            or not isinstance(document.get("root_ino"), int)):
        raise SystemExit(f"invalid or unbound fixture manifest: {path!r}")
    return document


def main(argv):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--root", required=True)
    snap.add_argument("--out", required=True)
    snap.add_argument("--label", required=True)
    snap.add_argument("--require-path", action="append", default=[])
    diff = sub.add_parser("diff")
    diff.add_argument("--before", required=True)
    diff.add_argument("--after", required=True)
    diff.add_argument("--out", required=True)
    diff.add_argument("--require-path", action="append", default=[])
    args = parser.parse_args(argv)

    def missing_required(rows, required):
        present = {row["path"] for row in rows}
        missing = []
        for item in required:
            prefix = item.rstrip("/")
            if item not in present and not any(
                    path.startswith(prefix + "/") for path in present):
                missing.append(item)
        return sorted(set(missing))

    if args.command == "snapshot":
        root = os.path.realpath(args.root)
        if root != args.root or not os.path.isdir(root) or os.path.islink(args.root):
            raise SystemExit(f"manifest root is not an exact real directory: {args.root!r}")
        rows = entries(root)
        if not rows:
            raise SystemExit("fixture manifest is empty; an empty root cannot prove integrity")
        root_info = os.stat(root)
        if {row["dev"] for row in rows} != {int(root_info.st_dev)}:
            raise SystemExit("fixture manifest entries are not bound to the root device")
        missing = missing_required(rows, args.require_path)
        if missing:
            raise SystemExit(f"fixture manifest missing required paths: {missing}")
        payload = {
            "schema": "ferun.scenario-one.fixture-manifest/v1",
            "version": 1,
            "label": args.label,
            "root": root,
            "root_dev": int(root_info.st_dev),
            "root_ino": int(root_info.st_ino),
            "entry_count": len(rows),
            "entries": rows,
            "required_paths": sorted(set(args.require_path)),
            "required_paths_present": True,
            "empty_manifest": False,
            "follows_symlinks": False,
            "fields": ["path", "type", "dev", "ino", "size", "mtime_ns", "nlink"],
        }
        with open(args.out, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return 0

    before = load(args.before)
    after = load(args.after)
    left = {row["path"]: row for row in before["entries"]}
    right = {row["path"]: row for row in after["entries"]}
    if not left or not right:
        raise SystemExit("fixture manifest diff has an empty side; refusing to pass")
    if (before.get("root_dev"), before.get("root_ino")) != (
            after.get("root_dev"), after.get("root_ino")):
        raise SystemExit("fixture manifest root identity changed")
    before_root_dev = before.get("root_dev")
    after_root_dev = after.get("root_dev")
    right_devs = {row.get("dev") for row in right.values()}
    if right_devs != {after_root_dev}:
        raise SystemExit("fixture manifest entries are not bound to one device")
    missing_before = missing_required(
        list(left.values()), list(before.get("required_paths") or [])
    )
    missing_after = missing_required(
        list(right.values()), list(after.get("required_paths") or [])
    )
    missing_now = missing_required(list(right.values()), args.require_path)
    if missing_before or missing_after or missing_now:
        raise SystemExit(
            "fixture manifest required paths missing: "
            f"{missing_before + missing_after + missing_now}"
        )
    fields = ("type", "dev", "ino", "size", "mtime_ns", "nlink")
    added = sorted(set(right) - set(left))
    removed = sorted(set(left) - set(right))
    changed = []
    for path in sorted(set(left) & set(right)):
        delta = {
            field: [left[path].get(field), right[path].get(field)]
            for field in fields
            if left[path].get(field) != right[path].get(field)
        }
        if delta:
            changed.append({"path": path, "changes": delta})
    equal = not added and not removed and not changed
    payload = {
        "schema": "ferun.scenario-one.fixture-manifest-diff/v1",
        "version": 1,
        "before": os.path.abspath(args.before),
        "after": os.path.abspath(args.after),
        "before_label": before.get("label"),
        "after_label": after.get("label"),
        "root_dev": before_root_dev,
        "entry_devices": sorted(right_devs),
        "required_paths": sorted(set(args.require_path)),
        "empty_side": False,
        "before_entry_count": len(left),
        "after_entry_count": len(right),
        "equal": equal,
        "added": added[:500],
        "removed": removed[:500],
        "changed": changed[:500],
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "fields": list(fields),
        "follows_symlinks": False,
    }
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return 0 if equal else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY
)"

stat_size() { stat -f '%z' "$1"; }
free_mib() { df -kP "$1" | awk 'NR==2 {printf "%d", $4 / 1024}'; }
df_used_stable() {
  local path="$1" label="$2" expected_device="${3:-${ACCOUNTING_EXPECTED_DEVICE:-}}"
  local expected_st_dev="${4:-${ACCOUNTING_EXPECTED_ST_DEV:-}}"
  local out="$REPORT_DIR/df/sample-$label.json"
  local args=(--path "$path" --out "$out" --label "$label"
    --max-reads "${DF_MAX_READS:-12}" --interval-ms "${DF_INTERVAL_MS:-50}")
  if [ -n "$expected_device" ]; then args+=(--expected-device "$expected_device"); fi
  if [ -n "$expected_st_dev" ]; then args+=(--expected-st-dev "$expected_st_dev"); fi
  if ! "$PYTHON" -c "$DF_SAMPLE_PY" "${args[@]}" \
    > "$RAW_DIR/logs/df-sample-$label.stdout.json" \
    2> "$RAW_DIR/logs/df-sample-$label.log"; then
    note "df sample $label did not stabilize on the expected device; fail-closed"
    return 3
  fi
  "$PYTHON" - "$out" "$REPORT_DIR/df/samples.jsonl" <<'PY'
import json, sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, sort_keys=True) + "\n")
print(payload["used_kib"])
PY
}
used_kib() { df_used_stable "$1" "${2:-used-kib}" "${3:-}" "${4:-}"; }

verify_apfs_volume() {
  local label="$1" attach_log="$2" out evidence
  shift 2
  out="$REPORT_DIR/volumes/$label.json"
  mkdir -p "$REPORT_DIR/volumes"
  local probe_arg=()
  [ "${VOLUME_PROBE:-1}" = "1" ] && probe_arg=(--probe)
  if ! evidence="$("$PYTHON" -c "$VOLUME_VERIFY_PY" "$@" \
    --label "$label" --attach-log "$attach_log" --out "$out" "${probe_arg[@]}" \
    2> "$RAW_DIR/logs/volume-$label.log")"; then
    cat "$RAW_DIR/logs/volume-$label.log" >&2 || true
    fail_arm "disposable APFS volume $label failed attach/device/ownership/index verification; no benchmark state was written; evidence=$out log=$RAW_DIR/logs/volume-$label.log"
  fi
  printf '%s\n' "$evidence" > "$RAW_DIR/logs/volume-$label.stdout.json"
  VOLUME_BINDING="$("$PYTHON" -c 'import json,sys; doc=json.load(sys.stdin); b=doc["saved_binding"]; print(doc["source_device"], "%s:%s" % (b["dev"], b["ino"]))' <<< "$evidence")" ||
    fail_arm "missing saved $label binding: evidence=$out stdout=$RAW_DIR/logs/volume-$label.stdout.json"
  ACCOUNTING_EXPECTED_DEVICE="${VOLUME_BINDING%% *}"
  ACCOUNTING_EXPECTED_ST_DEV="${VOLUME_BINDING#* }"
  ACCOUNTING_EXPECTED_ST_DEV="${ACCOUNTING_EXPECTED_ST_DEV%%:*}"
  log "verified disposable APFS $label device=$ACCOUNTING_EXPECTED_DEVICE st_dev=$ACCOUNTING_EXPECTED_ST_DEV owner=$(id -u)"
}

fixture_manifest_snapshot() {
  local root="$1" out="$2" label="$3"
  shift 3
  local require_args=()
  local item
  for item in "$@"; do
    require_args+=(--require-path "$item")
  done
  mkdir -p "$(dirname "$out")"
  "$PYTHON" -c "$FIXTURE_MANIFEST_PY" snapshot \
    --root "$root" --out "$out" --label "$label" "${require_args[@]}" \
    > "$RAW_DIR/logs/fixture-manifest-$label.stdout.json" \
    2> "$RAW_DIR/logs/fixture-manifest-$label.log" ||
    fail_arm "fixture nofollow manifest snapshot failed for $label: out=$out log=$RAW_DIR/logs/fixture-manifest-$label.log"
}

fixture_path_identities() {
  local label="$1" phase="$2"
  shift 2
  [ "$#" -gt 0 ] ||
    fail_arm "fixture path identity snapshot $label/$phase received no paths"
  local out="$REPORT_DIR/manifests/fixture-paths-$label-$phase.json"
  "$PYTHON" - "$out" "$@" <<'PY'
import json, os, stat, sys
out = sys.argv[1]
paths = sys.argv[2:]
rows = []
for path in paths:
    if not path:
        raise SystemExit("empty fixture path")
    canonical = os.path.realpath(path)
    if canonical != path:
        raise SystemExit(f"fixture path is not canonical: {path!r} -> {canonical!r}")
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise SystemExit(f"fixture path is not a real directory: {path!r}")
    rows.append({
        "path": path,
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "mode": int(info.st_mode),
        "nlink": int(info.st_nlink),
        "mtime_ns": int(info.st_mtime_ns),
    })
rows.sort(key=lambda item: item["path"])
payload = {
    "schema": "ferun.scenario-one.fixture-paths/v1",
    "path_count": len(rows),
    "nonempty": bool(rows),
    "entries": rows,
    "follows_symlinks": False,
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

fixture_paths_guard_begin() {
  local label="$1" home="$2" tmp="$3" cargo_home="$4" target="$5" build="$6"
  shift 6
  FIXTURE_PATH_GUARD_ACTIVE=0
  FIXTURE_PATH_GUARD_LABEL="$label"
  FIXTURE_HOSTED_HOME="$home"
  FIXTURE_HOSTED_TMP="$tmp"
  FIXTURE_HOSTED_CARGO_HOME="$cargo_home"
  FIXTURE_HOSTED_TARGET="$target"
  FIXTURE_HOSTED_BUILD="$build"
  FIXTURE_PATH_GUARD_ARGS=(
    --path "$FIXTURE_MOUNT" "${FIXTURE_BINDING#* }" "$FIXTURE_MOUNT" required
    --path "$FIXTURE_MOUNT" "${FIXTURE_BINDING#* }" "$home" create
    --path "$FIXTURE_MOUNT" "${FIXTURE_BINDING#* }" "$tmp" create
    --path "$REAL_HOME" "$FIXTURE_REAL_HOME_ID" "$cargo_home" create
    --path "$RUNNER_TEMP_REAL" "$FIXTURE_RUNNER_TEMP_ID" "$target" create
    --path "$RUNNER_TEMP_REAL" "$FIXTURE_RUNNER_TEMP_ID" "$build" create
    --path "$REAL_HOME" "$FIXTURE_REAL_HOME_ID" "$A_SRC" required
    --path "$RUNNER_TEMP_REAL" "$FIXTURE_RUNNER_TEMP_ID" "$REPORT_DIR" required
    --path "$RUNNER_TEMP_REAL" "$FIXTURE_RUNNER_TEMP_ID" "$REPORT_DIR/manifests" required
  )
  local extra
  for extra in "$@"; do
    FIXTURE_PATH_GUARD_ARGS+=(--path "$RUNNER_TEMP_REAL" "$FIXTURE_RUNNER_TEMP_ID" "$extra" create)
  done
  FIXTURE_PATH_GUARD_BEFORE="$REPORT_DIR/manifests/fixture-paths-$label-guard-before.json"
  FIXTURE_PATH_GUARD_AFTER="$REPORT_DIR/manifests/fixture-paths-$label-guard-after.json"
  FIXTURE_PATH_GUARD_RESULT="$REPORT_DIR/manifests/fixture-paths-guard-$label.json"
  FIXTURE_PATH_GUARD_BASELINE="$(
    fixture_paths_snapshot --create-dirs \
      2> "$RAW_DIR/logs/fixture-paths-guard-$label.log"
  )" || {
    tail -n 60 "$RAW_DIR/logs/fixture-paths-guard-$label.log" >&2 || true
    fail_arm "unsafe required write path for fixture $label; refusing fixture launch; log=$RAW_DIR/logs/fixture-paths-guard-$label.log"
  }
  printf '%s\n' "$FIXTURE_PATH_GUARD_BASELINE" > "$FIXTURE_PATH_GUARD_BEFORE" ||
    fail_arm "could not persist fixture $label paths: out=$FIXTURE_PATH_GUARD_BEFORE"
  FIXTURE_PATH_GUARD_ACTIVE=1
}

fixture_paths_snapshot() {
  check_fixture_volume || return 1
  "$PYTHON" -c "$VOLUME_VERIFY_PY" --action fixture-paths --mount "$FIXTURE_MOUNT" \
    --measured-dev "$MEASUREMENT_ST_DEV" --exclude "$MOUNT" --exclude "$MEASURED_HOME" \
    --exclude "${MAINTENANCE_INPUTS%/*}" \
    "${FIXTURE_PATH_GUARD_ARGS[@]}" "$@"
}

fixture_paths_guard_check() {
  [ "${FIXTURE_PATH_GUARD_ACTIVE:-0}" = "1" ] || return 1
  local current
  current="$(fixture_paths_snapshot)" || return 1
  "$PYTHON" -c 'import json,sys
def keys(doc):
    return [(row["path"], row["dev"], row["ino"]) for row in json.loads(doc)["entries"]]
before, after = map(keys, sys.argv[1:])
raise SystemExit(0 if before and before == after else "fixture write directory identity changed")
' "$FIXTURE_PATH_GUARD_BASELINE" "$current" || return 1
  printf '%s\n' "$current"
}

fixture_paths_guard_end() {
  [ "${FIXTURE_PATH_GUARD_ACTIVE:-0}" = "1" ] ||
    fail_arm "fixture path guard end called without a successful begin: FIXTURE_PATH_GUARD_ACTIVE=${FIXTURE_PATH_GUARD_ACTIVE:-unset}"
  local current
  current="$(fixture_paths_guard_check)" ||
    fail_arm "fixture $FIXTURE_PATH_GUARD_LABEL write paths changed during execution: before=$FIXTURE_PATH_GUARD_BEFORE after=$FIXTURE_PATH_GUARD_AFTER"
  printf '%s\n' "$current" > "$FIXTURE_PATH_GUARD_AFTER" ||
    fail_arm "could not persist fixture $FIXTURE_PATH_GUARD_LABEL paths: out=$FIXTURE_PATH_GUARD_AFTER"
  "$PYTHON" - "$FIXTURE_PATH_GUARD_RESULT" "$FIXTURE_PATH_GUARD_LABEL" \
    "$FIXTURE_PATH_GUARD_BEFORE" "$FIXTURE_PATH_GUARD_AFTER" <<'PY'
import json, sys
(out, label, before_path, after_path) = sys.argv[1:]
try:
    before = json.load(open(before_path, encoding="utf-8"))
    after = json.load(open(after_path, encoding="utf-8"))
except (OSError, ValueError) as error:
    before = after = {"entries": [], "error": str(error)}
def identities(document):
    if not isinstance(document, dict) or document.get("nonempty") is not True:
        return []
    return [
        (item.get("path"), item.get("dev"), item.get("ino"))
        for item in (document.get("entries") or [])
        if isinstance(item, dict)
    ]

before_ids = identities(before)
after_ids = identities(after)
equal = bool(before_ids) and before_ids == after_ids
payload = {
    "schema": "ferun.scenario-one.fixture-paths-guard/v1",
    "label": label,
    "ok": equal,
    "identity_equal": equal,
    "before": before_path,
    "after": after_path,
    "entries": before.get("entries") if isinstance(before, dict) else None,
    "error": (
        before.get("error") if isinstance(before, dict) else None
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
raise SystemExit(0 if equal else 3)
PY
  FIXTURE_PATH_GUARD_ACTIVE=0
}

check_fixture_volume() {
  [ -n "$FIXTURE_BINDING" ] && [ -n "$FIXTURE_ST_DEV" ] &&
    [ -n "$MEASUREMENT_ST_DEV" ] && [ "$FIXTURE_ST_DEV" != "$MEASUREMENT_ST_DEV" ] || return 1
  "$PYTHON" -c "$VOLUME_VERIFY_PY" "${FIXTURE_VOLUME_ARGS[@]}" --action check --binding "$FIXTURE_BINDING"
}

fixture_integrity_begin() {
  local label="$1"
  shift
  FIXTURE_INTEGRITY_ACTIVE=0
  FIXTURE_INTEGRITY_LABEL="$label"
  FIXTURE_INTEGRITY_DF_BEFORE=""
  FIXTURE_INTEGRITY_DF_AFTER=""
  check_fixture_volume || fail_arm "fixture integrity $label has no saved fixture APFS binding: binding=${FIXTURE_BINDING:-missing} fixture_st_dev=${FIXTURE_ST_DEV:-missing} measurement_st_dev=${MEASUREMENT_ST_DEV:-missing}"
  FIXTURE_INTEGRITY_PATHS=("$FIXTURE_MOUNT" "$@")
  FIXTURE_INTEGRITY_BEFORE="$REPORT_DIR/manifests/fixture-integrity-$label-before.json"
  FIXTURE_INTEGRITY_AFTER="$REPORT_DIR/manifests/fixture-integrity-$label-after.json"
  FIXTURE_INTEGRITY_DIFF="$REPORT_DIR/manifests/fixture-integrity-$label-diff.json"
  FIXTURE_INTEGRITY_RESULT="$REPORT_DIR/manifests/fixture-integrity-$label.json"
  FIXTURE_INTEGRITY_DF_BEFORE="$(df_used_stable "$MOUNT" "fixture-integrity-$label-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  fixture_manifest_snapshot "$MOUNT" "$FIXTURE_INTEGRITY_BEFORE" "$label-before" \
    .metadata_never_index .fseventsd/no_log
  fixture_path_identities "$label" before "${FIXTURE_INTEGRITY_PATHS[@]}"
  FIXTURE_INTEGRITY_PATHS_BEFORE="$REPORT_DIR/manifests/fixture-paths-$label-before.json"
  FIXTURE_INTEGRITY_PATHS_AFTER="$REPORT_DIR/manifests/fixture-paths-$label-after.json"
  FIXTURE_INTEGRITY_ACTIVE=1
}

fixture_integrity_end() {
  [ "${FIXTURE_INTEGRITY_ACTIVE:-0}" = "1" ] ||
    fail_arm "fixture integrity end called without a successful begin: FIXTURE_INTEGRITY_ACTIVE=${FIXTURE_INTEGRITY_ACTIVE:-unset}"
  local df_after manifest_rc=0 df_ok=false manifest_ok=false
  check_fixture_volume || fail_arm "fixture integrity $FIXTURE_INTEGRITY_LABEL lost its fixture APFS binding: binding=${FIXTURE_BINDING:-missing} fixture_st_dev=${FIXTURE_ST_DEV:-missing} measurement_st_dev=${MEASUREMENT_ST_DEV:-missing}"
  df_after="$(df_used_stable "$MOUNT" "fixture-integrity-$FIXTURE_INTEGRITY_LABEL-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  fixture_path_identities "$FIXTURE_INTEGRITY_LABEL" after "${FIXTURE_INTEGRITY_PATHS[@]}"
  fixture_manifest_snapshot "$MOUNT" "$FIXTURE_INTEGRITY_AFTER" \
    "$FIXTURE_INTEGRITY_LABEL-after" .metadata_never_index .fseventsd/no_log
  local require_args=()
  local required
  for required in .metadata_never_index .fseventsd/no_log; do
    require_args+=(--require-path "$required")
  done
  if "$PYTHON" -c "$FIXTURE_MANIFEST_PY" diff \
    --before "$FIXTURE_INTEGRITY_BEFORE" --after "$FIXTURE_INTEGRITY_AFTER" \
    --out "$FIXTURE_INTEGRITY_DIFF" "${require_args[@]}" \
    > "$RAW_DIR/logs/fixture-manifest-diff-$FIXTURE_INTEGRITY_LABEL.stdout.json" \
    2> "$RAW_DIR/logs/fixture-manifest-diff-$FIXTURE_INTEGRITY_LABEL.log"; then
    manifest_ok=true
  else
    manifest_rc=$?
  fi
  FIXTURE_INTEGRITY_DF_AFTER="$df_after"
  [ "$FIXTURE_INTEGRITY_DF_BEFORE" = "$df_after" ] && df_ok=true
  "$PYTHON" - "$FIXTURE_INTEGRITY_RESULT" "$FIXTURE_INTEGRITY_LABEL" \
    "$FIXTURE_INTEGRITY_DF_BEFORE" "$df_after" "$df_ok" "$manifest_ok" \
    "$manifest_rc" "$FIXTURE_INTEGRITY_DIFF" "$FIXTURE_INTEGRITY_BEFORE" \
    "$FIXTURE_INTEGRITY_AFTER" "$MOUNT" "$FIXTURE_MOUNT" \
    "$MEASUREMENT_ST_DEV" "$FIXTURE_ST_DEV" \
    "$FIXTURE_INTEGRITY_PATHS_BEFORE" "$FIXTURE_INTEGRITY_PATHS_AFTER" <<'PY'
import json, sys
(out, label, before, after, df_ok, manifest_ok, manifest_rc, diff_path,
 before_path, after_path, measured_mount, fixture_mount, measured_st,
 fixture_st, paths_before, paths_after) = sys.argv[1:]
try:
    left = json.load(open(paths_before, encoding="utf-8"))
    right = json.load(open(paths_after, encoding="utf-8"))
except (OSError, ValueError) as error:
    left = right = {"entries": [], "error": str(error)}
def path_ids(document):
    if not isinstance(document, dict) or document.get("nonempty") is not True:
        return []
    return [
        (item.get("path"), item.get("dev"), item.get("ino"))
        for item in (document.get("entries") or [])
        if isinstance(item, dict)
    ]

left_ids = path_ids(left)
right_ids = path_ids(right)
identity_ok = bool(left_ids) and left_ids == right_ids
payload = {
    "schema": "ferun.scenario-one.fixture-integrity/v1",
    "label": label,
    "ok": df_ok == "true" and manifest_ok == "true" and identity_ok,
    "df_equal": df_ok == "true",
    "manifest_equal": manifest_ok == "true",
    "fixture_paths_identity_equal": identity_ok,
    "fixture_paths_nonempty": bool(
        isinstance(left, dict) and isinstance(right, dict)
        and left.get("nonempty") is True and right.get("nonempty") is True
    ),
    "fixture_paths_before": paths_before,
    "fixture_paths_after": paths_after,
    "fixture_paths_error": (
        left.get("error") if isinstance(left, dict) else None
    ),
    "manifest_diff_rc": int(manifest_rc),
    "measured_used_kib_before": int(before),
    "measured_used_kib_after": int(after),
    "measured_used_kib_delta": int(after) - int(before),
    "manifest_before": before_path,
    "manifest_after": after_path,
    "manifest_diff": diff_path,
    "diff_persisted": manifest_ok != "true",
    "measured_mount": measured_mount,
    "fixture_mount": fixture_mount,
    "measured_st_dev": int(measured_st),
    "fixture_st_dev": int(fixture_st),
    "separate_devices": int(measured_st) != int(fixture_st),
    "follows_symlinks": False,
    "fields": ["path", "type", "dev", "ino", "size", "mtime_ns", "nlink"],
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
  FIXTURE_INTEGRITY_ACTIVE=0
  local identity_ok
  identity_ok="$("$PYTHON" -c 'import json,sys; print(str(json.load(open(sys.argv[1]))["fixture_paths_identity_equal"]).lower())' "$FIXTURE_INTEGRITY_RESULT" 2>/dev/null || echo false)"
  if [ "$df_ok" != "true" ] || [ "$manifest_ok" != "true" ] ||
    [ "$identity_ok" != "true" ]; then
    fail_arm "fixture integrity $FIXTURE_INTEGRITY_LABEL failed: df_equal=$df_ok manifest_equal=$manifest_ok fixture_paths_identity_equal=$identity_ok measured=$FIXTURE_INTEGRITY_DF_BEFORE->$df_after KiB; diff retained at $FIXTURE_INTEGRITY_DIFF"
  fi
}
du_kib() { if [ -d "$1" ]; then du -sk "$1" 2>/dev/null | awk '{print $1}'; else printf '0'; fi; }
now_ms() { "$PYTHON" -c 'import time; print(time.time_ns() // 1_000_000)'; }
preflight_remaining_seconds() {
  if [ "$PREFLIGHT" != "1" ]; then
    printf '999999'
    return 0
  fi
  local deadline=$((JOB_START_EPOCH + PREFLIGHT_BUDGET_SECONDS - PREFLIGHT_RESERVE_SECONDS))
  local left=$((deadline - $(date +%s)))
  if [ "$left" -lt 0 ]; then left=0; fi
  printf '%s' "$left"
}
preflight_fixture_budget_required() {
  local label="$1" minimum="${2:-90}" left
  if [ "$PREFLIGHT" != "1" ]; then
    return 0
  fi
  left="$(preflight_remaining_seconds)"
  if [ "$left" -lt "$minimum" ]; then
    fail_arm "preflight deadline reserve reached before ${label}: ${left}s remains (< ${minimum}s); refusing to start a new fixture that could silently time out"
  fi
}

run_before_preflight_reserve() {
  if [ "$PREFLIGHT" != "1" ]; then
    "$@"
    return $?
  fi
  "$PYTHON" -c "$PREFLIGHT_PROCESS_PY" \
    "$((JOB_START_EPOCH + PREFLIGHT_BUDGET_SECONDS - PREFLIGHT_RESERVE_SECONDS))" \
    "${PREFLIGHT_COMMAND_CAP_SECONDS:-0}" "$@"
}

# Run one hosted regression with the exact checked-out B source as cwd.  The
# hosted compile job distributes the test executables; the normal path never
# invokes Cargo here.  SCENARIO_ALLOW_LOCAL_BUILD=1 is the explicit direct
# manual fallback, never a silent reaction to a missing download.
run_hosted_test_process() {
  local test="$1"
  shift
  fixture_paths_guard_check >/dev/null || return 1
  if [ "${HOME:-}" != "$FIXTURE_HOSTED_HOME" ] ||
    [ "${CARGO_HOME:-}" != "$FIXTURE_HOSTED_CARGO_HOME" ] ||
    [ "${CARGO_TARGET_DIR:-}" != "$FIXTURE_HOSTED_TARGET" ] ||
    [ "${TMPDIR:-}" != "$FIXTURE_HOSTED_TMP" ] || [ "${TMP:-}" != "$FIXTURE_HOSTED_TMP" ] ||
    [ "${TEMP:-}" != "$FIXTURE_HOSTED_TMP" ]; then
    printf '%s\n' 'hosted fixture environment does not match its saved write paths' >&2
    return 1
  fi
  cd "$A_SRC" || return 1
  export FERUN_HOSTED_TEST_VOLUME="$FIXTURE_MOUNT"
  export CARGO_BUILD_BUILD_DIR="$FIXTURE_HOSTED_BUILD"
  unset CARGO_BUILD_DIR
  if [ -n "${FERUN_HOSTED_BINARY_OVERRIDE:-}" ]; then
    # Narrow fixture-only seam: the real verified binary still executes; the
    # override only records its exact stdout for the negative control.
    export FERUN_HOSTED_BINARY="$FERUN_HOSTED_BINARY_OVERRIDE"
  else
    export FERUN_HOSTED_BINARY="$FERUN_BIN"
  fi
  export FERUN_HOSTED_SOURCE_ROOT="$A_SRC"
  local argv=()
  if [ -n "$FERUN_HOSTED_TEST_DIR" ]; then
    local binary="$FERUN_HOSTED_TEST_DIR/$test"
    if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
      printf 'hosted test executable is missing or not executable: %s\n' "$binary" >&2
      return 127
    fi
    argv=("$binary" "$@")
  else
    argv=("$STOCK_CARGO" test --locked --test "$test" -- "$@")
  fi
  if [ -n "${FERUN_HOSTED_ARGV_OUT:-}" ]; then
    "$PYTHON" -c 'import json,sys; open(sys.argv[1],"w",encoding="utf-8").write(json.dumps(sys.argv[2:], sort_keys=True)+"\n")' \
      "$FERUN_HOSTED_ARGV_OUT" "${argv[@]}"
  fi
  run_before_preflight_reserve "${argv[@]}"
}

emit() {
  local event="$1"
  shift
  "$PYTHON" - "$event" "$@" >> "$REPORT_DIR/timeline.jsonl" <<'PY'
import json, sys, time
extra = {}
for item in sys.argv[2:]:
    key, _, value = item.partition("=")
    extra[key] = value
print(json.dumps({"ts_unix": time.time(), "event": sys.argv[1], **extra}, sort_keys=True))
PY
}

exclusive_kickstart_window_ok() {
  local anchor="${JOB_INSTALL_MONOTONIC_NS:-}"
  case "$anchor" in
    ''|*[!0-9]*) return 1 ;;
  esac
  "$PYTHON" - "$anchor" <<'PY'
import sys
import time

anchor = int(sys.argv[1])
elapsed = time.monotonic_ns() - anchor
raise SystemExit(0 if anchor > 0 and 0 <= elapsed < 3600 * 1_000_000_000 else 1)
PY
}

# The installed hook runner selects its donor from this single
# owner-controlled tuple.  Replace the whole document atomically so an hourly
# scheduler run can never observe a partial manifest.
write_maintenance_inputs() {
  local worktree="$1" target="$2" audit="$3"
  local tmp="$MAINTENANCE_INPUTS.tmp.$$"
  if [ "${INSTALL_ACTIVE:-0}" = "1" ]; then
    exclusive_kickstart_window_ok ||
      block "exclusive kickstart window is unknown or not strictly <3600s; refusing to change installed maintenance inputs"
  fi
  mkdir -p "$(dirname "$audit")" "$(dirname "$MAINTENANCE_INPUTS")"
  "$PYTHON" - "$tmp" "$worktree" "$target" "$STOCK_CARGO" "$audit" <<'PY'
import json, os, sys
out, worktree, target, cargo, audit = sys.argv[1:6]
for value in (worktree, target, cargo, audit):
    if not os.path.isabs(value):
        raise SystemExit(f"maintenance input is not absolute: {value!r}")
payload = {
    "schema": "ferun.maintenance.inputs/v1",
    "targets": [{
        "worktree": worktree,
        "target": target,
        "cargo": cargo,
        "audit": audit,
    }],
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
  chmod 0600 "$tmp"
  if [ "${INSTALL_ACTIVE:-0}" = "1" ] && ! exclusive_kickstart_window_ok; then
    rm -f "$tmp"
    block "exclusive kickstart window is unknown or not strictly <3600s; refusing to replace installed maintenance inputs"
  fi
  mv -f "$tmp" "$MAINTENANCE_INPUTS"
}

# Hosted install diagnostics for an ordinary install failure (product PR4 opt-in).
#
# prepare_install_diagnostics creates the private pre-created owner-only
# directory outside the measured HOME image.  capture_install_diagnostics reads
# back exactly one fresh attempt child (exact private bytes, probes, plist
# lint, stat/owners/diskutil) into REDACTED upload artifacts only; the private
# bytes are never copied out of the runner.
prepare_install_diagnostics() {
  INSTALL_DIAGNOSTICS_DIR="$BASE/install-diagnostics"
  LAUNCHD_EVIDENCE_RAW_DIR="$BASE/install-diagnostics-raw"
  mkdir -p "$INSTALL_DIAGNOSTICS_DIR" 2>/dev/null ||
    block "cannot create install diagnostics dir $INSTALL_DIAGNOSTICS_DIR"
  chmod 0700 "$INSTALL_DIAGNOSTICS_DIR"
  mkdir -p "$LAUNCHD_EVIDENCE_RAW_DIR" 2>/dev/null ||
    block "cannot create private launchd staging dir $LAUNCHD_EVIDENCE_RAW_DIR"
  chmod 0700 "$LAUNCHD_EVIDENCE_RAW_DIR"
  local diag_uid mode
  diag_uid="$(stat -f '%u' "$INSTALL_DIAGNOSTICS_DIR" 2>/dev/null || true)"
  mode="$(stat -f '%Mp%Lp' "$INSTALL_DIAGNOSTICS_DIR" 2>/dev/null || true)"
  private_dir_owner_mode_ok "$diag_uid" "$mode" "$(id -u)" ||
    block "install diagnostics dir owner $(id -u) mode 0700 required; got owner=$diag_uid mode=$mode"
}

# Product PRE-rollback facts and the original definition path/ancestors/Owners
# are recorded before install mutation.  Only sanitized probe facts are
# published; raw launchctl output stays in the private staging directory.
capture_install_prestate() {
  local out="$RAW_DIR/logs/install-prestate"
  mkdir -p "$out/probes" "$out/stat" "$out/diskutil"
  # The exact intended label does not exist before install.  Only the numeric
  # domain/disabled status is probed; the label is explicitly not probed and
  # is never reported absent, and no domain-wide label inventory is built.
  launchd_evidence_probes "$DOMAIN" "" "$out/probes" 2>/dev/null || true
  launchd_evidence_stat_chain "$INSTALL_DEFINITION" "$out/stat/definition.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME/Library/LaunchAgents" "$out/stat/launchagents.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME/Library" "$out/stat/library.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME" "$out/stat/home.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MOUNT" "$out/stat/mount.json" 2>/dev/null || true
  launchd_evidence_diskutil "$MOUNT" "$out/diskutil"
  "$PYTHON" - "$out/prestate.json" "$INSTALL_DEFINITION" \
    "$MEASURED_HOME/Library/LaunchAgents" "$MEASURED_HOME" "$MOUNT" \
    "$out/diskutil/owners.txt" "$out/probes/probes.json" <<'PY'
import json
import sys
import time

(out, definition, launchagents, home, mount, owners_path, probes_path) = sys.argv[1:8]
def read(path):
    try:
        return open(path, encoding="utf-8").read().strip()
    except OSError:
        return None
def probe(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return None
probes = probe(probes_path) or {}
label = probes.get("label") if isinstance(probes.get("label"), dict) else {}
exact_probed = bool(label.get("probed"))
exact_status = label.get("status") if isinstance(label.get("status"), str) else ""
if not exact_probed:
    # No exact intended label is known before install; absence is never
    # inferred from a domain-wide inventory.
    exact_status = "not-probed"
payload = {
    "schema": "ferun.launchd-prestate/v1",
    "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "definition_path": definition,
    "launchagents_path": launchagents,
    "home": home,
    "mount": mount,
    "owners": read(owners_path),
    "exact_label_probed": exact_probed,
    "exact_label_status": exact_status,
    "domain_probe": probes.get("domain") if isinstance(probes.get("domain"), dict) else None,
    "mutated": False,
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

# Capture redacted launchd diagnostics for an ordinary install failure.
# No private bytes are copied; only digest/metadata and the non-secret probes
# are preserved as upload artifacts.
capture_install_diagnostics() {
  local install_rc="$1" diag_out="$RAW_DIR/logs/install-diagnostics" failed_label
  mkdir -p "$diag_out"
  mkdir -p "$diag_out/probes" "$diag_out/stat" "$diag_out/diskutil" "$diag_out/log"
  if ! LAUNCHD_EVIDENCE_MOUNT="$MOUNT" launchd_evidence_copy_inputs "$INSTALL_DIAGNOSTICS_DIR" "$diag_out/input" 2>/dev/null; then
    mkdir -p "$diag_out/input"
    printf '{"schema":"ferun.launchd-diagnostics-inputs/v1","files":[],"reason":"no fresh attempt-<nonce> child"}\n' \
      >"$diag_out/input/input-files.json"
  fi
  # The receipt label may never have been set: use the product's pre-bootstrap target.
  failed_label="$("$PYTHON" - "$diag_out/input/bootstrap-before.json" "$DOMAIN" <<'PY'
import json, re, sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        target = json.load(stream)["fields"]["service_target"]
    match = re.fullmatch(re.escape(sys.argv[2]) + r"/(io\.github\.ferun\.maintenance\.[0-9a-f]{32})", target)
    if match:
        print(match.group(1))
except (OSError, ValueError, KeyError, TypeError):
    pass
PY
  )"
  LAUNCHD_EVIDENCE_MOUNT="$MOUNT" launchd_evidence_log_show "$failed_label" "$diag_out/log" || true
  # Same GUI domain/label probes as the focused cell; rc preserved, never fatal.
  LAUNCHD_EVIDENCE_MOUNT="$MOUNT" launchd_evidence_probes "$DOMAIN" "$failed_label" "$diag_out/probes" 2>/dev/null || true
  launchd_evidence_stat_chain "$INSTALL_DEFINITION" "$diag_out/stat/definition.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME/Library/LaunchAgents" "$diag_out/stat/launchagents.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME/Library" "$diag_out/stat/library.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MEASURED_HOME" "$diag_out/stat/home.json" 2>/dev/null || true
  launchd_evidence_stat_chain "$MOUNT" "$diag_out/stat/mount.json" 2>/dev/null || true
  launchd_evidence_diskutil "$MOUNT" "$diag_out/diskutil"
  printf 'install rc=%s\n' "$install_rc" >"$diag_out/install-rc.txt"
  echo "$install_rc" >"$diag_out/install-rc.rc"
  "$PYTHON" - "$diag_out" "$REPORT_DIR/install-diagnostics.json" "$install_rc" \
    "$MOUNT" "$MEASURED_HOME" "$diag_out/input/bootstrap-before.json" \
    "$diag_out/input/bootstrap-result.json" "$RAW_DIR/logs/install-prestate/prestate.json" <<'PY'
import json
import os
import sys
import time

diag_out, report_out, install_rc, mount, home, before_path, result_path, prestate_path = sys.argv[1:9]
def read(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return None
def text(path):
    try:
        return open(path, encoding="utf-8").read().strip() or None
    except OSError:
        return None
files = read(os.path.join(diag_out, "input", "input-files.json"))
payload = {
    "schema": "ferun.launchd-diagnostics-capture/v1",
    "diagnostic_only": True,
    "root_cause_inferred": False,
    "install_rc": int(install_rc),
    "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "mount": mount,
    "measured_home": home,
    "owners": text(os.path.join(diag_out, "diskutil", "owners.txt")),
    "private_bytes_uploaded": False,
    "input_files": files,
    "pre_rollback": read(before_path),
    "product_result": read(result_path),
    "prestate": read(prestate_path),
    "failure_time_launchd_log": {
        "window": text(os.path.join(diag_out, "log", "launchd-log-window.txt")),
        "exit_code": text(os.path.join(diag_out, "log", "launchd-log.rc")),
        "evidence": "log/launchd-log.txt",
    },
    "artifact_dir": diag_out,
}
with open(report_out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

# Git used after install must see only the measured HOME's global config and
# the installed hooksPath.  No repository-local, system, or ambient config is
# read for worktree adds or maintenance bookkeeping.
#
# The same sanitized measured Cargo environment is handed to Git so the
# installed post-worktree hook and the measured builds genuinely agree on
# CARGO_HOME, CI, the incremental mode, compiler paths, profile flags and
# PATH.  Git still gets its own isolated HOME/config trio; no host Cargo
# variable is inherited from the runner.
git_measured() {
  env "${measured_env[@]}" \
    XDG_CONFIG_HOME="$MEASURED_HOME/.config" \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$MEASURED_HOME/.gitconfig" \
    GIT_TERMINAL_PROMPT=0 /usr/bin/git "$@"
}

# The only Ferun install path in this harness.  It runs the pinned product in
# the measured env, validates the returned report/receipt against the exact
# contract, and writes the managed slim block through the product itself.
ferun_install() {
  local mode="basic"
  [ "$ARM" = "ferun-members" ] && mode="members"
  local donor="$GIT_ROOT/wt-0"
  local audit="$BASE/maintenance/audit-donor.json"
  local state_dir="$MEASURED_HOME/Library/Application Support/ferun"
  local install_stdout="$RAW_DIR/logs/install.stdout.json"
  local install_stderr="$RAW_DIR/logs/install.stderr.log"
  local verify_stdout="$RAW_DIR/logs/install-verify.stdout.json"
  local verify_rc=0 rc=0
  INSTALL_ATTEMPTED=1
  INSTALL_HOOK_PATH="$GIT_ROOT/post-checkout"
  INSTALL_PROFILE_PATH="$MEASURED_CARGO_HOME/config.toml"
  INSTALL_RECEIPT="$state_dir/install-receipt.json"
  INSTALL_DEFINITION="$MEASURED_HOME/Library/LaunchAgents/io.github.ferun.maintenance.plist"
  # Product PR4 opt-in: a private, pre-created owner-only directory outside
  # the measured HOME image captures one fresh attempt child with the exact
  # private bytes, the pre-bootstrap domain/label probes and the structured
  # launchd result for an ordinary install failure.  It is read back only on
  # failure here; it never changes the measured HOME image before evidence.
  INSTALL_DIAGNOSTICS_DIR="$BASE/install-diagnostics"
  prepare_install_diagnostics

  # Record product PRE-rollback label/domain facts and the original
  # definition path/ancestors/Owners before any install mutation.  This avoids
  # duplicate unsafe logging: only sanitized facts are published.
  capture_install_prestate

  # Product install requires a non-empty valid inputs document.  The donor
  # target may not exist yet; the hook cannot select it until CACHEDIR.TAG and
  # the post-build tuple exist, which is enforced before every real add.
  write_maintenance_inputs "$donor" "$donor/target" "$audit"

  local install_args=(
    install --inputs "$MAINTENANCE_INPUTS" --hook-root "$GIT_ROOT"
    --cargo "$STOCK_CARGO" --json
  )
  # A6 is cold by default.  The basic ferun arm names the default explicitly;
  # the measured member arm explicitly opts in.  The installed hook must carry
  # the same actual flag; omission is never treated as member reuse.
  case "$mode" in
    basic) install_args+=(--no-local-reuse) ;;
    members) install_args+=(--reuse-members) ;;
  esac
  # Anchor the exclusive-kickstart window immediately before the fresh install
  # registers the hourly job.  Set once; never reset per build.
  if [ -z "${JOB_INSTALL_MONOTONIC_NS:-}" ]; then
    JOB_INSTALL_MONOTONIC_NS="$("$PYTHON" -c 'import time; print(time.monotonic_ns())')" ||
      block "cannot anchor the exclusive kickstart window immediately before the fresh install"
    case "$JOB_INSTALL_MONOTONIC_NS" in
      ''|*[!0-9]*) block "exclusive kickstart window anchor is not numeric: ${JOB_INSTALL_MONOTONIC_NS:-unset}" ;;
    esac
  fi
  set +e
  ( cd "$MOUNT" && "${measured_env[@]}" FERUN_LAUNCHD_DIAGNOSTICS_DIR="$INSTALL_DIAGNOSTICS_DIR" "$FERUN_BIN" "${install_args[@]}" ) \
    > "$install_stdout" 2> "$install_stderr"
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    tail -n 120 "$install_stderr" 2>/dev/null || true
    capture_install_diagnostics "$rc"
    block "ferun install failed (exit $rc); stdout=$install_stdout stderr=$install_stderr diagnostics=$RAW_DIR/logs/install-diagnostics"
  fi
  set +e
  "$PYTHON" -c "$INSTALL_REPORT_PY" \
    --report "$install_stdout" --pin "$INSTALL_PROFILE_SHA256" \
    --ferun "$FERUN_BIN" --hook-root "$GIT_ROOT" \
    --inputs "$MAINTENANCE_INPUTS" --cargo "$STOCK_CARGO" \
    --cargo-home "$MEASURED_CARGO_HOME" --home "$MEASURED_HOME" \
    --state-dir "$state_dir" --mode "$mode" \
    --inputs-worktree "$donor" --inputs-target "$donor/target" \
    --inputs-audit "$audit" --out "$REPORT_DIR/install.json" \
    > "$verify_stdout" 2> "$RAW_DIR/logs/install-verify.log"
  verify_rc=$?
  set -e
  if [ "$verify_rc" -ne 0 ]; then
    tail -n 160 "$RAW_DIR/logs/install-verify.log" 2>/dev/null || true
    cat "$install_stdout" 2>/dev/null || true
    block "ferun install report/receipt does not match the pinned product contract (exit $verify_rc); exact mismatch above"
  fi
  INSTALL_SERVICE_TARGET="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["service_target"])' "$REPORT_DIR/install.json")"
  INSTALL_RECEIPT_LABEL="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["receipt_label"])' "$REPORT_DIR/install.json")"
  INSTALL_STDOUT_PATH="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["stdout_path"])' "$REPORT_DIR/install.json")"
  INSTALL_STDERR_PATH="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["stderr_path"])' "$REPORT_DIR/install.json")"
  INSTALL_RECEIPT="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["receipt"])' "$REPORT_DIR/install.json")"
  INSTALL_HOOK_PATH="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["hook_path"])' "$REPORT_DIR/install.json")"
  INSTALL_PROFILE_PATH="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["profile_path"])' "$REPORT_DIR/install.json")"
  # Child hook enablement proof comes from the actual installed hook flag, not
  # from ARM or from assuming omission means enabled.
  INSTALL_REUSE_FLAG="$("$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("install_reuse_flag") or "")' "$REPORT_DIR/install.json")"
  INSTALL_MEMBER_REUSE="$("$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); print("1" if d.get("member_reuse_enabled") is True else "0")' "$REPORT_DIR/install.json")"
  if [ "$ARM" = "ferun-members" ]; then
    [ "$INSTALL_REUSE_FLAG" = "--reuse-members" ] && [ "$INSTALL_MEMBER_REUSE" = "1" ] ||
      block "ferun-members install did not prove the explicit --reuse-members hook flag (observed ${INSTALL_REUSE_FLAG:-empty}); a cold default is not member reuse"
  else
    { [ "$INSTALL_REUSE_FLAG" = "--no-local-reuse" ] || [ "$INSTALL_REUSE_FLAG" = "" ]; } &&
      [ "$INSTALL_MEMBER_REUSE" = "0" ] ||
      block "ferun basic install must stay cold (explicit --no-local-reuse or default cold), observed ${INSTALL_REUSE_FLAG:-empty}"
  fi
  INSTALL_ACTIVE=1

  # The job must belong to this GUI user and be live before any build.
  local target_uid="${INSTALL_SERVICE_TARGET#gui/}"
  target_uid="${target_uid%%/*}"
  [ "$target_uid" = "$(id -u)" ] ||
    block "installed launchd service target $INSTALL_SERVICE_TARGET is not this GUI user $(id -u)"
  # Status-only: the numeric exit status proves the job is live.  Never read
  # or retain the launchctl text payload.
  /bin/launchctl print "$INSTALL_SERVICE_TARGET" >/dev/null 2>&1 || {
    block "installed launchd job is not live: $INSTALL_SERVICE_TARGET (launchctl print exited nonzero)"
  }

  local slim_file_sha
  slim_file_sha="$(sha256_file "$MEASURED_CARGO_HOME/config.toml")"
  [ "$slim_file_sha" = "$INSTALL_PROFILE_SHA256" ] ||
    block "installed slim config file $slim_file_sha != pinned block $INSTALL_PROFILE_SHA256"
  "$PYTHON" - "$REPORT_DIR/slim-config.json" "$MEASURED_CARGO_HOME/config.toml" \
    "$INSTALL_PROFILE_SHA256" "$MEASURED_CARGO_HOME" <<'PY'
import json, sys
out, path, sha, cargo_home = sys.argv[1:5]
open(out, "w", encoding="utf-8").write(json.dumps({
    "schema": "ferun.scenario-one.slim-config/v1",
    "path": path,
    "sha256": sha,
    "installed_by": "ferun install",
    "pinned_managed_block_sha256": sha,
    "isolated_cargo_home": cargo_home,
    "only_in_cargo_home": True,
    "hand_written_by_harness": False,
}, indent=2, sort_keys=True) + "\n")
PY
  emit install "action=install" "mode=$mode" \
    "service_target=$INSTALL_SERVICE_TARGET" "receipt_label=$INSTALL_RECEIPT_LABEL" \
    "hook=$INSTALL_HOOK_PATH" "profile_sha256=$INSTALL_PROFILE_SHA256"
  log "ferun install verified: hook $INSTALL_HOOK_PATH, pinned profile $INSTALL_PROFILE_SHA256, job $INSTALL_SERVICE_TARGET"
}

# EXIT cleanup: uninstall only the receipt-owned artifacts in the measured
# HOME/CARGO_HOME, then verify the job, hook, global config, and slim block are
# gone.  A partial install is recovered by the product's pending receipt.
# shellcheck disable=SC2329  # invoked from the EXIT trap
ferun_uninstall() {
  [ "${INSTALL_ATTEMPTED:-0}" = "1" ] || return 0
  local stdout="$RAW_DIR/logs/uninstall.stdout.json"
  local stderr="$RAW_DIR/logs/uninstall.stderr.log"
  local verify="$REPORT_DIR/uninstall.json"
  local rc=0 verifier
  local expected_hook="${INSTALL_HOOK_PATH:-$GIT_ROOT/post-checkout}"
  local expected_profile="${INSTALL_PROFILE_PATH:-$MEASURED_CARGO_HOME/config.toml}"
  local expected_receipt="${INSTALL_RECEIPT:-$MEASURED_HOME/Library/Application Support/ferun/install-receipt.json}"
  local expected_definition="${INSTALL_DEFINITION:-$MEASURED_HOME/Library/LaunchAgents/io.github.ferun.maintenance.plist}"
  set +e
  # This invocation alone may create the private report used as recovery authority.
  ( umask 077; set -C; cd "$MOUNT" && "${measured_env[@]}" "$FERUN_BIN" uninstall --json \
      > "$stdout" 2> "$stderr" )
  rc=$?
  verifier="$(cat <<'PY'
import json, os, re, subprocess, sys
(out, stdout_path, stderr_path, rc, hook_path, profile_path, receipt_path,
 definition_path, service_target, owned_stdout, owned_stderr, home,
 cargo_home) = sys.argv[1:14]
errors = []
try:
    report = json.loads(read_launchd_private_file(stdout_path))
    if not isinstance(report, dict):
        raise ValueError("not a JSON object")
except (OSError, ValueError) as err:
    report = {"read_error": str(err)}
    errors.append(f"uninstall report unreadable: {err}")
if report.get("schema") != "ferun.uninstall/v1":
    errors.append(f"uninstall schema {report.get('schema')!r} != 'ferun.uninstall/v1'")
if int(rc) != 0:
    errors.append(f"ferun uninstall exited {rc}")
if not service_target:
    # A no-op uninstall cannot identify a target, only a receipt-owned removal can.
    scheduler = report.get("scheduler")
    candidate = scheduler.get("service_target") if isinstance(scheduler, dict) else None
    match = re.fullmatch(r"gui/([0-9]+)/(io\.github\.ferun\.maintenance\.[0-9a-f]{32})",
                         candidate) if isinstance(candidate, str) else None
    if (not errors and report.get("action") == "uninstall" and report.get("removed") is True
            and type(report.get("recovered_pending")) is bool and report.get("receipt") == receipt_path
            and match and match.group(1) == str(os.getuid())
            and scheduler.get("platform") == "launchd" and scheduler.get("registered") is False
            and scheduler.get("definition_dir") == os.path.dirname(definition_path)
            and scheduler.get("files") == [definition_path]):
        state_dir = os.path.dirname(receipt_path)
        expected_out = os.path.join(state_dir, match.group(2) + ".stdout.log")
        expected_err = os.path.join(state_dir, match.group(2) + ".stderr.log")
        if scheduler.get("stdout_path") == expected_out and scheduler.get("stderr_path") == expected_err:
            service_target, owned_stdout, owned_stderr = candidate, expected_out, expected_err
    if not service_target:
        errors.append("owned launchd target is unknown; successful receipt-owned recovery did not identify it")
try:
    stderr_text = open(stderr_path, encoding="utf-8", errors="replace").read()
except OSError:
    stderr_text = ""
if os.path.lexists(hook_path):
    errors.append(f"owned hook still present: {hook_path}")
if os.path.lexists(receipt_path):
    errors.append(f"owned receipt still present: {receipt_path}")
if definition_path and os.path.lexists(definition_path):
    errors.append(f"owned scheduler task definition still present: {definition_path}")
slim_block_present = False
if os.path.lexists(profile_path):
    try:
        contents = open(profile_path, "rb").read()
    except OSError as err:
        errors.append(f"cargo config unreadable after uninstall: {err}")
        contents = b""
        slim_block_present = True
    if b"ferun-managed slim-debuginfo" in contents:
        slim_block_present = True
        errors.append("slim-debuginfo marked block remains in the Cargo config")
for path in (owned_stdout, owned_stderr):
    if path and os.path.lexists(path):
        errors.append(f"owned launchd log still present: {path}")
env = dict(os.environ)
env.update({
    "HOME": home,
    "XDG_CONFIG_HOME": os.path.join(home, ".config"),
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.path.join(home, ".gitconfig"),
})
try:
    global_hooks = subprocess.run(
        ["/usr/bin/git", "config", "--global", "--get", "core.hooksPath"],
        capture_output=True, text=True, env=env, check=False,
    )
    value = global_hooks.stdout.strip()
    if global_hooks.returncode == 0 and value:
        errors.append(f"global core.hooksPath remains: {value}")
except OSError as err:
    errors.append(f"cannot inspect global core.hooksPath: {err}")
launchd_absence = {
    "status": "not-probed",
    "domain_exit_code": None,
    "target_exit_code": None,
}
if service_target:
    # Absence is proven only by a confirmed GUI domain (rc 0) plus the exact
    # recognized target status 113.  Any other status or a failed domain probe
    # is unknown, never absence.  No launchctl text is parsed or retained.
    match = re.fullmatch(r"gui/([0-9]+)/.+", service_target)
    if not match:
        launchd_absence["status"] = "unknown"
        errors.append(f"launchd service target is not gui/<uid>/<label>: {service_target!r}")
    else:
        domain = f"gui/{match.group(1)}"
        domain_rc = subprocess.run(
            ["/bin/launchctl", "print", domain],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        ).returncode
        launchd_absence["domain_exit_code"] = domain_rc
        if domain_rc != 0:
            launchd_absence["status"] = "unknown"
        else:
            target_rc = subprocess.run(
                ["/bin/launchctl", "print", service_target],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            ).returncode
            launchd_absence["target_exit_code"] = target_rc
            if target_rc == 0:
                launchd_absence["status"] = "present"
            elif target_rc == 113:
                launchd_absence["status"] = "absent"
            else:
                launchd_absence["status"] = "unknown"
    if launchd_absence["status"] != "absent":
        errors.append(
            "owned launchd absence not confirmed "
            f"(status={launchd_absence['status']}, "
            f"domain_rc={launchd_absence['domain_exit_code']}, "
            f"target_rc={launchd_absence['target_exit_code']})"
        )
payload = {
    "schema": "ferun.scenario-one.uninstall/v1",
    "ok": not errors,
    "errors": errors,
    "exit_code": int(rc),
    "removed": report.get("removed"),
    "recovered_pending": report.get("recovered_pending"),
    "report": report,
    "stderr": stderr_text[-4096:],
    "launchd_absence": launchd_absence,
    "verified_absent": {
        "hook": not os.path.lexists(hook_path),
        "receipt": not os.path.lexists(receipt_path),
        "slim_block": not slim_block_present,
        "task_definition": not (
            definition_path and os.path.lexists(definition_path)
        ),
        "owned_stdout": bool(owned_stdout) and not os.path.lexists(owned_stdout),
        "owned_stderr": bool(owned_stderr) and not os.path.lexists(owned_stderr),
        "launchd_job": launchd_absence["status"] == "absent",
    },
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
for error in errors:
    print(error, file=sys.stderr)
raise SystemExit(0 if not errors else 3)
PY
)"
  "$PYTHON" -c "$LAUNCHD_TRUST_PY"$'\n'"$verifier" "$verify" "$stdout" "$stderr" "$rc" \
    "$expected_hook" "$expected_profile" "$expected_receipt" \
    "$expected_definition" "${INSTALL_SERVICE_TARGET:-}" \
    "${INSTALL_STDOUT_PATH:-}" "${INSTALL_STDERR_PATH:-}" \
    "$MEASURED_HOME" "$MEASURED_CARGO_HOME"
  local verify_rc=$?
  if [ "$verify_rc" -ne 0 ]; then
    # Cleanup is not proven: retain the measured volume rather than detach it.
    MEASURED_CLEANUP_UNKNOWN=1
    tail -n 120 "$stderr" 2>/dev/null || true
    cat "$verify" 2>/dev/null || true
    if [ "$STATUS" = "running" ] || [ "$STATUS" = "ok" ]; then
      note "uninstall verification failed after success; owned artifacts may remain (see $verify)."
    else
      note "uninstall verification failed after status=$STATUS (see $verify); the original failure is retained, not hidden."
    fi
  fi
  emit uninstall "exit_code=$rc" "verification_rc=$verify_rc" "status=$STATUS"
  if [ "$verify_rc" -ne 0 ]; then
    return 1
  fi
  return 0
}

manifest_enabled() {
  local index="$1"
  [ "$index" -eq 0 ] || [ "$index" -eq 1 ]
}

manifest_snapshot() {
  local index="$1" phase="$2" wt="$3"
  local entries="$REPORT_DIR/manifests/$ARM-wt-$index-$phase.jsonl"
  local meta="$REPORT_DIR/manifests/$ARM-wt-$index-$phase.json"
  local -a argv=(snapshot --entries "$entries" --meta "$meta" --arm "$ARM"
    --index "$index" --phase "$phase" --worktree-target "$wt/target"
    --tmp-dir "$MEASURED_TMP" --registry "$MEASURED_CARGO_HOME/registry"
    --git "$MEASURED_CARGO_HOME/git")
  if [ "$ARM" = "fork" ]; then
    argv+=(--fork-targets "$MEASURED_CARGO_HOME/targets")
  fi
  if ! "$PYTHON" "$MANIFEST_HELPER" "${argv[@]}"; then
    note "manifest snapshot failed: arm=$ARM wt-$index phase=$phase"
    emit manifest_error "arm=$ARM" "index=$index" "phase=$phase"
    return 1
  fi
}

manifest_diff() {
  local index="$1"
  local before="$REPORT_DIR/manifests/$ARM-wt-$index-before.jsonl"
  local before_meta="$REPORT_DIR/manifests/$ARM-wt-$index-before.json"
  local after="$REPORT_DIR/manifests/$ARM-wt-$index-after.jsonl"
  local after_meta="$REPORT_DIR/manifests/$ARM-wt-$index-after.json"
  local out="$REPORT_DIR/manifests/$ARM-wt-$index-delta.json"
  if ! "$PYTHON" "$MANIFEST_HELPER" diff --before "$before" \
    --before-meta "$before_meta" --after "$after" --after-meta "$after_meta" \
    --out "$out" --arm "$ARM" --index "$index"; then
    note "manifest delta failed: arm=$ARM wt-$index"
    emit manifest_error "arm=$ARM" "index=$index" "phase=delta"
    return 1
  fi
  emit manifest_delta "arm=$ARM" "index=$index" "path=$out"
}

record_final_output_identity() {
  local out="$REPORT_DIR/final-output-identity.json"
  if ! "$PYTHON" - "$out" "$GIT_ROOT" "$REPORT_DIR/builds" "$RAW_DIR/logs" \
    "$ARM" "$WORKTREES" <<'PY'
import hashlib, json, os, re, shlex, stat, sys
out, git_root, builds_dir, logs_dir, arm, count = sys.argv[1:7]

def digest(path):
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                sha.update(chunk)
        return sha.hexdigest()
    except OSError:
        return None

def stat_record(path):
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return {
        "path": path,
        "canonical_path": os.path.realpath(path),
        "exists": True,
        "nlink": int(info.st_nlink),
        "dev": int(info.st_dev),
        "ino": int(info.st_ino),
        "size": int(info.st_size),
        "regular_file": stat.S_ISREG(info.st_mode),
        "symlink": stat.S_ISLNK(info.st_mode),
    }

def walk_regular(root):
    if not root or not os.path.isdir(root) or os.path.islink(root):
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames
            if not os.path.islink(os.path.join(dirpath, name))
        )
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                yield path

def verbose_out_dirs(path):
    found = {}
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return found
    for match in re.finditer(r"^\s*Running `(.+?)`\s*$", raw, re.MULTILINE):
        try:
            argv = shlex.split(match.group(1))
        except ValueError:
            continue
        crate = None
        out_dir = None
        for index, token in enumerate(argv):
            if token == "--crate-name" and index + 1 < len(argv):
                crate = argv[index + 1]
            elif token.startswith("--crate-name="):
                crate = token.split("=", 1)[1]
            elif token == "--out-dir" and index + 1 < len(argv):
                out_dir = argv[index + 1]
            elif token.startswith("--out-dir="):
                out_dir = token.split("=", 1)[1]
        if crate and out_dir and os.path.basename(argv[0]).startswith("rustc"):
            found.setdefault(out_dir, set()).add(crate)
    return found

worktrees = []
for index in range(int(count)):
    worktree = f"{git_root}/wt-{index}"
    build_path = os.path.join(builds_dir, f"build-{index}.json")
    jsonl_path = os.path.join(logs_dir, f"build-{index}.jsonl")
    log_path = os.path.join(logs_dir, f"build-{index}.log")
    debug = os.path.join(worktree, "target", "debug")
    record = {
        "index": index,
        "worktree": worktree,
        "target_debug": debug,
        "build_record_path": build_path,
        "build_record_exists": os.path.isfile(build_path),
        "build_jsonl_path": jsonl_path,
        "build_jsonl_exists": os.path.isfile(jsonl_path),
        "status": "absent",
        "top_level_outputs": [],
        "build_outputs": [],
        "skipped_top_level_directories": [],
    }
    worktrees.append(record)
    if not os.path.isdir(debug):
        record["status"] = "absent"
        record["reason"] = "target/debug does not exist at final checkpoint"
        continue

    outputs = []
    seen = set()

    def add_output(path, source, unit_name=None, package_id=None, out_dir=None):
        if not isinstance(path, str) or not os.path.isabs(path):
            return
        key = (path, source)
        if key in seen:
            return
        seen.add(key)
        item = stat_record(path)
        if item is None:
            item = {"path": path, "canonical_path": os.path.realpath(path),
                    "exists": False}
        item.update({
            "unit_name": unit_name,
            "package_id": package_id,
            "source_field": source,
            "build_script_out_dir": out_dir,
        })
        outputs.append(item)

    if record["build_jsonl_exists"]:
        for line in open(jsonl_path, encoding="utf-8", errors="replace"):
            try:
                message = json.loads(line)
            except Exception:
                continue
            reason = message.get("reason")
            if reason == "compiler-artifact":
                unit = message.get("target") or {}
                for field in ("filenames", "executable"):
                    values = message.get(field)
                    if isinstance(values, str):
                        values = [values]
                    for path in values or []:
                        add_output(path, field, unit.get("name"),
                                   message.get("package_id"))
            elif reason == "build-script-executed":
                out_dir = message.get("out_dir")
                if isinstance(out_dir, str):
                    unit = message.get("package_id")
                    for path in walk_regular(out_dir):
                        add_output(path, "build-script-executed.out_dir",
                                   None, unit, out_dir)

    for out_dir, crates in verbose_out_dirs(log_path).items():
        for path in walk_regular(out_dir):
            base = os.path.basename(path)
            matching_crate = next((
                crate for crate in crates
                if base.startswith(crate)
                or base.startswith("lib" + crate)
                or base.startswith(crate.replace("-", "_"))
                or base.startswith("lib" + crate.replace("-", "_"))
            ), None)
            if matching_crate:
                add_output(path, "verbose-rustc-out-dir", matching_crate,
                           None, out_dir)
    record["build_outputs"] = outputs

    top = []
    with os.scandir(debug) as entries:
        for entry in sorted(entries, key=lambda value: value.name):
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                record["skipped_top_level_directories"].append(entry.name)
                continue
            item = stat_record(entry.path)
            if item is None:
                continue
            item["basename"] = entry.name
            if item["regular_file"]:
                item["sha256"] = digest(entry.path)
            top.append(item)
    record["top_level_outputs"] = top
    if not top:
        record["status"] = "absent"
        record["reason"] = "no top-level regular files in target/debug at final checkpoint"
        continue

    matched = unproven = unmatched = 0
    for item in top:
        item_real = item["canonical_path"]
        candidates = []
        self_references = []
        for build in record["build_outputs"]:
            if not build.get("exists"):
                continue
            same_path = build.get("canonical_path") == item_real
            same_inode = (
                build.get("dev") == item.get("dev")
                and build.get("ino") == item.get("ino")
            )
            same_basename = os.path.basename(build["path"]) == item["basename"]
            unit_name = build.get("unit_name")
            same_unit = bool(
                unit_name
                and (unit_name == item["basename"]
                     or f"lib{unit_name}" == item["basename"]
                     or unit_name == item["basename"].removeprefix("lib"))
            )
            # The compiler-artifact JSON often names only the public,
            # un-hashed uplift path.  A final output must never be matched to
            # that same canonical path: that is a self-reference, not a
            # distinct build output.  Prefer real hashed deps or
            # build/<pkg>/<hash>/out paths captured from JSON/verbose output.
            if same_path:
                self_references.append(build)
                continue
            if same_inode:
                basis = "same_inode"
            elif same_basename or same_unit:
                if item.get("sha256") is None:
                    item["sha256"] = digest(item["path"])
                build["sha256"] = digest(build["path"])
                if item.get("sha256") is None or item["sha256"] != build["sha256"]:
                    continue
                basis = "sha256+basename" if same_basename else "sha256+unit"
            else:
                continue
            candidates.append((["same_inode", "sha256+basename",
                                "sha256+unit"].index(basis), basis, build))
        candidates.sort(key=lambda value: value[0])
        if candidates:
            _, basis, build = candidates[0]
            item["match"] = {
                "status": "matched",
                "basis": basis,
                "build_output": build,
                "same_inode": (
                    build.get("dev") == item.get("dev")
                    and build.get("ino") == item.get("ino")
                ),
                "same_content_sha256": (
                    item.get("sha256") is not None
                    and item.get("sha256") == build.get("sha256")
                ),
                "relation": (
                    "same_file_or_hardlink"
                    if (build.get("dev") == item.get("dev")
                        and build.get("ino") == item.get("ino"))
                    else "copy_or_rebuilt_identical_content"
                ),
            }
            matched += 1
        elif self_references:
            item["match"] = {
                "status": "unproven",
                "basis": None,
                "build_output": None,
                "self_reference_build_output": self_references[0],
                "same_inode": False,
                "same_content_sha256": False,
                "relation": "self_reference_not_distinct",
            }
            unproven += 1
        else:
            item["match"] = {
                "status": "unmatched",
                "basis": None,
                "build_output": None,
                "same_inode": False,
                "same_content_sha256": False,
                "relation": "unmatched",
            }
            unmatched += 1
    record["matched_top_level_outputs"] = matched
    record["unproven_top_level_outputs"] = unproven
    record["unmatched_top_level_outputs"] = unmatched
    if matched == len(top):
        record["status"] = "matched"
    elif unproven or unmatched:
        record["status"] = "partial" if matched else (
            "unproven" if unproven and not unmatched else "unmatched"
        )
    record["matching_rule"] = (
        "Match top-level target/debug files only to distinct compiler outputs "
        "captured from compiler-artifact/build-script-executed JSON or actual "
        "verbose rustc --out-dir paths: dev+ino first, else same filename or "
        "JSON unit plus equal sha256. The uplift's own canonical path is "
        "excluded as a self-reference; it is reported unproven, never matched. "
        "File size alone is never a match basis."
    )

payload = {
    "schema": "ferun.scenario-one.final-output-identity/v1",
    "arm": arm,
    "worktree_count": int(count),
    "matching_rule": (
        "Top-level target/debug files are compared only with distinct build "
        "outputs (hashed target/debug/deps, build-script out_dir, or actual "
        "verbose rustc --out-dir paths), never with the same canonical path "
        "named by public compiler-artifact JSON. Same dev+ino proves "
        "same-file/hardlink; equal sha256 plus same filename or JSON unit "
        "proves copy/identical content; otherwise the output is unproven. "
        "Every existing top-level output records nlink/dev/ino even when "
        "unproven. Size alone is never used."
    ),
    "worktrees": worktrees,
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
print(" ".join(
    f"wt-{item['index']}={item['status']}"
    f"({item.get('matched_top_level_outputs', 0)}/{len(item['top_level_outputs'])})"
    for item in worktrees
))
PY
  then
    note "could not record final target/debug output identity for arm=$ARM"
    return 0
  fi
  emit final_output_identity "path=$out"
}
record_rustc_commands() {
  local index="$1" worktree="$2" rc="$3" package_index="${4:-}"
  local out="$REPORT_DIR/builds/rustc-$index.json"
  local summary
  summary="$("$PYTHON" - "$out" "$RAW_DIR/logs/build-$index.log" "$ARM" \
    "$index" "$worktree" "$rc" "$STOCK_RUSTC" "$STOCK_RUSTDOC" \
    "$INCREMENTAL_MODE" "$package_index" <<'PY'
import json, os, re, shlex, sys
(out, log_path, arm, index, worktree, rc, stock_rustc,
 stock_rustdoc, incremental_mode, package_index) = sys.argv[1:11]
try:
    raw = open(log_path, encoding="utf-8", errors="replace").read()
except Exception:
    raw = ""
running_raw = [
    match.group(1).strip()
    for match in re.finditer(r"^\s*Running `(.+?)`\s*$", raw, re.MULTILINE)
]
running = []
invalid = 0
for command in running_raw:
    try:
        running.append(shlex.split(command))
    except ValueError:
        invalid += 1
compiler_commands = []
rustdoc_commands = []
unrecognized = []
build_script_programs = []
noncompilation_compiler_programs = []
for argv in running:
    if not argv:
        continue
    program = argv[0]
    has_crate_name = any(
        token == "--crate-name" or token.startswith("--crate-name=")
        for token in argv
    )
    if has_crate_name:
        if program == stock_rustc:
            compiler_commands.append(argv)
        elif program == stock_rustdoc or os.path.basename(program).startswith("rustdoc"):
            rustdoc_commands.append(argv)
        else:
            unrecognized.append(argv)
    elif os.path.basename(program) in ("rustc", "rustdoc"):
        # `rustc -vV` and similar queries are not compilation units and are
        # not treated as an unrecognized compiler.
        noncompilation_compiler_programs.append(argv)
    else:
        build_script_programs.append(argv)

def incremental_flag(argv):
    for position, token in enumerate(argv):
        if token == "-C" and position + 1 < len(argv):
            if argv[position + 1].startswith("incremental"):
                return True
        elif re.match(r"^-Cincremental(?:=|$)", token):
            return True
    return False

def z_flags(argv):
    found = []
    for position, token in enumerate(argv):
        if token == "-Z" and position + 1 < len(argv):
            found.append("-Z" + argv[position + 1])
        elif token.startswith("-Z") and token != "-Z":
            found.append(token)
    return found

def crate_name(argv):
    for position, token in enumerate(argv):
        if token == "--crate-name" and position + 1 < len(argv):
            return argv[position + 1]
        if token.startswith("--crate-name="):
            return token.split("=", 1)[1]
    return None

# Exact local-unit scope comes from the locked offline package index, never
# from a path prefix.  Cargo names dependencies with registry/git metadata
# sources; workspace/path packages have a null source and are classified local.
name_kinds = {}
local_classification_ok = False
if package_index and os.path.isfile(package_index):
    try:
        index_doc = json.load(open(package_index, encoding="utf-8"))
        for package in index_doc.get("packages") or []:
            names = [package.get("name")]
            names += [target.get("name")
                      for target in package.get("targets") or []]
            for name in names:
                if not isinstance(name, str) or not name:
                    continue
                for variant in (name, name.replace("-", "_")):
                    name_kinds.setdefault(variant, set()).add(
                        package.get("kind")
                    )
        local_classification_ok = True
    except (OSError, ValueError):
        name_kinds = {}
local_names = {
    name for name, kinds in name_kinds.items() if kinds == {"local"}
}
local_classification_ok = (
    local_classification_ok and (bool(local_names) or not compiler_commands)
)
ambiguous_names = {
    name for name, kinds in name_kinds.items()
    if "local" in kinds and len(kinds) > 1
}

def capped_lints(argv):
    for position, token in enumerate(argv):
        if token == "--cap-lints" and position + 1 < len(argv):
            return argv[position + 1] == "allow"
        if token.startswith("--cap-lints="):
            return token.split("=", 1)[1] == "allow"
    return False

local_commands = []
ambiguous_commands = []
nonlocal_commands = []
for argv in compiler_commands:
    name = crate_name(argv)
    if name in ambiguous_names:
        ambiguous_commands.append(argv)
    elif name in local_names:
        if capped_lints(argv):
            # Cargo caps future-incompat dependency lints at allow; a local
            # package always carries its own lint flags, so this is nonlocal.
            nonlocal_commands.append(argv)
        else:
            local_commands.append(argv)
    else:
        nonlocal_commands.append(argv)
local_incremental = [
    argv for argv in local_commands if incremental_flag(argv)
]
nonlocal_incremental = [
    argv for argv in nonlocal_commands if incremental_flag(argv)
]
incremental = [argv for argv in compiler_commands if incremental_flag(argv)]
all_z = [flag for argv in compiler_commands for flag in z_flags(argv)]
if incremental_mode == "on":
    # Verify local-unit coverage; registry/git scope is reported, never
    # required.  Cargo normally withholds -C incremental from dependencies, but
    # an observed nonlocal flag is evidence, not a harness failure.
    if local_commands:
        effective_local = len(local_incremental) == len(local_commands)
        policy_ok = effective_local
    else:
        effective_local = None
        policy_ok = True
    expected_incremental = "local-units-required;registry-reported-not-enabled"
elif incremental_mode == "ci":
    effective_local = False
    policy_ok = not incremental
    expected_incremental = "disabled-by-ci"
else:
    effective_local = None
    policy_ok = False
    expected_incremental = "invalid-mode"
if arm == "fork":
    allowed_z = [
        flag for flag in all_z
        if flag == "-Zremap-cwd-prefix=."
        or flag.startswith("-Zallow-features=")
    ]
else:
    allowed_z = []
disallowed_z = [flag for flag in all_z if flag not in allowed_z]
program_ok = all(
    argv and argv[0] == stock_rustc for argv in compiler_commands
)
payload = {
    "schema": "ferun.scenario-one.rustc-commands/v2",
    "arm": arm,
    "index": int(index),
    "worktree": worktree,
    "build_exit_code": int(rc),
    "log_path": log_path,
    "cargo_verbose_logging_only": True,
    "cargo_argv": [
        "cargo", "build", "-p", "leptos", "--locked",
        "--message-format=json", "-v",
    ],
    "raw_running_command_count": len(running_raw),
    "parsed_running_command_count": len(running),
    "invalid_running_command_count": invalid,
    "compiler_command_count": len(compiler_commands),
    "rustdoc_command_count": len(rustdoc_commands),
    "build_script_program_count": len(build_script_programs),
    "noncompilation_rustc_program_count": len(noncompilation_compiler_programs),
    "unrecognized_compiler_command_count": len(unrecognized),
    "unrecognized_compiler_commands": [
        command[:32] for command in unrecognized[:16]
    ],
    "compiler_commands_nonempty": bool(compiler_commands),
    "running_rustc_commands": [
        " ".join(argv) for argv in compiler_commands[:64]
    ],
    "running_rustc_commands_truncated": len(compiler_commands) > 64,
    "incremental_flag_command_count": len(incremental),
    "incremental_split_or_joined_flag_seen": bool(incremental),
    "incremental_mode": incremental_mode,
    "incremental_scope": expected_incremental,
    "incremental_scope_rule": (
        "local units come from the locked offline package index (metadata "
        "source null); registry/git units are the remainder, never a path prefix"
    ),
    "local_package_index_path": package_index or None,
    "local_unit_classification_ok": local_classification_ok,
    "local_ambiguous_crate_names": sorted(ambiguous_names),
    "local_ambiguous_command_count": len(ambiguous_commands),
    "local_unit_rule": (
        "workspace/local package name from locked offline metadata, excluding "
        "Cargo dependency --cap-lints allow units; ambiguous names are reported"
    ),
    "local_compiler_command_count": len(local_commands),
    "local_incremental_flag_command_count": len(local_incremental),
    "nonlocal_compiler_command_count": len(nonlocal_commands),
    "nonlocal_incremental_flag_command_count": len(nonlocal_incremental),
    "effective_incremental_for_local_units": effective_local,
    "incremental_policy_ok": policy_ok,
    "z_flag_command_count": len(all_z),
    "allowed_z_flags": allowed_z,
    "disallowed_z_flags": disallowed_z,
    "all_programs_are_absolute_stock_rustc": program_ok,
    "stock_rustc": stock_rustc,
    "stock_rustdoc": stock_rustdoc,
    "harness_added_incremental_flag": False,
    "harness_added_z_flag": False,
    "rustc_wrapper_present": False,
    "measured_state": {
        "CARGO_INCREMENTAL": "1" if incremental_mode == "on" else "unset",
        "CI": "1",
        "CARGO_FORK_AUTO_UPDATE": "0",
        "CARGO_CACHE_RUSTC_INFO": "0",
        "RUSTC_WRAPPER": "unset",
        "RUSTFLAGS": "unset",
        "RUSTC_BOOTSTRAP": "unset",
    },
    "note": (
        "Only actual --crate-name rustc compilations are selected; build "
        "script programs and rustdoc are excluded, and any other compiler "
        "program is unrecognized. Cargo -v is observability only. "
        f"FERUN_SCENARIO_INCREMENTAL={incremental_mode}: "
        + (
            "CARGO_INCREMENTAL=1 is set on measured Cargo calls; actual local "
            "-C incremental coverage is recorded (zero is a failure, partial "
            "coverage is reported), and any nonlocal flag is observed scope "
            "evidence, not required."
            if incremental_mode == "on" else
            "CARGO_INCREMENTAL is unset and no -C incremental is allowed."
        )
        + " RUSTFLAGS/RUSTC_WRAPPER are unset and the harness adds no -Z. "
        "Fork may carry only its exact default -Zremap-cwd-prefix=. or "
        "-Zallow-features=... flags."
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
print(len(compiler_commands), len(incremental), len(all_z),
      len(disallowed_z), len(unrecognized), str(program_ok).lower(),
      len(local_commands), len(local_incremental), len(nonlocal_incremental),
      str(policy_ok).lower(), str(local_classification_ok).lower(),
      "unknown" if effective_local is None else str(effective_local).lower())
PY
)" || {
    RUSTC_COMPILER_COUNT=0
    RUSTC_INCREMENTAL_COUNT=0
    RUSTC_Z_COUNT=0
    RUSTC_DISALLOWED_Z_COUNT=0
    RUSTC_UNRECOGNIZED_COUNT=0
    RUSTC_PROGRAM_OK=false
    RUSTC_LOCAL_COUNT=0
    RUSTC_LOCAL_INCREMENTAL_COUNT=0
    RUSTC_NONLOCAL_INCREMENTAL_COUNT=0
    RUSTC_INCREMENTAL_POLICY_OK=false
    RUSTC_LOCAL_CLASSIFICATION_OK=false
    RUSTC_EFFECTIVE_LOCAL_INCREMENTAL=unknown
    note "could not record actual compiler commands for arm=$ARM wt-$index"
    return 0
  }
  read -r RUSTC_COMPILER_COUNT RUSTC_INCREMENTAL_COUNT RUSTC_Z_COUNT \
    RUSTC_DISALLOWED_Z_COUNT RUSTC_UNRECOGNIZED_COUNT RUSTC_PROGRAM_OK \
    RUSTC_LOCAL_COUNT RUSTC_LOCAL_INCREMENTAL_COUNT \
    RUSTC_NONLOCAL_INCREMENTAL_COUNT RUSTC_INCREMENTAL_POLICY_OK \
    RUSTC_LOCAL_CLASSIFICATION_OK RUSTC_EFFECTIVE_LOCAL_INCREMENTAL \
    <<< "$summary"
  emit rustc_commands "index=$index" "compiler_commands=$RUSTC_COMPILER_COUNT" \
    "incremental=$RUSTC_INCREMENTAL_COUNT" "z_flags=$RUSTC_Z_COUNT" \
    "disallowed_z=$RUSTC_DISALLOWED_Z_COUNT" \
    "unrecognized=$RUSTC_UNRECOGNIZED_COUNT" \
    "absolute_stock_rustc=$RUSTC_PROGRAM_OK" \
    "mode=$INCREMENTAL_MODE" "local=$RUSTC_LOCAL_COUNT" \
    "local_incremental=$RUSTC_LOCAL_INCREMENTAL_COUNT" \
    "nonlocal_incremental=$RUSTC_NONLOCAL_INCREMENTAL_COUNT" \
    "incremental_policy_ok=$RUSTC_INCREMENTAL_POLICY_OK" \
    "local_classification_ok=$RUSTC_LOCAL_CLASSIFICATION_OK" \
    "effective_local_incremental=$RUSTC_EFFECTIVE_LOCAL_INCREMENTAL"
}

write_measured_state() {
  local out="$REPORT_DIR/measured-state.json"
  local actual
  actual="$("${measured_env[@]}" "$PYTHON" - <<'PY'
import json, os
keys = [
    "CARGO_INCREMENTAL", "CI", "CARGO_FORK_AUTO_UPDATE",
    "CARGO_CACHE_RUSTC_INFO", "RUSTC_WRAPPER", "RUSTFLAGS",
    "RUSTC_BOOTSTRAP", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN",
]
print(json.dumps({key: os.environ.get(key, "unset") for key in keys},
                 sort_keys=True))
PY
)" || actual='{}'
  "$PYTHON" - "$out" "$ARM" "$actual" "$REPORT_DIR/builds" \
    "$INCREMENTAL_MODE" <<'PY'
import glob, json, sys
out, arm, actual, builds_dir, incremental_mode = sys.argv[1:6]
try:
    actual_state = json.loads(actual)
except Exception:
    actual_state = {}
files = []
total = 0
nonempty = True
incremental = 0
z_flags = 0
program_ok = True
local_total = 0
local_incremental_total = 0
nonlocal_incremental_total = 0
policy_ok = True
classification_ok = True
effective_modes = []
for path in sorted(glob.glob(builds_dir + "/rustc-*.json")):
    try:
        record = json.load(open(path, encoding="utf-8"))
    except Exception:
        continue
    count = int(record.get("compiler_command_count") or 0)
    build_path = builds_dir + f"/build-{record.get('index')}.json"
    all_fresh = False
    try:
        build = json.load(open(build_path, encoding="utf-8"))
        all_fresh = (
            int(build.get("compiled") or 0) == 0
            and int(build.get("fresh") or 0) > 0
            and int(build.get("compiler_artifacts") or 0) > 0
        )
    except Exception:
        all_fresh = False
    files.append({
        "path": path,
        "index": record.get("index"),
        "compiler_command_count": count,
        "compiler_commands_nonempty": bool(
            record.get("compiler_commands_nonempty")
        ),
        "verified_all_fresh_from_build_json": all_fresh,
        "incremental_flag_command_count": record.get(
            "incremental_flag_command_count", 0
        ),
        "incremental_mode": record.get("incremental_mode"),
        "incremental_scope": record.get("incremental_scope"),
        "local_compiler_command_count": record.get(
            "local_compiler_command_count", 0
        ),
        "local_incremental_flag_command_count": record.get(
            "local_incremental_flag_command_count", 0
        ),
        "nonlocal_compiler_command_count": record.get(
            "nonlocal_compiler_command_count", 0
        ),
        "nonlocal_incremental_flag_command_count": record.get(
            "nonlocal_incremental_flag_command_count", 0
        ),
        "effective_incremental_for_local_units": record.get(
            "effective_incremental_for_local_units"
        ),
        "incremental_policy_ok": bool(record.get("incremental_policy_ok")),
        "local_unit_classification_ok": bool(
            record.get("local_unit_classification_ok")
        ),
        "z_flag_command_count": record.get("z_flag_command_count", 0),
        "disallowed_z_flag_count": len(record.get("disallowed_z_flags") or []),
        "all_programs_are_absolute_stock_rustc": bool(
            record.get("all_programs_are_absolute_stock_rustc")
        ),
    })
    total += count
    nonempty = nonempty and (count > 0 or all_fresh)
    incremental += int(record.get("incremental_flag_command_count") or 0)
    local_total += int(record.get("local_compiler_command_count") or 0)
    local_incremental_total += int(
        record.get("local_incremental_flag_command_count") or 0
    )
    nonlocal_incremental_total += int(
        record.get("nonlocal_incremental_flag_command_count") or 0
    )
    policy_ok = policy_ok and bool(record.get("incremental_policy_ok"))
    classification_ok = classification_ok and bool(
        record.get("local_unit_classification_ok")
    )
    effective_modes.append(
        record.get("effective_incremental_for_local_units")
    )
    z_flags += int(record.get("z_flag_command_count") or 0)
    program_ok = program_ok and bool(
        record.get("all_programs_are_absolute_stock_rustc")
    )
non_null_effective = [value for value in effective_modes if value is not None]
effective_local = all(non_null_effective) if non_null_effective else None
expected = {
    "CARGO_INCREMENTAL": "1" if incremental_mode == "on" else "unset",
    "CI": "1",
    "CARGO_FORK_AUTO_UPDATE": "0",
    "CARGO_CACHE_RUSTC_INFO": "0",
    "RUSTC_WRAPPER": "unset",
    "RUSTFLAGS": "unset",
    "RUSTC_BOOTSTRAP": "unset",
    "RUSTUP_HOME": "unset",
    "RUSTUP_TOOLCHAIN": "unset",
}
payload = {
    "schema": "ferun.scenario-one.measured-state/v1",
    "arm": arm,
    "actual_measured_child_env": actual_state,
    "expected_same_run_constants": expected,
    "same_run_constant_values_match": all(
        actual_state.get(key) == value
        for key, value in expected.items()
        if key != "RUSTC_BOOTSTRAP" or arm != "fork"
    ),
    "pinned_cargo_defaults": {
        "CARGO_FORK_AUTO_UPDATE": "0",
        "CARGO_CACHE_RUSTC_INFO": "0",
        "both_default_off": True,
    },
    "rustc_command_records": files,
    "compiler_command_count_total": total,
    "all_builds_have_compiler_commands_or_verified_all_fresh": (
        nonempty and bool(files)
    ),
    "rustc_incremental_flag_command_count_total": incremental,
    "incremental_mode": incremental_mode,
    "incremental_scope": (
        "local-units-required;registry-reported-not-enabled"
        if incremental_mode == "on" else "disabled-by-ci"
    ),
    "local_compiler_command_count_total": local_total,
    "local_incremental_flag_command_count_total": local_incremental_total,
    "nonlocal_incremental_flag_command_count_total": nonlocal_incremental_total,
    "effective_incremental_for_local_units": effective_local,
    "incremental_policy_ok": policy_ok and bool(files),
    "local_unit_classification_ok": classification_ok and bool(files),
    "rustc_z_flag_command_count_total": z_flags,
    "all_rustc_programs_are_absolute_stock_rustc": program_ok and bool(files),
    "harness_added_incremental_flag": False,
    "harness_added_z_flag": False,
    "rustc_wrapper_present": False,
    "note": (
        "Actual measured child environment and actual selected --crate-name "
        "rustc compilations from build-0..4 stderr. Build-script programs and "
        "rustdoc are excluded. Local units come from the locked offline package "
        "index and registry/git units from the remainder. "
        + (
            "FERUN_SCENARIO_INCREMENTAL=on: CARGO_INCREMENTAL=1 is expected on "
            "measured Cargo calls; actual local -C incremental coverage is "
            "recorded (zero is a failure, partial is reported) and nonlocal "
            "flags are observed scope evidence. "
            if incremental_mode == "on" else
            "FERUN_SCENARIO_INCREMENTAL=ci: CARGO_INCREMENTAL is unset and any "
            "-C incremental in an actual command is an evidence failure. "
        )
        + "CI=1, RUSTFLAGS/RUSTC_WRAPPER are unset, both pinned Cargo default "
        "switches are off, and the harness adds no -C incremental and no -Z."
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  emit measured_state "path=$out"
}

block() {
  local reason="$1" rc="${2:-1}"
  [ "$rc" -ne 0 ] || rc=1
  STATUS="blocked"
  REASON="$reason"
  log "BLOCKED: $reason"
  note "blocked: $reason"
  emit block "reason=$reason"
  exit "$rc"
}

fail_arm() {
  STATUS="failed"
  REASON="$*"
  log "FAILED: $*"
  note "failed: $*"
  emit fail "reason=$*"
  exit 1
}

create_apfs_volume() {
  local label="$1" size="$2" volname="$3" setup leaf parent_id empty_id image_id attach_log
  setup="$("$PYTHON" -c "$VOLUME_VERIFY_PY" --action prepare --mount "$BASE")" ||
    fail_arm "cannot allocate a private $label volume directory"
  read -r leaf parent_id empty_id <<< "$setup"
  VOLUME_MOUNT="$BASE/$leaf/apfs"
  VOLUME_IMAGE="$BASE/$leaf/$label.sparseimage"
  VOLUME_ARGS=(--mount "$VOLUME_MOUNT" --image "$VOLUME_IMAGE" --parent-id "$parent_id" --empty-id "$empty_id")
  attach_log="$RAW_DIR/logs/$label-attach.plist"
  image_id="$(run_before_preflight_reserve "$PYTHON" -c "$VOLUME_VERIFY_PY" "${VOLUME_ARGS[@]}" \
    --action create --size "$size" --volname "$volname" 2> "$RAW_DIR/logs/$label-image.log")" ||
    fail_arm "could not create the private $label APFS image"
  VOLUME_ARGS+=(--image-id "$image_id")
  run_before_preflight_reserve "$PYTHON" -c "$VOLUME_VERIFY_PY" "${VOLUME_ARGS[@]}" --action attach \
    > "$attach_log" 2>> "$RAW_DIR/logs/$label-image.log" ||
    fail_arm "could not attach the private $label APFS image; leaving it untouched"
  verify_apfs_volume "$label" "$attach_log" "${VOLUME_ARGS[@]}"
}

detach_verified_mount() {
  local binding="$1"
  shift
  [ -n "$binding" ] || return 0
  "$PYTHON" -c "$VOLUME_VERIFY_PY" "$@" --action detach --binding "$binding" || {
    log "warning: private image retained; no forced or path-only detach fallback"
    return 1
  }
}

cleanup_image() {
  if [ "${MEASURED_CLEANUP_UNKNOWN:-0}" = "1" ]; then
    log "warning: measured volume retained because launchd/uninstall cleanup is unknown; no detach performed"
    return 0
  fi
  detach_verified_mount "$MEASUREMENT_BINDING" ${MEASUREMENT_VOLUME_ARGS[@]+"${MEASUREMENT_VOLUME_ARGS[@]}"}
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
fixture_cleanup() {
  detach_verified_mount "$FIXTURE_BINDING" ${FIXTURE_VOLUME_ARGS[@]+"${FIXTURE_VOLUME_ARGS[@]}"}
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
write_report() {
  local rc="$1"
  local i logfile
  for ((i = 0; i < WORKTREES; i++)); do
    for logfile in "build-$i" "seed-$i" "gc-$i" "prefetch"; do
      if [ -f "$RAW_DIR/logs/$logfile.log" ]; then
        {
          head -n 60 "$RAW_DIR/logs/$logfile.log" 2>/dev/null || true
          if [ "$(wc -l < "$RAW_DIR/logs/$logfile.log" 2>/dev/null || echo 0)" -gt 280 ]; then
            printf '%s\n' '... bounded tail ...'
            tail -n 220 "$RAW_DIR/logs/$logfile.log" 2>/dev/null || true
          fi
        } > "$LOGS/$logfile.tail.log" 2>/dev/null || true
      fi
    done
  done
  for logfile in "host" "fetch" "toolchain" "fork" "ferun-build"; do
    if [ -f "$RAW_DIR/logs/$logfile.log" ]; then
      tail -n 300 "$RAW_DIR/logs/$logfile.log" > "$LOGS/$logfile.tail.log" 2>/dev/null || true
    fi
  done
  SCENARIO_WORKTREES="$WORKTREES" \
    "$PYTHON" - "$REPORT_DIR" "$ARM" "$STATUS" "$REASON" "$rc" "$CONTRACT_SEED" "$CONTRACT_GC" \
    "${WORKTREE_ADD_KIB[*]}" <<'PY' || true
import glob, json, os, sys
from pathlib import Path

report_dir = Path(sys.argv[1])
arm, status, reason, rc = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
seed_contract, gc_contract = sys.argv[6], sys.argv[7]
try:
    worktree_count = int(os.environ.get("SCENARIO_WORKTREES", "5"))
except ValueError:
    worktree_count = 5
def add_value(value):
    # `unset` (and any other non-numeric token) means not measured.  A real
    # signed delta, including -1 KiB, stays an int.
    try:
        return int(value)
    except ValueError:
        return None
def load(name):
    path = report_dir / name
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as err:
        return {"read_error": str(err)}

def load_many(folder):
    out = []
    for path in sorted((report_dir / folder).glob("*.json")):
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception as err:
            out.append({"path": path.name, "read_error": str(err)})
    return out

try:
    worktree_add_kib = [add_value(value) for value in sys.argv[8].split()]
except IndexError:
    worktree_add_kib = [None] * worktree_count
if len(worktree_add_kib) != worktree_count:
    worktree_add_kib = [None] * worktree_count

timeline = []
timeline_path = report_dir / "timeline.jsonl"
if timeline_path.is_file():
    for line in timeline_path.read_text(encoding="utf-8").splitlines():
        try:
            timeline.append(json.loads(line))
        except Exception:
            timeline.append({"raw": line})

notes = []
notes_path = report_dir / "notes.txt"
if notes_path.is_file():
    notes = [line for line in notes_path.read_text(encoding="utf-8").splitlines() if line]

df_summary = load("df-summary.json")
builds = [
    x for x in load_many("builds")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.build/v1"
]
seeds = [
    x for x in load_many("seed")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.seed/v1"
]
gcs = [
    x for x in load_many("gc")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.gc/v1"
]
manifest_deltas = [
    x for x in load_many("manifests")
    if isinstance(x, dict)
    and x.get("schema") == "ferun.scenario-one.manifest-delta/v1"
]
fixture_integrity = [
    x for x in load_many("manifests")
    if isinstance(x, dict)
    and x.get("schema") == "ferun.scenario-one.fixture-integrity/v1"
]
volume_verifications = [
    x for x in load_many("volumes")
    if isinstance(x, dict)
    and x.get("schema") == "ferun.scenario-one.volume-verification/v1"
]

def checkpoint_delta(record):
    before = record.get("used_kib_before")
    after = record.get("used_kib_after")
    if isinstance(before, int) and isinstance(after, int):
        return after - before
    return None

builds_by_index = {
    int(item["index"]): item for item in builds
    if isinstance(item.get("index"), int)
}
seeds_by_index = {
    int(item["index"]): item for item in seeds
    if isinstance(item.get("index"), int)
}
gcs_by_index = {
    int(item["index"]): item for item in gcs
    if isinstance(item.get("index"), int)
}
donor_record = next((item for item in gcs if item.get("index") == "donor"), None)

df_sampling_failures = []

def stable_df(label, summary_key):
    path = report_dir / "df" / f"sample-{label}.json"
    failure = {"label": label, "path": str(path)}
    try:
        sample = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:
        failure["error"] = f"stable sample record unreadable: {error}"
        df_sampling_failures.append(failure)
        return None
    if not isinstance(sample, dict):
        failure["error"] = "stable sample record is not an object"
        df_sampling_failures.append(failure)
        return None
    samples = sample.get("samples_used_kib")
    used = sample.get("used_kib")
    drift = sample.get("drift_kib")
    if (sample.get("schema") != "ferun.scenario-one.df-sample/v1"
            or sample.get("ok") is not True
            or sample.get("stable") is not True
            or not isinstance(samples, list) or len(samples) < 2
            or any(type(item) is not int or item < 0 for item in samples)
            or type(used) is not int or used < 0
            or type(sample.get("read_count")) is not int
            or sample["read_count"] < len(samples)
            or type(drift) is not int
            or drift != max(samples) - min(samples)
            or used != samples[-1]):
        failure["error"] = "sample record is missing, unstable, or inconsistent"
        failure["record"] = sample
        df_sampling_failures.append(failure)
        return None
    summary_value = (df_summary or {}).get(summary_key)
    if isinstance(summary_value, int) and summary_value != used:
        failure["error"] = (
            f"df-summary {summary_key}={summary_value} != stable sample {used}"
        )
        failure["record"] = sample
        df_sampling_failures.append(failure)
        return None
    return used

post_fetch = stable_df("post-fetch", "post_fetch_used_kib")
final_used = stable_df("final", "final_used_kib")
baseline_used = stable_df(
    "baseline-pre-install-fetch", "baseline_pre_install_fetch_used_kib"
)
setup_used = stable_df(
    "post-setup-pre-fetch", "post_setup_pre_fetch_used_kib"
)

def worktree_endpoint(index):
    gc_record = gcs_by_index.get(index)
    if gc_record and isinstance(gc_record.get("used_kib_after"), int):
        return gc_record["used_kib_after"]
    build_record = builds_by_index.get(index)
    if build_record and isinstance(build_record.get("used_kib_after"), int):
        return build_record["used_kib_after"]
    return None

def add_delta(index):
    if 0 <= index < len(worktree_add_kib):
        return worktree_add_kib[index]
    return None

per_worktree = {}
previous_endpoint = post_fetch if isinstance(post_fetch, int) else None
for index in range(worktree_count):
    build_record = builds_by_index.get(index) or {}
    seed_record = seeds_by_index.get(index) or {}
    gc_record = gcs_by_index.get(index) or {}
    metadata = build_record.get("metadata") or {}
    row = {
        "index": index,
        "worktree": (build_record.get("worktree")
                     or gc_record.get("worktree")
                     or seed_record.get("destination")),
        "worktree_add_kib": add_delta(index),
        "seed_kib": checkpoint_delta(seed_record),
        "build_kib": checkpoint_delta(build_record),
        "gc_kib": checkpoint_delta(gc_record),
        "donor_gc_kib": None,
        "metadata_harness_kib": metadata.get("used_kib_delta"),
        "bucket_start_kib": None,
        "bucket_end_kib": None,
        "bucket_kib": None,
        "phase_sum_kib": None,
        "bucket_minus_phases_kib": None,
        "deferred_donor_gc_included_kib": None,
        "wt_total_kib": None,
        "build_only_wt_total_kib": None,
        "measured": False,
    }
    endpoint = worktree_endpoint(index)
    if previous_endpoint is not None and endpoint is not None:
        row["bucket_start_kib"] = previous_endpoint
        row["bucket_end_kib"] = endpoint
        row["bucket_kib"] = endpoint - previous_endpoint
    if endpoint is not None:
        previous_endpoint = endpoint
    phases = [
        row["worktree_add_kib"], row["seed_kib"], row["build_kib"], row["gc_kib"]
    ]
    phases = [value for value in phases if isinstance(value, int)]
    if phases:
        row["phase_sum_kib"] = sum(phases)
        if isinstance(row["bucket_kib"], int):
            row["bucket_minus_phases_kib"] = row["bucket_kib"] - row["phase_sum_kib"]
    per_worktree[index] = row

donor_phase_kib = checkpoint_delta(donor_record) if donor_record else None
last_worktree_end = worktree_endpoint(worktree_count - 1)
donor_attribution_kib = None
tail_kib = None
if isinstance(last_worktree_end, int) and isinstance(final_used, int):
    if donor_record:
        donor_attribution_kib = final_used - last_worktree_end
    else:
        # No arm defers donor GC; keep any post-last-build tail (usually 0 KiB)
        # in the last worktree so the signed sum still equals the headline exactly.
        tail_kib = final_used - last_worktree_end
if donor_record:
    per_worktree[0]["donor_gc_kib"] = donor_phase_kib
    per_worktree[0]["deferred_donor_gc_included_kib"] = donor_attribution_kib
for index, row in per_worktree.items():
    bucket = row["bucket_kib"]
    if isinstance(bucket, int):
        total = bucket
        if (index == 0 and donor_record
                and isinstance(donor_attribution_kib, int)):
            total += donor_attribution_kib
        if (index == worktree_count - 1 and not donor_record
                and isinstance(tail_kib, int)):
            total += tail_kib
            row["post_last_build_tail_kib"] = tail_kib
        row["wt_total_kib"] = total
        row["measured"] = True
        add = row["worktree_add_kib"]
        # wt-0 was added before post-fetch, so its add is never subtracted from
        # the build-only basis; only measured post-fetch JIT adds are.
        if index > 0 and isinstance(add, int):
            row["build_only_wt_total_kib"] = total - add
        elif index == 0:
            row["build_only_wt_total_kib"] = total

raw_headline_kib = None
if isinstance(final_used, int) and isinstance(post_fetch, int):
    raw_headline_kib = final_used - post_fetch
post_fetch_worktree_add_kib = None
if all(isinstance(add_delta(index), int) for index in range(1, worktree_count)):
    post_fetch_worktree_add_kib = sum(
        add_delta(index) for index in range(1, worktree_count)
    )
build_only_headline_kib = None
if (isinstance(raw_headline_kib, int)
        and isinstance(post_fetch_worktree_add_kib, int)):
    build_only_headline_kib = raw_headline_kib - post_fetch_worktree_add_kib
attributed_kib = sum(
    row["wt_total_kib"] for row in per_worktree.values()
    if isinstance(row["wt_total_kib"], int)
)
attributed_build_only_kib = sum(
    row["build_only_wt_total_kib"] for row in per_worktree.values()
    if isinstance(row["build_only_wt_total_kib"], int)
)
metadata_total_kib = sum(
    row["metadata_harness_kib"] for row in per_worktree.values()
    if isinstance(row["metadata_harness_kib"], int)
)
raw_reconciles = None
raw_residual_kib = None
if raw_headline_kib is not None:
    raw_residual_kib = raw_headline_kib - attributed_kib
    raw_reconciles = raw_residual_kib == 0
build_only_reconciles = None
build_only_residual_kib = None
if build_only_headline_kib is not None:
    build_only_residual_kib = build_only_headline_kib - attributed_build_only_kib
    build_only_reconciles = build_only_residual_kib == 0

worktree_setup_kib = None
dependency_download_kib = None
if isinstance(setup_used, int) and isinstance(baseline_used, int):
    worktree_setup_kib = setup_used - baseline_used
if isinstance(post_fetch, int) and isinstance(setup_used, int):
    dependency_download_kib = post_fetch - setup_used

physical = {
    "schema": "ferun.scenario-one.physical/v1",
    "arm": arm,
    "checkpoint_order": [
        "baseline-pre-install-fetch",
        "post-setup-pre-fetch",
        "post-fetch",
        "seed/build/per-build-maintenance per worktree (wt-0 first)",
        "final",
    ],
    "headline": {
        "metric": "apfs_final_minus_post_fetch_minus_post_fetch_worktree_adds_kib",
        "value_kib": build_only_headline_kib,
        "basis": (
            "raw df -kP on the dedicated APFS image; final minus post-fetch, "
            "less the signed just-in-time worktree-add deltas measured after "
            "the post-fetch checkpoint"
        ),
        "raw_final_minus_post_fetch_kib": raw_headline_kib,
        "post_fetch_worktree_add_kib": post_fetch_worktree_add_kib,
        "basis_raw": (
            "raw df -kP on the dedicated APFS image; final minus post-fetch "
            f"(the {worktree_count} builds, seed, per-build maintenance and any "
            "just-in-time worktree adds)"
        ),
        "ratio_basis_only": True,
        "excludes": [
            "common cargo dependency downloads (post-setup-pre-fetch -> post-fetch)",
            "git object store and donor worktree materialization "
            "(baseline-pre-install-fetch -> post-setup-pre-fetch)",
            "toolchains, fork payload installation, and the Ferun A build "
            "outside the measured image",
        ],
        "excludes_note": (
            f"worktrees one through {worktree_count - 1} are added "
            "just-in-time after the post-fetch checkpoint; their signed df "
            "deltas are measured individually, subtracted into the build-only "
            "headline above, and reported per worktree as `worktree_add_kib`."
        ),
        "includes": [
            "signed per-worktree seed, build and per-build maintenance deltas "
            "where the arm runs them",
            "Ferun maintenance immediately after every build, including wt-0",
        ],
        "per_worktree_sum_kib": attributed_build_only_kib,
        "raw_per_worktree_sum_kib": attributed_kib,
        "residual_kib": build_only_residual_kib,
        "reconciles_exactly": build_only_reconciles,
        "raw_residual_kib": raw_residual_kib,
        "raw_reconciles_exactly": raw_reconciles,
    },
    "excluded_setup": {
        "worktree_setup_kib": worktree_setup_kib,
        "dependency_download_kib": dependency_download_kib,
        "worktree_setup_basis": (
            "baseline-pre-install-fetch -> post-setup-pre-fetch; includes the git "
            f"object store, {worktree_count} linked worktrees, and the arm-local "
            "Cargo config"
        ),
        "dependency_download_basis": (
            "post-setup-pre-fetch -> post-fetch; one shared cargo fetch --locked"
        ),
    },
    "worktrees": [per_worktree[index] for index in range(worktree_count)],
    "maintenance_schedule": {
        "after_every_build": True,
        "includes_wt_0_donor": True,
        "deferred_donor_gc": False,
        "impl": (gcs_by_index.get(0) or {}).get("maintenance_impl", "not-run"),
    },
    "worktree_count": worktree_count,
    "donor_gc": {
        "deferred": donor_record is not None,
        "phase_delta_kib": donor_phase_kib,
        "attributed_bucket_kib": donor_attribution_kib,
        "bucket_start_kib": last_worktree_end,
        "bucket_end_kib": final_used,
        "included_in_wt_0_total": donor_attribution_kib is not None,
        "tail_after_last_worktree_kib": tail_kib,
        "phase_minus_bucket_kib": (
            donor_phase_kib - donor_attribution_kib
            if isinstance(donor_attribution_kib, int)
            and isinstance(donor_phase_kib, int) else None
        ),
        "note": (
            "legacy compatibility block; current runs schedule maintenance "
            "immediately after every build and do not create a separate donor record"
        ),
    },
    "metadata_harness_kib_total": metadata_total_kib,
    "reconciliation": {
        "headline_kib": build_only_headline_kib,
        "raw_headline_kib": raw_headline_kib,
        "attributed_kib": attributed_build_only_kib,
        "attributed_raw_kib": attributed_kib,
        "post_fetch_worktree_add_kib": post_fetch_worktree_add_kib,
        "residual_kib": build_only_residual_kib,
        "raw_residual_kib": raw_residual_kib,
        "exact": build_only_reconciles,
        "raw_exact": raw_reconciles,
        "note": (
            "Per-worktree buckets are consecutive df checkpoints from post-fetch "
            "to final, so their signed sum equals raw final-minus-post-fetch by "
            "construction. Subtracting each post-fetch just-in-time worktree add "
            "gives the build-only headline, and the per-worktree build-only totals "
            "reconcile to it exactly. The metadata harness phase and any "
            "inter-phase df noise are reported by bucket_minus_phases_kib, not "
            "discarded."
        ),
    },
    "logical_bytes_used_as_freed": False,
}
(report_dir / "physical-deltas.json").write_text(
    json.dumps(physical, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)

payload = {
    "schema": "ferun.scenario-one/v1",
    "arm": arm,
    "status": status,
    "reason": reason or None,
    "exit_code": rc,
    "contract": {
        "install": (
            "ferun install --inputs ABS_JSON --hook-root ABS_GIT_ROOT "
            "--cargo ABS [--reuse-members|--no-local-reuse] --json; member "
            "reuse is cold unless the explicit --reuse-members flag is passed"
        ),
        "seed": seed_contract,
        "gc": gc_contract,
        "maintain": "ABS_FERUN maintain --inputs ABS_FILE (ferun.maintenance.inputs/v1 -> ferun.maintenance/v1)",
    },
    "meta": load("meta.json"),
    "toolchain": load("toolchain.json"),
    "fork": load("fork.json"),
    "ferun_build": load("ferun-build.json"),
    "fixture": load("fixture.json"),
    "fixture_gc_modern": load("fixture-gc-modern.json"),
    "fixture_gc_modern_kept": load("fixture-gc-modern-fixture.json"),
    "fixture_gc_loose": load("fixture-gc-loose.json"),
    "preflight_evidence": load("preflight-evidence.json"),
    "negative_controls": [
        value for value in (
            load("preflight-negative-control/negative-control.json"),
            load("formal-negative-control/negative-control.json"),
        ) if value is not None
    ],
    "final_output_identity": load("final-output-identity.json"),
    "measured_state": load("measured-state.json"),
    "slim_config": load("slim-config.json"),
    "install": load("install.json"),
    "uninstall": load("uninstall.json"),
    "scheduled_maintenance": [
        load(f"maintenance-{index}.json") for index in range(worktree_count)
        if (report_dir / f"maintenance-{index}.json").is_file()
    ],
    "recipient_debug_provenance": load("recipient-debug-provenance.json"),
    "image": load("image.json"),
    "df_summary": df_summary,
    "physical_deltas": physical,
    "worktrees": load("worktrees.json"),
    "builds": builds,
    "loose_object_diagnostics": [
        load(f"builds/loose-diagnostic-{index}.json")
        for index in range(worktree_count)
        if (report_dir / f"builds/loose-diagnostic-{index}.json").is_file()
    ],
    "seed": seeds,
    "hook_accounting": [
        load(f"seed/hook-evidence-{index}.json")
        for index in range(worktree_count)
        if (report_dir / f"seed/hook-evidence-{index}.json").is_file()
    ],
    "gc": gcs,
    "manifests": manifest_deltas,
    "fixture_integrity": fixture_integrity,
    "volume_verification": volume_verifications,
    "df_sampling": (df_summary or {}).get("df_sampling"),
    "df_sampling_failures": df_sampling_failures,
    "df_sampling_stable_only": not df_sampling_failures,
    "post_kickstart_loose_decisions": [
        {
            "index": item.get("index"),
            "path": item.get("loose_object_decisions_path"),
            "decision_count": item.get("loose_object_decision_count"),
            "unresolved_decision_count": (
                item.get("loose_object_unresolved_decision_count")
            ),
            "unresolved_gc_issues": item.get("unresolved_gc_issues"),
            "decisions": item.get("loose_object_decisions"),
        }
        for item in gcs
    ],
    "timeline": timeline,
    "notes": notes,
}
(report_dir / "report.json").write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)

lines = [
    f"# scenario-one: {arm}",
    "",
    f"- Status: **{status}**",
    f"- Exit code: `{rc}`",
]
if reason:
    lines.append(f"- Reason: {reason}")
measured = payload.get("measured_state") or {}
if measured:
    lines.extend([
        f"- Incremental input: `{measured.get('incremental_mode')}`; scope "
        f"`{measured.get('incremental_scope')}`; effective local coverage "
        f"`{measured.get('effective_incremental_for_local_units')}`; local "
        f"flags {measured.get('local_incremental_flag_command_count_total')}/"
        f"{measured.get('local_compiler_command_count_total')}; nonlocal "
        f"flags {measured.get('nonlocal_incremental_flag_command_count_total')}.",
    ])
if build_only_headline_kib is not None:
    excluded = physical["excluded_setup"]
    lines.extend([
        "",
        "## Headline APFS disk (build-only; raw final minus post-fetch reported too)",
        f"- **Build-only headline:** `{build_only_headline_kib}` KiB "
        f"(`{physical['headline']['metric']}`)",
        f"- Raw final minus post-fetch: `{raw_headline_kib}` KiB; "
        f"post-fetch just-in-time worktree adds subtracted: "
        f"`{post_fetch_worktree_add_kib}` KiB",
        "- The build-only headline is the ratio basis; the raw value is reported "
        "beside it, not hidden.",
        f"- Signed per-worktree build-only sum: `{attributed_build_only_kib}` KiB; "
        f"per-build maintenance (including wt-0) is in each total; residual "
        f"`{build_only_residual_kib}` KiB; reconciles exactly "
        f"`{build_only_reconciles}`",
        f"- Raw signed per-worktree bucket sum: `{attributed_kib}` KiB; "
        f"residual `{raw_residual_kib}` KiB; reconciles exactly `{raw_reconciles}`",
        f"- Excluded common dependency download: `{excluded['dependency_download_kib']}` KiB "
        f"(post-setup-pre-fetch -> post-fetch)",
        f"- Excluded git/donor-worktree setup: `{excluded['worktree_setup_kib']}` KiB "
        f"(baseline -> post-setup-pre-fetch)",
        "- Final used and baseline-relative growth are context only; they are not the headline.",
    ])
else:
    lines.extend([
        "",
        "## Headline APFS disk (build-only; raw final minus post-fetch reported too)",
        "- Not available because the final or post-fetch checkpoint is missing, "
        "or a post-fetch worktree-add delta was not measured (blocked run); raw "
        "checkpoints and phase deltas are retained.",
    ])
if df_summary:
    lines.extend([
        "",
        "## Disk context (not the headline)",
        f"- Final used KiB: `{df_summary.get('final_used_kib')}`",
        f"- Baseline-relative growth KiB: "
        f"`{df_summary.get('baseline_relative_final_growth_kib')}` "
        f"(baseline `{df_summary.get('baseline_pre_install_fetch_used_kib')}`); "
        "context only, excluded from the headline",
        f"- Post-fetch baseline used KiB: `{df_summary.get('post_fetch_used_kib')}`; "
        f"post-setup-pre-fetch `{df_summary.get('post_setup_pre_fetch_used_kib')}`",
        f"- Equal-volume requested size: `{df_summary.get('equal_volume_requested_size')}`; "
        f"filesystem `{df_summary.get('filesystem')}`; clone probe `{df_summary.get('clone_probe')}`",
        "- Raw checkpoints: `df/baseline-pre-install-fetch.txt`, "
        "`df/post-setup-pre-fetch.txt`, `df/post-fetch.txt`, `df/final.txt`",
        f"- Raw final `df -kP`: `{(df_summary.get('raw') or {}).get('final', '').strip().splitlines()[-1] if ((df_summary.get('raw') or {}).get('final') or '').strip() else 'missing'}`",
        "- Checkpoints are distinct; logical `du` is never counted as freed bytes.",
    ])
image = payload.get("image") or {}
if image:
    lines.extend([
        "",
        "## Measured image",
        f"- Mount: `{image.get('mount')}`",
        f"- Requested size: `{image.get('requested_size')}`",
        f"- Filesystem: `{image.get('filesystem')}`",
        f"- CoW probe: `{image.get('clone_probe')}`",
        f"- Baseline pre-install/fetch `df -kP` used KiB: `{image.get('df_initial_used_kib')}`",
        f"- Host free at preflight MiB: `{image.get('host_free_mib')}`",
    ])
toolchain = payload.get("toolchain") or {}
if toolchain:
    lines.extend([
        "",
        "## Toolchains",
        f"- Stock Cargo: `{toolchain.get('stock_cargo_version')}` "
        f"sha256 `{toolchain.get('stock_cargo_sha256')}` arch `{toolchain.get('stock_cargo_arch')}`",
        f"- Stock rustc: `{toolchain.get('stock_rustc_version')}` "
        f"sha256 `{toolchain.get('stock_rustc_sha256')}` arch `{toolchain.get('stock_rustc_arch')}`",
        "- Bootstrap policy: harness adds no RUSTC_BOOTSTRAP/-Z; the factory fork may inject its own.",
    ])
preflight_evidence = payload.get("preflight_evidence")
if preflight_evidence:
    lines.extend([
        "",
        "## Preflight scoped GC evidence",
        f"- Audit action counts: `{preflight_evidence.get('audit_action_counts')}`",
        f"- Report action counts: `{preflight_evidence.get('report_action_counts')}`",
        f"- Evidence OK: `{preflight_evidence.get('evidence_ok')}`; "
        f"removed total `{preflight_evidence.get('removed_total')}`",
        f"- Required hosted loose proof: `{preflight_evidence.get('require_loose_fixture')}` "
        f"(measured audit count informational `{preflight_evidence.get('loose_audit_action_count')}`); "
        f"hosted_gc_loose passed: `{preflight_evidence.get('hosted_gc_loose_passed')}`; "
        f"hosted_gc_modern passed: `{preflight_evidence.get('hosted_gc_modern_passed')}`",
    ])
fixture = payload.get("fixture")
if fixture:
    lines.extend([
        "",
        "## B hosted_seed_env fixture",
        f"- Status: **{fixture.get('status')}** (passed `{fixture.get('passed')}`, invoked `{fixture.get('invoked')}`)",
        f"- Checked-out A HEAD: `{fixture.get('checked_out_head')}`",
        f"- Command: `{' '.join(fixture.get('command') or [])}`",
        f"- Separate APFS: `{(fixture.get('separate_apfs') or {}).get('mount')}` "
        f"size `{(fixture.get('separate_apfs') or {}).get('requested_size')}`",
        f"- Benchmark paths contaminated: `{fixture.get('benchmark_paths_contaminated')}`",
        f"- Positive ignored test evidence: `{fixture.get('positive_test_evidence')}` "
        f"(passed `{fixture.get('tests_passed')}`, failed `{fixture.get('tests_failed')}`)",
        f"- Required ignored cases: `{fixture.get('expected_ignored_cases')}`; "
        f"observed `{fixture.get('observed_ignored_cases')}`; "
        f"all passed `{fixture.get('all_expected_ignored_cases_passed')}`; "
        f"names `{fixture.get('ignored_case_names')}`",
        f"- Test-volume env: `FERUN_HOSTED_TEST_VOLUME`=`{(fixture.get('test_volume_env') or {}).get('FERUN_HOSTED_TEST_VOLUME')}`; "
        f"`FERUN_TEST_CARGO`=`{(fixture.get('test_volume_env') or {}).get('FERUN_TEST_CARGO')}`",
        f"- Measured mount `{fixture.get('measured_mount')}` df around fixture: "
        f"`{fixture.get('measured_mount_used_kib_before')}` -> "
        f"`{fixture.get('measured_mount_used_kib_after')}` KiB, "
        f"delta `{fixture.get('measured_mount_used_kib_delta')}` KiB "
        f"(unchanged `{fixture.get('measured_mount_unchanged_during_fixture')}`); "
        "recorded, not a pass/fail gate",
    ])
    if fixture.get("reason"):
        lines.append(f"- Reason: {fixture.get('reason')}")
    if fixture.get("not_run_alternative"):
        lines.append(f"- Direct alternative: {fixture.get('not_run_alternative')}")
ferun_build = payload.get("ferun_build")
if ferun_build:
    lines.extend([
        "",
        "## Ferun A build (outside the measured image)",
        f"- Repo: `{ferun_build.get('repo')}`",
        f"- Immutable commit (shared by both Ferun cells): `{ferun_build.get('commit')}`",
        f"- Built binary SHA-256: `{ferun_build.get('sha256')}`",
        f"- Separate CARGO_HOME/target: `{ferun_build.get('cargo_home')}` / `{ferun_build.get('target_dir')}`",
    ])
fork = payload.get("fork")
if fork:
    lines.extend([
        "",
        "## Official fork payload",
        f"- Tag: `{fork.get('tag')}`",
        f"- Asset: `{fork.get('asset_name')}` from `{fork.get('asset_url')}`",
        f"- Pinned/observed archive SHA-256: `{fork.get('expected_sha256')}` / `{fork.get('observed_sha256')}`",
        f"- Extracted/installed cargo payload SHA-256: `{fork.get('payload_sha256')}`",
        f"- Version/arch: `{fork.get('version')}` / `{fork.get('arch')}`",
        f"- Installed at: `{fork.get('installed_path')}` (rustup proxy hash unchanged: `{fork.get('rustup_proxy_unchanged')}`)",
    ])
def kib(value):
    return "missing" if value is None else str(value)

def build_only_workspace_total_cell(index):
    # The signed workspace total is the per-worktree physical bucket with only
    # the post-fetch JIT worktree-add delta removed (wt-0 was added before the
    # post-fetch checkpoint, so its total is not reduced).  It still contains
    # that worktree's seed, cold build and immediately-scheduled maintenance,
    # and it reconciles to the build-only headline exactly.  Missing is
    # reported as `unmeasured`, never as a fabricated zero.
    row = per_worktree.get(index) or {}
    value = row.get("build_only_wt_total_kib")
    return "unmeasured" if value is None else str(value)

builds = payload.get("builds") or []
if builds:
    lines.extend([
        "",
        "## Five linked worktree builds",
        "| # | worktree | rc | seed | local cold rebuild | elapsed ms | used KiB before/after | build-only net df KiB | signed workspace total (build-only, incl. maintenance) KiB | fresh local/registry/git/unknown | compiled local/registry/git/unknown | incremental logical files/B | du incremental KiB |",
        "|---:|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for item in builds:
        lines.append(
            f"| {item.get('index')} | `{item.get('worktree')}` | {item.get('exit_code')} | "
            f"{item.get('seed_mode')} | {item.get('local_cold_rebuild')} | {item.get('elapsed_ms')} | "
            f"{item.get('used_kib_before')}/{item.get('used_kib_after')} | "
            f"{item.get('net_df_delta_kib')} | "
            f"{build_only_workspace_total_cell(item.get('index'))} | "
            f"{item.get('fresh_local')}/{item.get('fresh_registry')}/"
            f"{item.get('fresh_git')}/{item.get('fresh_unknown')} | "
            f"{item.get('compiled_local')}/{item.get('compiled_registry')}/"
            f"{item.get('compiled_git')}/{item.get('compiled_unknown')} | "
            f"{(item.get('incremental_logical') or {}).get('files') if (item.get('incremental_logical') or {}).get('measured') else 'unmeasured'}/"
            f"{(item.get('incremental_logical') or {}).get('logical_bytes') if (item.get('incremental_logical') or {}).get('measured') else 'unmeasured'} | "
            f"{item.get('du_incremental_kib')} |"
        )
    lines.extend([
        "- The build-only net df column is the per-build phase delta only "
        "(`used_after - used_before`); it never includes maintenance.",
        "- The signed workspace total column is the same row's "
        "`build_only_wt_total_kib` from the per-worktree physical delta: the "
        "consecutive-checkpoint bucket minus that worktree's post-fetch JIT "
        "add, including the immediately-scheduled maintenance (wt-0 included).",
    ])
loose_diags = payload.get("loose_object_diagnostics") or []
if loose_diags:
    lines.extend([
        "",
        "## Loose-object diagnostics (logical lstat only; post-build, pre-kickstart)",
        "Per-candidate reasons use actual Cargo package/artifact paths and "
        "`(st_dev, st_ino)` incremental matches. `nlink>1` is a proven "
        "non-admission reason; unresolved candidates are reported as unresolved, "
        "never as a GC failure or a synthetic positive. These diagnostics are "
        "not df and have no measured-volume writes.",
        "| # | candidates | local | verified-local nlink histogram | exact inode matches | resolved | unresolved | zero reason | evidence |",
        "|---:|---:|---:|---|---:|---:|---:|---|---|",
    ])
    for item in loose_diags:
        lines.append(
            f"| {item.get('index')} | {item.get('candidate_count')} | "
            f"{item.get('local_candidate_count')} | `{item.get('nlink_histogram')}` | "
            f"{item.get('incremental_same_inode_match_count')} | "
            f"{item.get('resolved_reason_count')} | {item.get('unresolved_count')} | "
            f"{item.get('zero_reason') or 'none'} | "
            f"`builds/loose-diagnostic-{item.get('index')}.json` |"
        )
negative_controls = payload.get("negative_controls") or []
if negative_controls:
    lines.extend([
        "",
        "## Unknown-action negative controls (verified hosted_gc_modern fixture)",
        "The original real audit/report pair is validated first; the original "
        "files stay immutable and one copied audit action is replayed as an "
        "unsupported literal through the same `--gc-evidence` validator.",
    ])
    for item in negative_controls:
        lines.append(
            f"- {item.get('phase')} {item.get('arm')}/{item.get('mode')}: "
            f"baseline rc `{(item.get('baseline_validation') or {}).get('exit_code')}` "
            f"ok `{(item.get('baseline_validation') or {}).get('ok')}` "
            f"nonempty `{(item.get('baseline_validation') or {}).get('nonempty_audit')}`; "
            f"unknown replay rc `{(item.get('negative_validation') or {}).get('exit_code')}` "
            f"literal-only `{item.get('literal_name_required')}`; "
            f"real evidence unmodified `{item.get('real_evidence_unmodified')}`; "
            f"fixture `{item.get('fixture_root')}`; "
            f"evidence `{item.get('evidence_path')}`"
        )
provenance = payload.get("recipient_debug_provenance")
if provenance and provenance.get("status") != "not_applicable":
    provenance_status = provenance.get("status")
    reasons = []
    for unit in provenance.get("units") or []:
        cu1 = unit.get("dwarfdump_phase1") or {}
        cu2 = unit.get("dwarfdump_phase2") or {}
        p1 = unit.get("phase1") or {}
        p2 = unit.get("phase2") or {}
        rb1 = p1.get("recipient_breakpoint") or {}
        rb2 = p2.get("recipient_breakpoint") or {}
        rc1 = p1.get("recorded_path_breakpoint") or {}
        rc2 = p2.get("recorded_path_breakpoint") or {}
        reasons.append(
            f"- `{unit.get('label')}` ({unit.get('kind')}; expected fresh "
            f"`{unit.get('expect_fresh')}`, matches "
            f"`{unit.get('kind_matches_expected')}`): "
            f"CU comp_dir phase1 `{cu1.get('comp_dir')}` "
            f"scope `{cu1.get('comp_dir_scope')}`, phase2 "
            f"`{cu2.get('comp_dir')}` scope `{cu2.get('comp_dir_scope')}`; "
            f"requested absolute recipient probe "
            f"`{unit.get('source_abs_recipient')}:{unit.get('line')}`: "
            f"phase1 resolved `{rb1.get('resolved')}` "
            f"actual stop `{rb1.get('actual_stop_path') or 'none'}:{rb1.get('actual_stop_line') or '?'}` "
            f"bp moved `{rb1.get('bp_moved')}` source rendered `{rb1.get('source_available')}` "
            f"no-source `{rb1.get('no_source')}`; "
            f"phase2 resolved `{rb2.get('resolved')}` "
            f"actual stop `{rb2.get('actual_stop_path') or 'none'}:{rb2.get('actual_stop_line') or '?'}` "
            f"bp moved `{rb2.get('bp_moved')}` source rendered `{rb2.get('source_available')}` "
            f"no-source `{rb2.get('no_source')}`; "
            f"recorded-path control phase1 stopped `{rc1.get('stopped')}` "
            f"actual stop `{rc1.get('actual_stop_path') or 'none'}:{rc1.get('actual_stop_line') or '?'}` "
            f"source rendered `{rc1.get('source_available')}` no-source `{rc1.get('no_source')}`; "
            f"recorded-path control phase2 stopped `{rc2.get('stopped')}` "
            f"actual stop `{rc2.get('actual_stop_path') or 'none'}:{rc2.get('actual_stop_line') or '?'}` "
            f"source rendered `{rc2.get('source_available')}` no-source `{rc2.get('no_source')}`; "
            f"selected rlib unchanged `{unit.get('rlib_unchanged')}`"
        )
    positive = provenance.get("positive_hit") or {}
    gate = positive.get("gate") or {}
    treatment = provenance.get("experimental_treatment") or {}
    claim = provenance.get("debugger_source_claim") or {}
    observed = positive.get("observed") or provenance.get("observed_probes") or {}
    lines.extend([
        "",
        f"## Recipient debug provenance ({provenance.get('arm')}, after final df)",
        f"- Status: **{provenance_status}**; observational control "
        f"`{provenance.get('observational_control')}`; A mapping mode "
        f"`{provenance.get('a_mapping_mode')}`; A6 default cold with measured "
        f"member install flag `{treatment.get('install_reuse_flag')}` "
        f"(measured member arm opted in "
        f"`{treatment.get('measured_member_arm_opted_in')}`); A6 "
        f"enabled `{treatment.get('enabled')}`; A6 treatment verified "
        f"`{treatment.get('verified')}`",
        f"- Exact recipient file:line + rendered source for the same selected "
        f"probes: phase1 (donor present) `{gate.get('phase1_exact_hits')}/"
        f"{gate.get('unit_count')}`, phase2 (donor removed) "
        f"`{gate.get('phase2_exact_hits')}/{gate.get('unit_count')}`, both "
        f"`{gate.get('all_selected_probes_hit_both_phases')}`; observed hits "
        f"retained phase1 `{positive.get('any_phase1_exact_hit_with_source')}`, "
        f"phase2 `{positive.get('any_phase2_exact_hit_with_source')}`; genuine "
        f"caller-completed no-hits "
        f"`{observed.get('genuine_caller_completed_no_hits')}`; real stops "
        f"`{observed.get('real_stops')}`",
        f"- Debugger source claim `{claim.get('claimed')}`: {claim.get('reason')}. "
        "Mapping-off evidence is reported but never claims an A6 debugger "
        "success; a genuine caller-completed no-hit remains valid production "
        "output.",
        f"- Donor removed after final df: `{(provenance.get('donor_removal') or {}).get('removed')}` "
        f"(donor gone `{(provenance.get('donor_removal') or {}).get('donor_gone')}`, "
        f"still registered "
        f"`{(provenance.get('donor_removal') or {}).get('still_registered_in_git_worktrees')}`); "
        f"selected recipient artifacts unchanged: "
        f"`{(provenance.get('recipient_measurement') or {}).get('selected_rlib_hashes_unchanged')}`",
        "Every unit below is selected from the actual wt-1 `builds/build-1.json`, "
        "`raw/logs/build-1.jsonl`, `builds/package-index-1.json` only; full "
        "logs/table: `provenance/` and `recipient-debug-provenance.json`.",
    ])
    lines.extend(reasons)

if physical.get("worktrees"):
    lines.extend([
        "",
        "## Per-worktree signed physical delta (APFS `df -kP`)",
        "| # | worktree | add KiB | seed KiB | build KiB | maintenance KiB | deferred donor GC KiB | metadata harness KiB | bucket minus phases KiB | wt total KiB | build-only wt total KiB |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for row in physical["worktrees"]:
        lines.append(
            f"| {row.get('index')} | `{row.get('worktree')}` | "
            f"{kib(row.get('worktree_add_kib'))} | {kib(row.get('seed_kib'))} | "
            f"{kib(row.get('build_kib'))} | {kib(row.get('gc_kib'))} | "
            f"{kib(row.get('donor_gc_kib'))} | "
            f"{kib(row.get('metadata_harness_kib'))} | "
            f"{kib(row.get('bucket_minus_phases_kib'))} | "
            f"{kib(row.get('wt_total_kib'))} | {kib(row.get('build_only_wt_total_kib'))} |"
        )
    lines.extend([
        f"- Raw signed sum of wt totals: `{physical['reconciliation']['attributed_raw_kib']}` KiB; "
        f"raw headline `{physical['reconciliation']['raw_headline_kib']}` KiB; "
        f"raw residual `{physical['reconciliation']['raw_residual_kib']}` KiB; "
        f"raw exact `{physical['reconciliation']['raw_exact']}`.",
        f"- Build-only signed sum of wt totals: `{physical['reconciliation']['attributed_kib']}` KiB; "
        f"build-only headline `{physical['reconciliation']['headline_kib']}` KiB; "
        f"build-only residual `{physical['reconciliation']['residual_kib']}` KiB; "
        f"build-only exact `{physical['reconciliation']['exact']}`.",
    ])
    schedule = physical.get("maintenance_schedule") or {}
    lines.append(
        "- Ferun maintenance runs immediately after every build "
        f"(wt-0 donor included): `{schedule.get('after_every_build')}`; "
        f"implementation `{schedule.get('impl')}`; deferred donor GC "
        f"`{schedule.get('deferred_donor_gc')}`."
    )
    if physical["donor_gc"].get("deferred"):
        lines.append(
            f"- Legacy deferred donor GC phase "
            f"`{kib(physical['donor_gc'].get('phase_delta_kib'))}` KiB, "
            f"attributed bucket "
            f"`{kib(physical['donor_gc'].get('attributed_bucket_kib'))}` KiB; "
            "included in wt-0's total."
        )
    if isinstance(physical["donor_gc"].get("tail_after_last_worktree_kib"), int):
        lines.append(
            f"- Post-last-build tail in wt-{worktree_count - 1}: "
            f"`{physical['donor_gc']['tail_after_last_worktree_kib']}` KiB."
        )
if manifest_deltas:
    lines.extend([
        "",
        "## Focused build manifests (logical stat evidence; not physical APFS reclaim)",
        "Captures wt-0 and wt-1 builds for all four arms including stock. Scope: "
        "worktree target, fork shared targets (fork arm only), build tmp, and "
        "read-only registry/git dependency routes (excluded from retained counts). "
        "Identity is (dev, ino), counted once; symlinks not followed; contents not read.",
        "| arm | wt | retained files | retained logical bytes | new | rewritten | removed | rlib/rmeta/dylib | loose .o | incremental | fingerprint/.d | dSYM | debug uplifts | unclassified |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    category_order = (
        "rlib_rmeta_dylib", "loose_object", "incremental",
        "fingerprint_depinfo", "dsym", "target_debug_uplift", "unclassified",
    )
    for item in manifest_deltas:
        cats = item.get("categories") or {}
        retained = item.get("retained") or {}
        removed = item.get("removed_before_snapshot_identities") or {}
        cells = []
        for name in category_order:
            value = cats.get(name) or {}
            cells.append(
                f"{value.get('files', 0)}/{value.get('bytes', 0)}B"
            )
        lines.append(
            f"| {item.get('arm')} | {item.get('index')} | "
            f"{retained.get('files', 0)} | {retained.get('logical_bytes', 0)} B | "
            f"{retained.get('new_files', 0)} | {retained.get('rewritten_files', 0)} | "
            f"{removed.get('files', 0)} | " + " | ".join(cells) + " |"
        )
        excl = item.get("excluded_read_only_mutations") or {}
        lines.append(
            f"- wt-{item.get('index')} delta `{item.get('delta_path')}`; "
            f"counted roots `{item.get('counted_roots')}`; "
            f"excluded read-only roots `{item.get('excluded_read_only_roots')}` "
            f"({excl.get('new_files', 0)} new/{excl.get('rewritten_files', 0)} "
            "rewritten entries, not retained); transient writes/deletes and "
            "physical allocation are unmeasured, not zero."
        )
seeds = payload.get("seed") or []
if seeds:
    lines.extend(["", "## Seed transitions"])
    for item in seeds:
        lines.append(
            f"- wt-{item.get('index')}: rc `{item.get('exit_code')}`; "
            f"stdout JSON valid `{item.get('seed_stdout_json_valid')}`; "
            f"admitted `{item.get('admitted')}`; excluded `{item.get('excluded')}`; "
            f"reasons `{item.get('reasons')}`; counts scope `{item.get('counts_scope')}`; "
            f"structured no-candidate `{item.get('structured_no_candidate')}`; "
            f"seeded regular files `{item.get('seeded_regular_files')}`; "
            f"dot-d found `{item.get('dot_d_found')}`; "
            f"fresh-withheld clone evidence `{item.get('dot_d_clone_evidence')}`; "
            f"whole-target clone `{item.get('whole_target_clone')}` "
            f"(source `{item.get('whole_target_clone_source')}`); "
            f"tag verified `{item.get('tag_verified')}`; "
            f"published-tree tag `{item.get('published_tree_tag')}` "
            f"(source `{item.get('tag_source')}`); "
            f"copied source kinds `{item.get('copied_source_kinds')}`; "
            f"seed df growth `{item.get('growth_kib')}` KiB; "
            f"du target/incremental/output `{item.get('du_target_kib')}/"
            f"{item.get('du_incremental_kib')}/{item.get('du_output_kib')}` KiB"
        )
gcs = payload.get("gc") or []
if gcs:
    lines.extend(["", "## GC transitions"])
    for item in gcs:
        lines.append(
            f"- wt-{item.get('index')}: rc `{item.get('exit_code')}`; "
            f"impl `{item.get('maintenance_impl')}`; "
            f"df before/after `{item.get('used_kib_before')}/{item.get('used_kib_after')}` KiB; "
            f"net df delta `{item.get('df_delta_kib')}` KiB (not logical frees); "
            f"incremental logical `{((item.get('incremental_logical') or {}).get('files') if (item.get('incremental_logical') or {}).get('measured') else 'unmeasured')}` files/"
            f"`{((item.get('incremental_logical') or {}).get('logical_bytes') if (item.get('incremental_logical') or {}).get('measured') else 'unmeasured')}` B; "
            f"evidence OK `{item.get('evidence_ok')}`; records `{item.get('record_count')}`; "
            f"verified removals `{item.get('removed')}`; zero eligible `{item.get('structured_zero')}`; "
            f"actions `{item.get('action_counts')}`; "
            f"treatment applied `{item.get('treatment_applied')}`; audit `{item.get('audit_path')}`; "
            f"loose diagnostic `{item.get('loose_object_diagnostic_path')}` "
            f"(zero reason `{item.get('loose_object_diagnostic_zero_reason')}`)"
        )
lines.extend([
    "",
    "`du` values are logical estimates per directory, not physical APFS reclaim.",
    "No reclaim is derived from `du`; only raw `df -k` deltas are reported as",
    "measured disk effects.",
    "",
    "Package source kinds come from exact package ids in locked, offline `cargo",
    "metadata` run with the same Cargo binary and pinned project. Unknown ids are",
    "reported separately and are never counted as dependencies or as zero.",
])
if notes:
    lines.extend(["", "## Notes"])
    lines.extend(f"- {item}" for item in notes)
lines.append("")

(report_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")
PY
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
finish() {
  local rc=$?
  set +e
  trap - EXIT
  if [ "$STATUS" = "running" ]; then
    if [ "$rc" -eq 0 ]; then STATUS="ok"; else STATUS="failed"; fi
  fi
  # Actual uninstall of the measured install, before the image is detached.
  # A cleanup verification failure never masks an earlier arm result.
  if ! ferun_uninstall; then
    MEASURED_CLEANUP_UNKNOWN=1
    if [ "$STATUS" = "running" ] || [ "$STATUS" = "ok" ]; then
      rc=1
      STATUS="failed"
      REASON="uninstall verification failed after the arm completed; owned hook/config/task/job may remain (see $REPORT_DIR/uninstall.json)"
    fi
  fi
  write_report "$rc"
  fixture_cleanup || true
  cleanup_image || true
  exit "$rc"
}
trap finish EXIT

#
# Host and image.
#
mkdir -p "$BASE" "$REPORT_DIR" "$LOGS" "$RAW_DIR/logs" "$HOST_BUILD"
FIXTURE_RUNNER_TEMP_ID="$("$PYTHON" -c "$VOLUME_VERIFY_PY" --action directory-id --mount "$RUNNER_TEMP_REAL" \
  2> "$RAW_DIR/logs/directory-id-runner-temp.log")" || {
  tail -n 40 "$RAW_DIR/logs/directory-id-runner-temp.log" >&2 || true
  fail_arm "could not bind host runner temp directory: path=$RUNNER_TEMP_REAL log=$RAW_DIR/logs/directory-id-runner-temp.log"
}
FIXTURE_REAL_HOME_ID="$("$PYTHON" -c "$VOLUME_VERIFY_PY" --action directory-id --mount "$REAL_HOME" \
  2> "$RAW_DIR/logs/directory-id-real-home.log")" || {
  tail -n 40 "$RAW_DIR/logs/directory-id-real-home.log" >&2 || true
  fail_arm "could not bind host HOME directory: path=$REAL_HOME log=$RAW_DIR/logs/directory-id-real-home.log"
}

{
  echo "arm=$ARM"
  echo "uname=$(uname -a)"
  echo "arch=$(uname -m)"
  echo "sw_vers=$(sw_vers 2>/dev/null | tr '\n' ';')"
  echo "hw_ncpu=$(sysctl -n hw.ncpu 2>/dev/null || true)"
  echo "hw_memsize=$(sysctl -n hw.memsize 2>/dev/null || true)"
  echo "runner=${RUNNER_NAME:-unknown} image=${ImageOS:-unknown}"
  echo "df_host_root:"
  df -kP /
  echo "df_runner_temp:"
  df -kP "$RUNNER_TEMP"
} > "$RAW_DIR/logs/host.log" 2>&1
cat "$RAW_DIR/logs/host.log"
[ "$(uname -m)" = "x86_64" ] || block "macos-26-intel job is not x86_64: $(uname -m)"

HOST_FREE_MIB="$(free_mib "$REAL_HOME")"
log "host free MiB: $HOST_FREE_MIB"
if [ "$HOST_FREE_MIB" -lt "$MIN_HOST_FREE_MIB" ]; then
  block "host free ${HOST_FREE_MIB} MiB < ${MIN_HOST_FREE_MIB} MiB preflight"
fi

"$PYTHON" - "$REPORT_DIR/meta.json" "$ARM" "$LEPTOS_URL" "$LEPTOS_TAG" \
  "$LEPTOS_COMMIT" "$WORKTREES" "$RUST_VERSION" "$FERUN_A_REPO" \
  "$FERUN_A_COMMIT" "$IMAGE_SIZE" "$HOST_FREE_MIB" "$REAL_HOME" \
  "$CONTRACT_INSTALL" "$CONTRACT_SEED" "$CONTRACT_GC" \
  "$INCREMENTAL_MODE" "$FERUN_B_COMMIT" <<'PY'
import json, os, platform, subprocess, sys
(out, arm, leptos_url, leptos_tag, leptos_commit, worktrees, rust_version,
 a_repo, a_commit, image_size, host_free, real_home, install_contract,
 seed_contract, gc_contract, incremental_mode, b_commit) = sys.argv[1:18]
def run(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False).stdout.strip()
    except Exception:
        return None
payload = {
    "schema": "ferun.scenario-one.meta/v1",
    "arm": arm,
    "runner_name": os.environ.get("RUNNER_NAME"),
    "runner_os": os.environ.get("RUNNER_OS"),
    "runner_arch": os.environ.get("RUNNER_ARCH"),
    "image_os": os.environ.get("ImageOS"),
    "uname": run(["uname", "-a"]),
    "machine": platform.machine(),
    "sw_vers": run(["sw_vers"]),
    "real_home": real_home,
    "host_free_mib_initial": int(host_free),
    "image_requested_size": image_size,
    "leptos": {
        "url": leptos_url, "tag": leptos_tag, "commit": leptos_commit,
        "worktrees": int(worktrees), "build": ["build", "-p", "leptos", "--locked"],
    },
    "workspace_source": {
        "mode": "fixture" if leptos_url.startswith("fixture:") else "leptos",
        "fixture_only_for_preflight": leptos_url.startswith("fixture:"),
        "tracked_fixture_dir": os.environ.get("SCENARIO_FIXTURE_DIR"),
        "worktrees": int(worktrees),
    },
    "preflight": os.environ.get("SCENARIO_PREFLIGHT") == "1",
    "rust_version": rust_version,
    "ferun_a": {"repo": a_repo, "commit": a_commit,
                "ancestor_of_b": bool(b_commit),
                "hosted_regression_tests_from_b": bool(b_commit),
                "same_source_sha_for_both_ferun_cells": True},
    "ferun_b": {
        "commit": b_commit or None,
        "pinned_at_workflow_launch": bool(b_commit),
        "built_once_for_install_seed_maintain_and_hosted_tests": True,
        "adds_installer_hook_and_maintenance_cli": True,
        "adds_only_installer_cli": False,
        "gc_or_reuse_change": False,
        "contract": "ABS_FERUN install --inputs ABS_FILE --hook-root ABS_GIT_ROOT --cargo ABS --json; installed hook then seeds; ABS_FERUN maintain --inputs ABS_FILE",
        "gc_fallback_present": False,
        "manual_seed_fallback_present": False,
    },
    "contract": {
        "install": install_contract,
        "seed": seed_contract,
        "gc": gc_contract,
        "maintain": "ABS_FERUN maintain --inputs ABS_FILE (ferun.maintenance.inputs/v1 -> ferun.maintenance/v1)",
    },
    "anti_auto_update": "CARGO_FORK_AUTO_UPDATE=0",
    "incremental_mode": incremental_mode,
    "incremental_input": "FERUN_SCENARIO_INCREMENTAL=ci|on (default ci)",
    "uninstall_performed": False,
    "measured_env": {
        "rustup_home": "unset",
        "rustup_toolchain": "unset",
        "compiler_dispatch": "absolute stock rustc/rustdoc; no rustup proxy",
        "harness_adds_rustc_bootstrap_or_z": False,
        "factory_fork_may_inject_bootstrap": arm == "fork",
    },
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

create_apfs_volume measurement "$IMAGE_SIZE" FerunScenarioOne
MEASUREMENT_VOLUME_ARGS=("${VOLUME_ARGS[@]}")
MEASUREMENT_BINDING="$VOLUME_BINDING"
MOUNT="$VOLUME_MOUNT"
MEASURED_CARGO_HOME="$MOUNT/home/.cargo"
MEASURED_TMP="$MOUNT/home/tmp"
GIT_ROOT="$MOUNT/leptos"
GIT_DIR="$GIT_ROOT/repo.git"
MEASUREMENT_DEVICE="$ACCOUNTING_EXPECTED_DEVICE"
MEASUREMENT_ST_DEV="$ACCOUNTING_EXPECTED_ST_DEV"
diskutil info "$MOUNT" > "$RAW_DIR/logs/diskutil.log" 2>&1 || true
FILESYSTEM="$(diskutil info "$MOUNT" 2>/dev/null | awk -F: '/File System Personality/ {gsub(/^ +/, "", $2); print $2}' | head -n 1)"
case "$FILESYSTEM" in APFS*) ;; *) block "mounted filesystem is not APFS: ${FILESYSTEM:-unknown}" ;; esac
if "$PYTHON" -c "$VOLUME_VERIFY_PY" "${MEASUREMENT_VOLUME_ARGS[@]}" \
  --action clone-probe --binding "$MEASUREMENT_BINDING" \
  2> "$RAW_DIR/logs/clone-probe.log"; then
  CLONE_PROBE="yes"
else
  CLONE_PROBE="no"
fi
[ "$CLONE_PROBE" = "yes" ] || {
  tail -n 40 "$RAW_DIR/logs/clone-probe.log" >&2 || true
  block "APFS clonefile probe failed; log=$RAW_DIR/logs/clone-probe.log"
}
MOUNT_FREE_MIB="$(free_mib "$MOUNT")"
log "mounted $MOUNT filesystem=$FILESYSTEM free=$MOUNT_FREE_MIB MiB"
df -kP "$MOUNT" > "$REPORT_DIR/df/baseline-pre-install-fetch.txt"
BASELINE_USED_KIB="$(df_used_stable "$MOUNT" baseline-pre-install-fetch "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
log "baseline pre-install/fetch df used KiB: $BASELINE_USED_KIB"

mkdir -p "$MEASURED_HOME" "$MEASURED_CARGO_HOME" "$MEASURED_TMP" \
  "$GIT_ROOT" "$MOUNT/reports" "$HOST_BUILD"
chmod 0700 "$MEASURED_HOME"
# Validate canonical unique dirs and system device vs $MOUNT; record Owners.
measured_home_canonical="$(cd "$MEASURED_HOME" && pwd -P)"
mount_canonical="$(cd "$MOUNT" && pwd -P)"
cargo_canonical="$(cd "$MEASURED_CARGO_HOME" && pwd -P)"
tmp_canonical="$(cd "$MEASURED_TMP" && pwd -P)"
[ "$measured_home_canonical" = "$MEASURED_HOME" ] || block "MEASURED_HOME is not canonical: $measured_home_canonical"
[ "$cargo_canonical" = "$MEASURED_CARGO_HOME" ] || block "MEASURED_CARGO_HOME is not canonical: $cargo_canonical"
[ "$tmp_canonical" = "$MEASURED_TMP" ] || block "MEASURED_TMP is not canonical: $tmp_canonical"
[ "$measured_home_canonical" != "$cargo_canonical" ] && [ "$measured_home_canonical" != "$tmp_canonical" ] &&
  [ "$cargo_canonical" != "$tmp_canonical" ] || block "MEASURED dirs are not unique: home=$measured_home_canonical cargo=$cargo_canonical tmp=$tmp_canonical"
measured_home_device="$(stat -f '%d' "$measured_home_canonical")"
mount_device="$(stat -f '%d' "$mount_canonical")"
[ "$measured_home_device" != "$mount_device" ] || block "MEASURED_HOME device equals image device: $measured_home_device == $mount_device"
# Record Owners via stat chain artifacts; the launchd evidence stat chains
# capture $MEASURED_HOME ownership (owner-private 0700 on system volume)
# and $MOUNT ownership (Owners Disabled on hosted image).
log "MEASURED_HOME=$measured_home_canonical (dev=$measured_home_device, mode=$(stat -f '%Lp' "$measured_home_canonical")) MOUNT=$mount_canonical (dev=$mount_device, owners=$(diskutil info -plist "$MOUNT" 2>/dev/null | awk -F'<[^>]+>' '/FilesystemOwnersEnabled/ {print $3}' || echo unknown))"

"$PYTHON" - "$REPORT_DIR/image.json" "$MOUNT" "$IMAGE_SIZE" "$FILESYSTEM" \
  "$CLONE_PROBE" "$HOST_FREE_MIB" "$MOUNT_FREE_MIB" "$BASELINE_USED_KIB" \
  "$REPORT_DIR/df/baseline-pre-install-fetch.txt" <<'PY'
import json, sys, time
out, mount, size, fs, clone, host_free, mount_free, baseline_used, baseline_path = sys.argv[1:11]
try:
    baseline_raw = open(baseline_path, encoding="utf-8").read()
except Exception:
    baseline_raw = None
payload = {
    "schema": "ferun.scenario-one.image/v1",
    "mount": mount,
    "requested_size": size,
    "filesystem": fs,
    "clone_probe": clone,
    "host_free_mib": int(host_free),
    "mount_free_mib": int(mount_free),
    "df_initial_raw": baseline_raw,
    "df_initial_used_kib": int(baseline_used),
    "baseline_checkpoint": "baseline-pre-install-fetch",
    "captured_unix": time.time(),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

#
# Toolchains: real Rust $RUST_VERSION outside the measured image.
#
log "installing/using real Rust $RUST_VERSION outside the measured image"
{
  echo "rustup=$(command -v rustup || true)"
  rustup toolchain install "$RUST_VERSION" --profile minimal --no-self-update
  rustup which --toolchain "$RUST_VERSION" cargo
  rustup which --toolchain "$RUST_VERSION" rustc
} > "$RAW_DIR/logs/toolchain.log" 2>&1 || {
  tail -n 60 "$RAW_DIR/logs/toolchain.log" >&2 || true
  block "could not install/derive Rust $RUST_VERSION; log=$RAW_DIR/logs/toolchain.log"
}
STOCK_CARGO="$(rustup which --toolchain "$RUST_VERSION" cargo)"
STOCK_RUSTC="$(rustup which --toolchain "$RUST_VERSION" rustc)"
STOCK_RUSTDOC="$(rustup which --toolchain "$RUST_VERSION" rustdoc || true)"
STOCK_BIN="$(dirname "$STOCK_CARGO")"
[ -x "$STOCK_CARGO" ] || block "stock cargo is not executable: $STOCK_CARGO"
[ -x "$STOCK_RUSTC" ] || block "stock rustc is not executable: $STOCK_RUSTC"

stock_cargo_sha="$(sha256_file "$STOCK_CARGO")"
stock_rustc_sha="$(sha256_file "$STOCK_RUSTC")"
stock_cargo_arch="$(lipo -archs "$STOCK_CARGO" 2>/dev/null || file "$STOCK_CARGO")"
stock_rustc_arch="$(lipo -archs "$STOCK_RUSTC" 2>/dev/null || file "$STOCK_RUSTC")"
STOCK_CARGO_VERSION="$("$STOCK_CARGO" --version 2>&1)"
STOCK_RUSTC_VERSION="$("$STOCK_RUSTC" -vV 2>&1)"
STOCK_HOST_TRIPLE="$(printf '%s\n' "$STOCK_RUSTC_VERSION" |
  awk -F': ' '/^host: / {print $2}' | head -n 1)"
case "$stock_cargo_arch" in *x86_64*) ;; *) block "stock cargo is not Intel: $stock_cargo_arch" ;; esac
case "$stock_rustc_arch" in *x86_64*) ;; *) block "stock rustc is not Intel: $stock_rustc_arch" ;; esac
case "$STOCK_CARGO_VERSION" in *"1.100.1"*) ;; *) block "stock cargo is not 1.100.1: $STOCK_CARGO_VERSION" ;; esac
case "$STOCK_RUSTC_VERSION" in *"1.100.1"*) ;; *) block "stock rustc is not 1.100.1: $STOCK_RUSTC_VERSION" ;; esac
case "$STOCK_HOST_TRIPLE" in
  x86_64-apple-darwin) ;;
  *) block "stock rustc host triple is not x86_64-apple-darwin: ${STOCK_HOST_TRIPLE:-missing}" ;;
esac
log "stock cargo: $STOCK_CARGO_VERSION"
log "stock rustc host: $STOCK_HOST_TRIPLE"

"$PYTHON" - "$REPORT_DIR/toolchain.json" "$STOCK_CARGO" "$STOCK_RUSTC" \
  "$stock_cargo_sha" "$stock_rustc_sha" "$stock_cargo_arch" "$stock_rustc_arch" \
  "$STOCK_CARGO_VERSION" "$STOCK_RUSTC_VERSION" "$STOCK_HOST_TRIPLE" \
  "$RUST_VERSION" <<'PY'
import json, sys
out = sys.argv[1]
keys = ["stock_cargo_path", "stock_rustc_path", "stock_cargo_sha256",
        "stock_rustc_sha256", "stock_cargo_arch", "stock_rustc_arch",
        "stock_cargo_version", "stock_rustc_version", "stock_host_triple",
        "rust_version"]
payload = dict(zip(keys, sys.argv[2:]))
payload["schema"] = "ferun.scenario-one.toolchain/v1"
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

#
# Positive arm: pinned official huacnlee/cargo v0.103.0-2 Intel payload.
#
if [ "$ARM" = "fork" ]; then
  FORK_CARGO="$REAL_HOME/.cargo/bin/cargo"
  ARCHIVE="$BASE/$FORK_ASSET"
  EXTRACT="$BASE/fork-extract"
  FORK_PAYLOAD="$EXTRACT/cargo"
  if (
    set -e
    echo "official_repo=$FORK_REPO tag=$FORK_TAG asset=$FORK_ASSET"
    echo "asset_url=$FORK_ASSET_URL"
    echo "expected_sha256=$FORK_SHA256"
    fork_asset_prepare "$FORK_ASSET_URL" "$FORK_SHA256" "$ARCHIVE" "$EXTRACT"
    observed_sha="$(sha256_file "$ARCHIVE")"
    asset_size="$(stat_size "$ARCHIVE")"
    # The pinned digest is the release asset (.tar.gz) digest.  The extracted
    # payload has its own digest; it is recorded, not compared to the archive
    # digest.  Extraction already happened only after both checks passed.
    payload_sha="$(sha256_file "$FORK_PAYLOAD")"
    FORK_ARCH="$(lipo -archs "$FORK_PAYLOAD" 2>/dev/null || file "$FORK_PAYLOAD")"
    case "$FORK_ARCH" in *x86_64*) ;; *) fork_block "official fork cargo is not Intel: $FORK_ARCH" ;; esac
    FORK_VERSION="$(CARGO_FORK_AUTO_UPDATE=0 "$FORK_PAYLOAD" --version 2>&1)"
    case "$FORK_VERSION" in *"cargo 0.103.0"*) ;; *) fork_block "official fork cargo version mismatch: $FORK_VERSION" ;; esac

    REAL_CARGO_BIN="$REAL_HOME/.cargo/bin"
    mkdir -p "$REAL_CARGO_BIN"
    ls -li "$REAL_CARGO_BIN" > "$RAW_DIR/logs/rustup-proxies-before.txt" 2>&1 || true
    rustup_proxy_sha_before="$(sha256_file "$REAL_CARGO_BIN/rustc" 2>/dev/null || true)"
    install_tmp="$REAL_CARGO_BIN/.cargo.scenario-one.$$"
    cp "$FORK_PAYLOAD" "$install_tmp"
    chmod 0755 "$install_tmp"
    mv -f "$install_tmp" "$REAL_CARGO_BIN/cargo"
    ls -li "$REAL_CARGO_BIN" > "$RAW_DIR/logs/rustup-proxies-after.txt" 2>&1 || true
    rustup_proxy_sha_after="$(sha256_file "$REAL_CARGO_BIN/rustc" 2>/dev/null || true)"
    [ "$rustup_proxy_sha_before" = "$rustup_proxy_sha_after" ] ||
      fork_block "installing the fork cargo damaged the hardlinked rustup rustc proxy: before=$rustup_proxy_sha_before after=$rustup_proxy_sha_after"
    installed_sha="$(sha256_file "$FORK_CARGO")"
    [ "$installed_sha" = "$payload_sha" ] ||
      fork_block "installed fork cargo payload SHA-256 mismatch: installed=$installed_sha expected=$payload_sha"
    rustc_after="$(CARGO_FORK_AUTO_UPDATE=0 "$REAL_CARGO_BIN/rustc" --version 2>&1 || true)"
    case "$rustc_after" in
      rustc\ *) ;;
      *) fork_block "rustup rustc proxy stopped working after cargo replacement: $rustc_after" ;;
    esac
    {
      echo "fork_version=$FORK_VERSION"
      echo "fork_arch=$FORK_ARCH"
      echo "payload_sha256=$payload_sha"
      echo "installed_path=$FORK_CARGO"
      echo "archive_size=$asset_size"
      echo "rustup_proxy_sha_before=$rustup_proxy_sha_before"
      echo "rustup_proxy_sha_after=$rustup_proxy_sha_after"
    } >> "$RAW_DIR/logs/fork.log" 2>&1
    "$PYTHON" - "$REPORT_DIR/fork.json" "$FORK_TAG" "$FORK_ASSET" \
      "$FORK_ASSET_URL" "$FORK_SHA256" \
      "$observed_sha" "$payload_sha" "$FORK_VERSION" "$FORK_ARCH" \
      "$FORK_CARGO" "$rustup_proxy_sha_before" "$rustup_proxy_sha_after" \
      "$asset_size" <<'PY'
import json, sys
out, tag, name, url, expected, observed, payload_sha, version, arch, installed, before, after, size = sys.argv[1:14]
payload = {
    "schema": "ferun.scenario-one.fork/v1",
    "tag": tag,
    "asset_name": name,
    "asset_url": url,
    "asset_source": "exact pinned public release asset; no GitHub API lookup",
    "expected_sha256": expected,
    "observed_sha256": observed,
    "payload_sha256": payload_sha,
    "version": version,
    "arch": arch,
    "installed_path": installed,
    "installed_sha256": payload_sha,
    "archive_size": int(size),
    "rustup_proxy_sha_before": before,
    "rustup_proxy_sha_after": after,
    "rustup_proxy_unchanged": before == after,
    "anti_auto_update": "CARGO_FORK_AUTO_UPDATE=0",
    "uninstall_performed": False,
    "measured_env": {
        "rustup_home": "unset",
        "rustup_toolchain": "unset",
        "compiler_dispatch": "absolute stock rustc/rustdoc; no rustup proxy",
        "harness_adds_rustc_bootstrap_or_z": False,
        "factory_fork_may_inject_bootstrap": True,
    },
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  ) >> "$RAW_DIR/logs/fork.log" 2>&1; then
    :
  else
    rc=$?
    tail -n 80 "$RAW_DIR/logs/fork.log" || true
    block "official fork arm setup failed (exit $rc)" "$rc"
  fi
  log "fork cargo verified and installed at $FORK_CARGO"
fi

#
# Ferun binary from the one immutable public B commit, built outside the
# measured image with its own CARGO_HOME and target directory.  B descends the
# public A commit and adds the installer/hook/maintenance CLI; the GC/reuse
# implementation and hosted regression tests are the A code.  Building B once
# is the single Ferun build for install/hook-seed/maintain and hosted fixtures.
#
case "$ARM" in ferun|ferun-members)
  case "$FERUN_A_COMMIT" in
    ""|0000000000000000000000000000000000000000)
      block "FERUN_A_COMMIT placeholder was not furnished with the real A commit before push"
      ;;
  esac
  printf '%s' "$FERUN_A_COMMIT" | grep -Eq '^[0-9a-f]{40}$' ||
    block "FERUN_A_COMMIT is not a 40-hex commit: $FERUN_A_COMMIT"
  case "$FERUN_B_COMMIT" in
    ""|0000000000000000000000000000000000000000)
      block "FERUN_B_COMMIT placeholder was not furnished with the reviewed public B maintain commit"
      ;;
  esac
  printf '%s' "$FERUN_B_COMMIT" | grep -Eq '^[0-9a-f]{40}$' ||
    block "FERUN_B_COMMIT is not a 40-hex commit: $FERUN_B_COMMIT"
  HOSTED_BINARY_REUSED=0
  if [ -n "$FERUN_HOSTED_BINARY" ]; then
    HOSTED_BINARY_REUSED=1
    [ -n "$SCENARIO_HOSTED_SOURCE" ] ||
      block "SCENARIO_HOSTED_SOURCE is required with a hosted Ferun binary so the compiled hosted test executables and their checked-out source cwd agree"
    A_SRC="$SCENARIO_HOSTED_SOURCE"
    case "$A_SRC" in
      /*) ;;
      *) block "SCENARIO_HOSTED_SOURCE is not absolute: $A_SRC" ;;
    esac
    case "$A_SRC" in
      /|/Applications|/Library|/System|/Users|/Volumes|/private|/tmp|/var)
        block "refusing unsafe SCENARIO_HOSTED_SOURCE checkout target: $A_SRC" ;;
    esac
    if [ "$A_SRC" = "$REAL_HOME" ] ||
       { [ -n "${GITHUB_WORKSPACE:-}" ] && [ "$A_SRC" = "$GITHUB_WORKSPACE" ]; }; then
      block "refusing unsafe SCENARIO_HOSTED_SOURCE checkout target: $A_SRC"
    fi
    case "$FERUN_HOSTED_BINARY" in
      /*) ;;
      *) block "FERUN_HOSTED_BINARY is not absolute: $FERUN_HOSTED_BINARY" ;;
    esac
    FERUN_BIN="$(cd "$(dirname "$FERUN_HOSTED_BINARY")" && pwd -P)/$(basename "$FERUN_HOSTED_BINARY")"
    [ -f "$FERUN_BIN" ] && [ -x "$FERUN_BIN" ] ||
      block "FERUN_HOSTED_BINARY is not an executable regular file: $FERUN_BIN"
    if [ -n "$FERUN_HOSTED_BINARY_SHA256" ]; then
      hosted_sha="$(sha256_file "$FERUN_BIN")"
      [ "$hosted_sha" = "$FERUN_HOSTED_BINARY_SHA256" ] ||
        block "FERUN_HOSTED_BINARY SHA-256 mismatch: $hosted_sha != $FERUN_HOSTED_BINARY_SHA256"
    fi
    if [ -n "$FERUN_HOSTED_COMMIT" ] && [ "$FERUN_HOSTED_COMMIT" != "$FERUN_B_COMMIT" ]; then
      block "FERUN_HOSTED_COMMIT $FERUN_HOSTED_COMMIT != pinned B $FERUN_B_COMMIT"
    fi
    case "$FERUN_HOSTED_TEST_DIR" in
      /*) ;;
      *) block "FERUN_HOSTED_TEST_DIR is not absolute: $FERUN_HOSTED_TEST_DIR" ;;
    esac
    [ -d "$FERUN_HOSTED_TEST_DIR" ] ||
      block "FERUN_HOSTED_TEST_DIR is not a directory: $FERUN_HOSTED_TEST_DIR"
  else
    [ "$SCENARIO_ALLOW_LOCAL_BUILD" = "1" ] ||
      block "no hosted Ferun binary supplied; set FERUN_HOSTED_BINARY/FERUN_HOSTED_TEST_DIR (normal hosted path) or explicitly SCENARIO_ALLOW_LOCAL_BUILD=1 for a direct manual build"
    A_SRC="$HOST_BUILD/ferun-b"
    FERUN_BIN="$HOST_BUILD/target/debug/ferun"
  fi
  rm -rf "$A_SRC"
  mkdir -p "$A_SRC"
  b_prep_rc=0
  set +e
  (
    set -e
    git init --quiet "$A_SRC"
    git -C "$A_SRC" remote add origin "$FERUN_A_REPO"
    # Fetch commit and tree history without blobs so the A ancestry check uses
    # real parent links, not a shallow-root guess.  Checkout/B build lazily
    # fetch the B tree blobs from the same public origin.
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git -C "$A_SRC" \
      fetch --filter=blob:none --no-tags origin \
      "$FERUN_B_COMMIT" "$FERUN_A_COMMIT"
    git -C "$A_SRC" cat-file -e "$FERUN_B_COMMIT^{commit}"
    git -C "$A_SRC" cat-file -e "$FERUN_A_COMMIT^{commit}"
    git -C "$A_SRC" merge-base --is-ancestor \
      "$FERUN_A_COMMIT" "$FERUN_B_COMMIT"
    git -C "$A_SRC" checkout --detach "$FERUN_B_COMMIT"
  ) > "$RAW_DIR/logs/ferun-build.log" 2>&1
  b_prep_rc=$?
  set -e
  if [ "$b_prep_rc" -ne 0 ]; then
    tail -n 100 "$RAW_DIR/logs/ferun-build.log" || true
    block "Ferun B checkout/ancestry check failed (exit $b_prep_rc); B must descend A $FERUN_A_COMMIT; log=$RAW_DIR/logs/ferun-build.log"
  fi
  A_HEAD="$(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true)"
  [ "$A_HEAD" = "$FERUN_B_COMMIT" ] ||
    block "Ferun B checked-out HEAD $A_HEAD != pinned $FERUN_B_COMMIT"
  b_build_rc=0
  if [ "$HOSTED_BINARY_REUSED" -eq 0 ]; then
    set +e
    (
      cd "$A_SRC" || exit 1
      env -u RUSTC_BOOTSTRAP -u RUSTUP_HOME -u RUSTUP_TOOLCHAIN \
        -u RUSTFLAGS -u RUSTC_WRAPPER -u CARGO_TARGET_DIR -u CARGO_BUILD_TARGET \
        -u FERUN_HOSTED_TRIAL \
        HOME="$REAL_HOME" CARGO_HOME="$HOST_BUILD/cargo-home" \
        CARGO_TARGET_DIR="$HOST_BUILD/target" CARGO_TERM_COLOR=never \
        PATH="$STOCK_BIN:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin" \
        RUSTC="$STOCK_RUSTC" RUSTDOC="$STOCK_RUSTDOC" \
        "$STOCK_CARGO" build --locked
    ) >> "$RAW_DIR/logs/ferun-build.log" 2>&1
    b_build_rc=$?
    set -e
    if [ "$b_build_rc" -ne 0 ]; then
      tail -n 120 "$RAW_DIR/logs/ferun-build.log" || true
      block "Ferun B build failed (exit $b_build_rc); log=$RAW_DIR/logs/ferun-build.log"
    fi
    [ -f "$FERUN_BIN" ] && [ -x "$FERUN_BIN" ] ||
      block "Ferun B build did not produce an executable $FERUN_BIN"
    FERUN_BIN="$(cd "$(dirname "$FERUN_BIN")" && pwd -P)/$(basename "$FERUN_BIN")"
    case "$FERUN_BIN" in
      /*) ;;
      *) block "Ferun binary path is not absolute: $FERUN_BIN" ;;
    esac
    [ -f "$FERUN_BIN" ] && [ -x "$FERUN_BIN" ] ||
      block "Ferun binary is not an executable regular file: $FERUN_BIN"
  fi
  # Every official and preflight Ferun run must use the exact B contract
  # `ABS_FERUN maintain --inputs ABS_FILE`.  There is deliberately no
  # gc fallback: probe the help surface once, before any build is measured, and
  # fail early if the pinned B binary does not provide the subcommand.
  MAINTAIN_HELP="$("$FERUN_BIN" maintain --help 2>&1 || true)"
  echo "$MAINTAIN_HELP" > "$RAW_DIR/logs/maintenance-help.txt"
  if ! maintain_help_supports "$MAINTAIN_HELP"; then
    tail -n 80 "$RAW_DIR/logs/maintenance-help.txt" || true
    block "pinned Ferun binary $FERUN_BIN does not expose maintain --inputs; official/preflight Ferun runs require the B contract pinned at workflow launch (no gc fallback)"
  fi
  MAINTAIN_SUPPORTED=1
  # The PR4 install/hook surface is now mandatory.  Probe it before any
  # measured step so a pin without it fails with the literal missing surface.
  INSTALL_HELP="$("$FERUN_BIN" install --help 2>&1 || true)"
  echo "$INSTALL_HELP" > "$RAW_DIR/logs/install-help.txt"
  for required in --inputs --hook-root --cargo --reuse-members --json; do
    printf '%s\n' "$INSTALL_HELP" | grep -q -- "$required" || {
      tail -n 80 "$RAW_DIR/logs/install-help.txt" || true
      block "pinned Ferun binary $FERUN_BIN install --help does not advertise $required; the PR4 install/hook contract is required (no manual seed fallback)"
    }
  done
  {
    echo "b_src=$A_SRC"
    echo "b_head=$A_HEAD"
    echo "a_ancestor=$FERUN_A_COMMIT"
    echo "b_build_rc=$b_build_rc"
    echo "ferun_bin=$FERUN_BIN"
    "$FERUN_BIN" --version 2>&1 || true
    "$FERUN_BIN" --help 2>&1 | head -n 80 || true
  } >> "$RAW_DIR/logs/ferun-build.log" 2>&1
  ferun_sha="$(sha256_file "$FERUN_BIN")"
  "$PYTHON" - "$REPORT_DIR/ferun-build.json" "$FERUN_A_REPO" \
    "$FERUN_A_COMMIT" "$FERUN_B_COMMIT" "$A_HEAD" "$A_SRC" "$FERUN_BIN" \
    "$ferun_sha" "$HOST_BUILD/cargo-home" "$HOST_BUILD/target" \
    "$STOCK_CARGO" "$STOCK_RUSTC" "$STOCK_RUSTDOC" "$b_build_rc" \
    "$MAINTAIN_HELP" "$HOSTED_BINARY_REUSED" "$FERUN_HOSTED_BINARY_SHA256" <<'PY'
import json, os, sys
(out, repo, a_commit, b_commit, head, src, binary, sha, cargo_home, target,
 cargo, rustc, rustdoc, build_rc, maintain_help, hosted_reused,
 hosted_sha) = sys.argv[1:19]
payload = {
    "schema": "ferun.scenario-one.ferun-build/v1",
    "repo": repo,
    "commit": b_commit,
    "ferun_b_commit": b_commit,
    "ancestor_a_commit": a_commit,
    "ancestor_verified": True,
    "checked_out_head": head,
    "commit_matches_pin": head == b_commit,
    "source_dir": src,
    "build_cwd": src,
    "argv": [] if hosted_reused == "1" else ["cargo", "build", "--locked"],
    "hosted_trial_feature": False,
    "ferun_hosted_trial_env": False,
    "build_exit_code": int(build_rc),
    "build_performed": hosted_reused == "0",
    "hosted_binary_reused": hosted_reused == "1",
    "hosted_binary_expected_sha256": hosted_sha or None,
    "hosted_test_dir": os.environ.get("FERUN_HOSTED_TEST_DIR"),
    "binary": binary,
    "binary_absolute": binary.startswith("/"),
    "binary_executable": True,
    "binary_regular_file": True,
    "sha256": sha,
    "cargo_home": cargo_home,
    "target_dir": target,
    "measured_image": False,
    "toolchain": {"cargo": cargo, "rustc": rustc, "rustdoc": rustdoc,
                  "rustup_home": None, "rustup_toolchain": None,
                  "absolute_no_proxy_dispatch": True},
    "harness_added_rustc_bootstrap_or_z_flags": False,
    "factory_fork_may_inject_bootstrap": False,
    "ferun_b_pinned_at_workflow_launch": True,
    "b_adds_only_installer_cli": False,
    "b_adds_installer_hook_and_maintenance_cli": True,
    "b_gc_or_reuse_change": False,
    "install_contract": (
        "ferun install --inputs ABS_JSON --hook-root ABS_GIT_ROOT "
        "--cargo ABS [--reuse-members|--no-local-reuse] --json; the "
        "installed hook seeds each new linked worktree from the "
        "owner-controlled donor tuple with the same actual flag"
    ),
    "manual_seed_fallback_present": False,
    "maintain_contract": (
        "ABS_FERUN maintain --inputs ABS_FILE "
        "(ferun.maintenance.inputs/v1 -> ferun.maintenance/v1)"
    ),
    "maintain_capability_verified": True,
    "install_capability_verified": True,
    "install_contract": (
        "ferun install --inputs ABS_JSON --hook-root ABS_GIT_ROOT "
        "--cargo ABS [--reuse-members|--no-local-reuse] --json; member reuse "
        "is cold unless the explicit --reuse-members flag is passed"
    ),
    "manual_seed_fallback_present": False,
    "maintain_help_sha256": __import__("hashlib").sha256(
        maintain_help.encode("utf-8")
    ).hexdigest(),
    "maintain_help_excerpt": maintain_help[:240],
    "gc_fallback_present": False,
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  log "Ferun binary built outside the image from B: $FERUN_BIN (HEAD $A_HEAD, descends $FERUN_A_COMMIT)"
;; esac

#
# One immutable workspace commit (pinned Leptos for formal, tracked fixture for
# preflight), materialized just-in-time.  The donor worktree must exist before
# the shared dependency fetch; worktrees one through N-1 are added only
# immediately before their own seed/build, after the donor has actually been
# built.
#
{
  git init --quiet --bare "$GIT_DIR"
  if [ "$WORKSPACE_SOURCE" = "fixture" ]; then
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git --git-dir="$GIT_DIR" \
      fetch --quiet --depth=1 "$FIXTURE_REPO" \
      "refs/tags/$LEPTOS_TAG:refs/tags/$LEPTOS_TAG"
  else
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git --git-dir="$GIT_DIR" \
      fetch --quiet --depth=1 "$LEPTOS_URL" \
      "refs/tags/$LEPTOS_TAG:refs/tags/$LEPTOS_TAG"
  fi
  ACTUAL_COMMIT="$(git --git-dir="$GIT_DIR" rev-parse "refs/tags/$LEPTOS_TAG^{commit}")"
  [ "$ACTUAL_COMMIT" = "$LEPTOS_COMMIT" ] ||
    fail_arm "$WORKSPACE_SOURCE source tag $LEPTOS_TAG resolved to $ACTUAL_COMMIT, expected $LEPTOS_COMMIT"
} > "$RAW_DIR/logs/fetch.log" 2>&1 || {
  tail -n 80 "$RAW_DIR/logs/fetch.log" >&2 || true
  fail_arm "could not fetch the pinned $WORKSPACE_SOURCE commit; log=$RAW_DIR/logs/fetch.log"
}

# Add a linked worktree immediately before it is used.  A post-fetch add is
# measured as its own signed df phase for the build-only headline; the donor
# add happens before the post-fetch checkpoint and is setup context only.  In
# the Ferun arms the installed post-checkout hook performs the seed inside the
# add; the Git boundary (materialization) and the hook's own seed delta are
# recorded separately, and only the Git boundary is subtracted from the
# build-only headline.
create_worktree() {
  local index="$1" measure="$2"
  local wt="$GIT_ROOT/wt-$index" before after
  local hook_mode="basic"
  # wt-0 is the donor, added before the product install so its target can be
  # named in the owner-controlled inputs document.  That add cannot carry
  # installed-hook evidence; ferun_install validates the actual
  # --reuse-members/--no-local-reuse hook flag before any recipient is added.
  # Only the post-install recipient adds are gated on that captured evidence.
  local hook_stderr="$RAW_DIR/logs/worktree-add-$index.stderr"
  local hook_stdout="$RAW_DIR/logs/worktree-add-$index.stdout"
  local hook_evidence_out="$REPORT_DIR/seed/hook-evidence-$index.json"
  local hook_seed_out="$REPORT_DIR/seed/seed-$index.json"
  local evidence_rc=0
  if [ -d "$wt" ]; then
    return 0
  fi
  if [ "$measure" = "post-fetch" ] && [ "$ferun_arm" -eq 1 ]; then
    [ "$INSTALL_ACTIVE" = "1" ] ||
      fail_arm "linked worktree wt-$index would be added before the product install was verified"
    if [ "$INSTALL_MEMBER_REUSE" = "1" ]; then
      hook_mode="members"
    fi
    if [ "$ARM" = "ferun-members" ] && [ "$hook_mode" != "members" ]; then
      fail_arm "ferun-members requires the explicit --reuse-members install/hook flag before wt-$index is added"
    fi
    if [ "$ARM" = "ferun" ] && [ "$hook_mode" != "basic" ]; then
      fail_arm "ferun basic arm must stay cold; the installed hook unexpectedly enables member reuse before wt-$index"
    fi
    # Expose exactly the last completed wt-0 donor tuple, atomically, so the
    # hook runner can prove a same-repository donor with a CACHEDIR.TAG.
    write_maintenance_inputs "$GIT_ROOT/wt-0" "$GIT_ROOT/wt-0/target" \
      "$BASE/maintenance/audit-donor.json"
    before="$(df_used_stable "$MOUNT" "worktree-add-$index-$ARM-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
    df -kP "$MOUNT" > "$REPORT_DIR/df/worktree-add-$index-before.txt"
    : > "$hook_stderr"
    : > "$hook_stdout"
    if ! FERUN_HOOK_SEED_EVIDENCE=1 git_measured --git-dir="$GIT_DIR" \
      worktree add --quiet --detach "$wt" "$LEPTOS_COMMIT" \
      >> "$RAW_DIR/logs/fetch.log" 2>> "$hook_stderr"; then
      cat "$hook_stderr" 2>/dev/null || true
      fail_arm "could not add linked worktree wt-$index just-in-time: path=$wt log=$hook_stderr"
    fi
    [ -d "$wt" ] || fail_arm "linked worktree wt-$index was not created: path=$wt"
    after="$(df_used_stable "$MOUNT" "worktree-add-$index-$ARM-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
    df -kP "$MOUNT" > "$REPORT_DIR/df/worktree-add-$index-after.txt"
    "$PYTHON" -c "$HOOK_EVIDENCE_PY" \
      --stderr "$hook_stderr" --recipient "$wt" --donor "$GIT_ROOT/wt-0" \
      --before-git "$before" --after-git "$after" --mode "$hook_mode" \
      --install-reuse-flag "$INSTALL_REUSE_FLAG" \
      --index "$index" --profile-pin "$INSTALL_PROFILE_SHA256" \
      --cargo-home "$cargo_canonical" \
      --out "$hook_evidence_out" --seed-out "$hook_seed_out" \
      > "$hook_stdout" 2> "$RAW_DIR/logs/worktree-add-$index.evidence.log" ||
      evidence_rc=$?
    if [ "$evidence_rc" -ne 0 ]; then
      cat "$hook_stderr" 2>/dev/null || true
      tail -n 120 "$RAW_DIR/logs/worktree-add-$index.evidence.log" 2>/dev/null || true
      block "post-checkout hook seed evidence in wt-$index is missing or invalid (exit $evidence_rc); a best-effort silent failure is not a pass"
    fi
    WORKTREE_ADD_KIB[index]="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["worktree_delta_kib"])' "$hook_evidence_out")"
    WORKTREE_SEED_KIB[index]="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["seed_delta_kib"])' "$hook_evidence_out")"
    emit worktree_add "index=$index" \
      "used_kib_before=$before" "used_kib_after=$after" \
      "git_delta_kib=$((after - before))" \
      "worktree_delta_kib=${WORKTREE_ADD_KIB[index]}" \
      "seed_delta_kib=${WORKTREE_SEED_KIB[index]}" \
      "overhead_kib=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["overhead_kib"])' "$hook_evidence_out")"
    emit hook_seed "index=$index" "recipient=$wt" "donor=$GIT_ROOT/wt-0" \
      "seed_exit_code=0" "source=git-post-checkout-hook"
    return 0
  fi
  if [ "$measure" = "post-fetch" ]; then
    before="$(df_used_stable "$MOUNT" "worktree-add-$index-$ARM-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
    df -kP "$MOUNT" > "$REPORT_DIR/df/worktree-add-$index-before.txt"
  fi
  if ! git_measured --git-dir="$GIT_DIR" worktree add --quiet --detach \
    "$wt" "$LEPTOS_COMMIT" >> "$RAW_DIR/logs/fetch.log" 2>&1; then
    fail_arm "could not add linked worktree wt-$index just-in-time: path=$wt log=$RAW_DIR/logs/fetch.log"
  fi
  [ -d "$wt" ] || fail_arm "linked worktree wt-$index was not created: path=$wt"
  if [ "$measure" = "post-fetch" ]; then
    after="$(df_used_stable "$MOUNT" "worktree-add-$index-$ARM-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
    WORKTREE_ADD_KIB[index]=$((after - before))
    df -kP "$MOUNT" > "$REPORT_DIR/df/worktree-add-$index-after.txt"
    emit worktree_add "index=$index" \
      "used_kib_before=$before" "used_kib_after=$after" \
      "delta_kib=${WORKTREE_ADD_KIB[index]}"
  else
    emit worktree_add "index=$index" "checkpoint=pre-post-fetch" "measured=0"
  fi
}

#
# Same isolated HOME/CARGO_HOME layout in every arm.  The Ferun arms obtain the
# requested slim-debuginfo block only from the product install below; no
# hand-written config exists in this harness.
#
# mkdir -p "$MEASURED_HOME" "$MEASURED_CARGO_HOME" "$MEASURED_TMP" \
#   "$GIT_ROOT" "$MOUNT/reports" "$HOST_BUILD" (done once earlier with chmod)
mkdir -p "$MEASURED_HOME" "$MEASURED_CARGO_HOME" "$MEASURED_TMP"
chmod 0700 "$MEASURED_HOME"

case "$ARM" in
  stock) MEASURED_CARGO="$STOCK_CARGO" ;;
  fork) MEASURED_CARGO="${FORK_CARGO:?fork cargo was not installed}" ;;
  ferun|ferun-members) MEASURED_CARGO="$STOCK_CARGO" ;;
esac
MEASURED_PATH="$STOCK_BIN:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"

# The harness itself never adds RUSTC_BOOTSTRAP or -Z for stock/Ferun.  The
# factory fork may inject its own bootstrap/-Z into its child; that is left
# untouched rather than disabled.  RUSTUP_HOME/RUSTUP_TOOLCHAIN are unset for
# every measured Cargo/seed/GC/fixture invocation so CargoInvocation::observe
# cannot reject the environment; the compiler is always the absolute stock
# rustc below, never a rustup proxy.
measured_unset=()
measured_export=()
if [ "$ARM" != "fork" ]; then
  measured_unset+=(RUSTC_BOOTSTRAP)
fi
measured_unset+=(
  RUSTUP_HOME RUSTUP_TOOLCHAIN
  RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
  CARGO_BUILD_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
  CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTDOC
  CARGO_TARGET_DIR CARGO_BUILD_TARGET CARGO_BUILD_BUILD_DIR
  SCCACHE_DIR SCCACHE_CACHE_SIZE
  __CARGO_FORK_DEFAULTS_OPT_OUT
  FERUN_HOSTED_TRIAL
)
measured_export+=(
  HOME="$MEASURED_HOME"
  CARGO_HOME="$MEASURED_CARGO_HOME"
  TMPDIR="$MEASURED_TMP" TMP="$MEASURED_TMP" TEMP="$MEASURED_TMP"
  CARGO_TERM_COLOR=never NO_COLOR=1 CI=1
  CARGO_FORK_AUTO_UPDATE=0
  CARGO_CACHE_RUSTC_INFO=0
  PATH="$MEASURED_PATH"
  RUSTC="$STOCK_RUSTC" RUSTDOC="$STOCK_RUSTDOC"
)
if [ "$INCREMENTAL_MODE" = "ci" ]; then
  measured_unset+=(CARGO_INCREMENTAL)
fi
if [ "$INCREMENTAL_MODE" = "on" ]; then
  measured_export+=(CARGO_INCREMENTAL=1)
fi
# Build the `env` form separately: Darwin /usr/bin/env only accepts options
# before the first assignment; an option after `HOME=...` is treated as the
# executable name (exit 127).  `enter_measured_env` is the same sanitized set
# for in-process shell functions, avoiding an `env` exec of a function.
measured_env=(env)
for name in "${measured_unset[@]}"; do
  measured_env+=(-u "$name")
done
measured_env+=("${measured_export[@]}")

enter_measured_env() {
  local name assignment
  for name in "${measured_unset[@]}"; do
    unset "$name"
  done
  for assignment in "${measured_export[@]}"; do
    export "${assignment?}"
  done
}

case "$ARM" in ferun|ferun-members) ferun_arm=1 ;; *) ferun_arm=0 ;; esac

# The donor worktree must exist before install names it in the owner-controlled
# inputs document.  Its target is still absent; the product only validates the
# manifest shape at install, and the hook re-reads it before every add.
create_worktree 0 pre-post-fetch

# Both Ferun arms install the pinned product (and only the product) into the
# measured HOME/CARGO_HOME.  A6 is cold by default: basic passes the explicit
# --no-local-reuse, and the measured member arm passes the explicit
# --reuse-members.  The installed hook owns all later recipient seeds with the
# same actual flag.
case "$ARM" in ferun|ferun-members) ferun_install ;; esac

{
  echo "arm=$ARM"
  echo "measured_cargo=$MEASURED_CARGO"
  echo "measured_cargo_version=$(CARGO_FORK_AUTO_UPDATE=0 "$MEASURED_CARGO" --version 2>&1)"
  echo "measured_home=$MEASURED_HOME"
  echo "measured_cargo_home=$MEASURED_CARGO_HOME"
  echo "rustc=$STOCK_RUSTC"
  echo "rustc_host_triple=$STOCK_HOST_TRIPLE"
  echo "rustup_home=unset"
  echo "rustup_toolchain=unset"
  echo "cargo_build_build_dir=unset"
  echo "compiler_dispatch=absolute:$STOCK_RUSTC"
  echo "harness_adds_rustc_bootstrap_or_z=no"
  case "$ARM" in
    fork) echo "factory_fork_bootstrap_policy=may-inject-not-forced" ;;
    *) echo "rustc_bootstrap_policy=unset" ;;
  esac
  case "$ARM" in ferun|ferun-members) echo "slim_config=yes" ;; *) echo "slim_config=no" ;; esac
  echo "cargo_fork_auto_update=0"
  echo "cargo_cache_rustc_info=0"
  echo "incremental_mode=$INCREMENTAL_MODE"
  if [ "$INCREMENTAL_MODE" = "on" ]; then
    echo "cargo_incremental_effective=1"
    echo "incremental_scope=local-units-required;registry-reported-not-enabled"
  else
    echo "cargo_incremental_effective=unset"
    echo "incremental_scope=disabled-by-ci"
  fi
} > "$RAW_DIR/logs/measured-env.log" 2>&1
cat "$RAW_DIR/logs/measured-env.log"

# Capture the setup checkpoint after the git object store, the donor worktree,
# the product install (or stock/fork setup), but before the shared dependency
# download.  The donor add is excluded from the measured window; worktrees one
# through N-1 are added just-in-time after post-fetch and only their commit
# boundary is subtracted into the build-only headline.
df -kP "$MOUNT" > "$REPORT_DIR/df/post-setup-pre-fetch.txt"
POST_SETUP_PRE_FETCH_USED_KIB="$(df_used_stable "$MOUNT" post-setup-pre-fetch "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
emit post_setup_pre_fetch_df "used_kib=$POST_SETUP_PRE_FETCH_USED_KIB" "mount=$MOUNT"
log "post-setup pre-fetch df used KiB: $POST_SETUP_PRE_FETCH_USED_KIB"

# One dependency fetch, on the measured image, before the initial df.  The
# same warm cache treatment applies to all four arms; builds do not carry
# a target from anywhere except the installed hook's Ferun seed.  The fetch is
# scoped to the pinned compiler host triple so a Windows-only target dependency
# stays out of the measured registry cache; preflight proves that literal
# archive was not downloaded.
WINDOWS_ONLY_CRATE="windows-link-0.2.1.crate"
if ! ( cd "$GIT_ROOT/wt-0" &&
       "${measured_env[@]}" "$MEASURED_CARGO" fetch --locked \
         --target "$STOCK_HOST_TRIPLE" ) \
  > "$RAW_DIR/logs/prefetch.log" 2>&1; then
  tail -n 100 "$RAW_DIR/logs/prefetch.log" || true
  block "cargo fetch --locked --target $STOCK_HOST_TRIPLE failed in the isolated CARGO_HOME: log=$RAW_DIR/logs/prefetch.log"
fi
WINDOWS_ONLY_ARCHIVE="$(find "$MEASURED_CARGO_HOME/registry/cache" \
  -type f -name "$WINDOWS_ONLY_CRATE" -print -quit 2>/dev/null || true)"
WINDOWS_ONLY_CRATE_NOT_DOWNLOADED="true"
if [ -n "$WINDOWS_ONLY_ARCHIVE" ]; then
  WINDOWS_ONLY_CRATE_NOT_DOWNLOADED="false"
fi
"$PYTHON" - "$REPORT_DIR/prefetch.json" "$STOCK_HOST_TRIPLE" \
  "$WINDOWS_ONLY_CRATE" "$WINDOWS_ONLY_ARCHIVE" \
  "$WINDOWS_ONLY_CRATE_NOT_DOWNLOADED" "$WORKSPACE_SOURCE" <<'PY'
import json, sys
(out, host_triple, crate, archive, absent, source) = sys.argv[1:7]
payload = {
    "schema": "ferun.scenario-one.prefetch/v1",
    "command": ["cargo", "fetch", "--locked", "--target", host_triple],
    "host_triple": host_triple,
    "host_scoped": True,
    "workspace_source": source,
    "windows_only_crate": crate,
    "windows_only_archive_observed": archive or None,
    "windows_only_crate_not_downloaded": absent == "true",
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
if [ "$WINDOWS_ONLY_CRATE_NOT_DOWNLOADED" != "true" ] &&
   [ "$WORKSPACE_SOURCE" = "fixture" ]; then
  block "preflight host-scoped fetch downloaded $WINDOWS_ONLY_CRATE into the measured CARGO_HOME: $WINDOWS_ONLY_ARCHIVE"
fi
log "host-scoped prefetch host=$STOCK_HOST_TRIPLE windows_only_crate_not_downloaded=$WINDOWS_ONLY_CRATE_NOT_DOWNLOADED"
emit prefetch "host_triple=$STOCK_HOST_TRIPLE" \
  "windows_only_crate_not_downloaded=$WINDOWS_ONLY_CRATE_NOT_DOWNLOADED" \
  "windows_only_crate=$WINDOWS_ONLY_CRATE"

df -kP "$MOUNT" > "$REPORT_DIR/df/post-fetch.txt"
POST_FETCH_USED_KIB="$(df_used_stable "$MOUNT" post-fetch "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
emit post_fetch_df "used_kib=$POST_FETCH_USED_KIB" "mount=$MOUNT"
log "post-fetch df used KiB (before $WORKTREES builds): $POST_FETCH_USED_KIB"

check_capacity() {
  local label="$1" mount_free host_free
  mount_free="$(free_mib "$MOUNT")"
  host_free="$(free_mib "$REAL_HOME")"
  log "capacity $label: mount_free=${mount_free}MiB host_free=${host_free}MiB"
  if [ "$mount_free" -lt "$MIN_MOUNT_FREE_MIB" ]; then
    block "capacity before $label: mount free ${mount_free} MiB < ${MIN_MOUNT_FREE_MIB} MiB"
  fi
  if [ "$host_free" -lt "$MIN_HOST_FREE_MIB" ]; then
    block "capacity before $label: host free ${host_free} MiB < ${MIN_HOST_FREE_MIB} MiB"
  fi
}

run_metadata() {
  local worktree="$1" index="$2"
  local raw_out="$RAW_DIR/logs/metadata-$index.json"
  local raw_err="$RAW_DIR/logs/metadata-$index.log"
  local out="$REPORT_DIR/builds/package-index-$index.json"
  local before after rc sha cargo_version
  before="$(df_used_stable "$MOUNT" "metadata-$index-$ARM-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/metadata-$index-before.txt"
  set +e
  ( cd "$worktree" && "${measured_env[@]}" "$MEASURED_CARGO" \
      metadata --locked --offline --filter-platform "$STOCK_HOST_TRIPLE" \
      --format-version 1 ) \
    > "$raw_out" 2> "$raw_err"
  rc=$?
  set -e
  after="$(df_used_stable "$MOUNT" "metadata-$index-$ARM-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/metadata-$index-after.txt"
  METADATA_DELTA_KIB=$((after - before))
  if [ "$rc" -ne 0 ]; then
    tail -n 120 "$raw_err" || true
    block "cargo metadata --locked --offline failed in wt-$index (exit $rc); exact package/source classification is unavailable; log=$raw_err"
  fi
  sha="$(sha256_file "$raw_out")"
  cargo_version="$(CARGO_FORK_AUTO_UPDATE=0 "$MEASURED_CARGO" --version 2>&1 || true)"
  "$PYTHON" - "$raw_out" "$out" "$worktree" "$index" "$rc" "$sha" \
    "$MEASURED_CARGO" "$cargo_version" "$before" "$after" \
    "$STOCK_HOST_TRIPLE" <<'PY'
import hashlib, json, os, sys
(raw_path, out, worktree, index, rc, sha, cargo, cargo_version,
 before, after, host_triple) = sys.argv[1:12]

raw = open(raw_path, "rb").read()
document = json.loads(raw)

def kind_of(source):
    if source is None:
        return "local"
    if not isinstance(source, str) or not source:
        return "unknown"
    if source.startswith(("registry+", "sparse+")):
        return "registry"
    if source.startswith("git+"):
        return "git"
    return "unknown"

packages = []
counts = {"local": 0, "registry": 0, "git": 0, "unknown": 0}
for package in document.get("packages") or []:
    source = package.get("source")
    kind = kind_of(source)
    counts[kind] += 1
    packages.append({
        "id": package.get("id"),
        "name": package.get("name"),
        "version": package.get("version"),
        "source": source,
        "kind": kind,
        "manifest_path": package.get("manifest_path"),
        "targets": [
            {"name": target.get("name"), "kind": target.get("kind")}
            for target in package.get("targets") or []
            if isinstance(target, dict) and target.get("name")
        ],
    })
workspace_root = document.get("workspace_root")
payload = {
    "schema": "ferun.scenario-one.package-index/v1",
    "index": int(index),
    "worktree": worktree,
    "workspace_root": workspace_root,
    "workspace_root_matches": (
        isinstance(workspace_root, str)
        and os.path.realpath(workspace_root) == os.path.realpath(worktree)
    ),
    "target_directory": document.get("target_directory"),
    "cargo": cargo,
    "cargo_version": cargo_version,
    "argv": ["cargo", "metadata", "--locked", "--offline",
             "--filter-platform", host_triple, "--format-version", "1"],
    "metadata_path": raw_path,
    "metadata_sha256": sha,
    "metadata_sha256_recomputed": hashlib.sha256(raw).hexdigest(),
    "exit_code": int(rc),
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "used_kib_delta": int(after) - int(before),
    "package_count": len(packages),
    "source_counts": counts,
    "packages": sorted(packages, key=lambda item: str(item.get("id"))),
    "source_kind_rule": (
        "metadata source null=local; registry+/sparse+=registry; git+=git; "
        "anything else=unknown"
    ),
    "path_prefix_classification": False,
}
open(out, "w", encoding="utf-8").write(
    json.dumps(payload, indent=2, sort_keys=True) + "\n"
)
PY
  emit metadata "index=$index" "worktree=$worktree" "exit_code=$rc" \
    "delta_kib=$METADATA_DELTA_KIB" "sha256=$sha"
}

parse_build_json() {
  local jsonl="$1" out="$2" index="$3" worktree="$4" exit_code="$5" elapsed_ms="$6"
  local used_before="$7" used_after="$8" seed_mode="$9" arm="${10}"
  local package_index="${11}" metadata_delta="${12}"
  local debug_dir="$worktree/target/debug"
  local du_target du_debug du_incremental du_deps du_build du_output
  local incremental_logical
  du_target="$(du_kib "$worktree/target")"
  du_debug="$(du_kib "$debug_dir")"
  du_incremental="$(du_kib "$debug_dir/incremental")"
  du_deps="$(du_kib "$debug_dir/deps")"
  du_build="$(du_kib "$debug_dir/build")"
  du_output=$((du_debug - du_incremental))
  if [ "$du_output" -lt 0 ]; then du_output=0; fi
  incremental_logical="$(incremental_logical_json "$worktree" \
    "$RAW_DIR/logs/build-$index.log" "$MEASURED_CARGO_HOME" "$ARM" \
    "$REPORT_DIR/builds/incremental-peek-$index.json")"
  "$PYTHON" - "$jsonl" "$out" "$index" "$worktree" "$exit_code" "$elapsed_ms" \
    "$used_before" "$used_after" "$seed_mode" "$du_target" "$du_debug" \
    "$du_incremental" "$du_deps" "$du_build" "$du_output" "$arm" \
    "$package_index" "$metadata_delta" "$incremental_logical" \
    "$INCREMENTAL_MODE" <<'PY'
import json, os, sys
(jsonl, out, index, worktree, exit_code, elapsed_ms, before, after,
 seed_mode, du_target, du_debug, du_incremental, du_deps, du_build,
 du_output, arm, package_index_path, metadata_delta, incremental_logical,
 incremental_mode) = sys.argv[1:21]

with open(package_index_path, encoding="utf-8") as stream:
    package_index = json.load(stream)
kind_by_id = {
    str(package.get("id")): package.get("kind")
    for package in package_index.get("packages") or []
}
compiled_required = (
    arm == "stock"
    or (arm == "fork" and int(index) == 0)
    or (arm in ("ferun", "ferun-members") and int(index) == 0)
    or (arm == "ferun" and int(index) > 0)
)
fresh_required = arm == "ferun-members" and int(index) > 0
kinds = ("local", "registry", "git", "unknown")
fresh_by_kind = {kind: 0 for kind in kinds}
compiled_by_kind = {kind: 0 for kind in kinds}
artifacts = 0
mapped_ids = set()
unmapped_ids = set()
for line in open(jsonl, encoding="utf-8", errors="replace"):
    try:
        message = json.loads(line)
    except Exception:
        continue
    if message.get("reason") != "compiler-artifact":
        continue
    artifacts += 1
    package_id = str(message.get("package_id") or "")
    kind = kind_by_id.get(package_id)
    if kind not in kinds:
        kind = "unknown"
        unmapped_ids.add(package_id or "<empty>")
    else:
        mapped_ids.add(package_id)
    bucket = fresh_by_kind if message.get("fresh") else compiled_by_kind
    bucket[kind] += 1

fresh = sum(fresh_by_kind.values())
compiled = sum(compiled_by_kind.values())
fresh_local = fresh_by_kind["local"]
fresh_dependency = fresh_by_kind["registry"] + fresh_by_kind["git"]
compiled_local = compiled_by_kind["local"]
compiled_dependency = compiled_by_kind["registry"] + compiled_by_kind["git"]
payload = {
    "schema": "ferun.scenario-one.build/v1",
    "index": int(index),
    "worktree": worktree,
    "seed_mode": seed_mode,
    "argv": [
        "cargo", "build", "-p", "leptos", "--locked",
        "--message-format=json", "-v",
    ],
    "pinned_build_argv": ["cargo", "build", "-p", "leptos", "--locked"],
    "message_format_observability_only": True,
    "verbose_logging_observability_only": True,
    "exit_code": int(exit_code),
    "elapsed_ms": int(elapsed_ms),
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "growth_kib": int(after) - int(before),
    "compiler_artifacts": artifacts,
    "fresh": fresh,
    "fresh_local": fresh_by_kind["local"],
    "fresh_registry": fresh_by_kind["registry"],
    "fresh_git": fresh_by_kind["git"],
    "fresh_unknown": fresh_by_kind["unknown"],
    "fresh_dependency": fresh_dependency,
    "fresh_dependency_aggregate_includes_git": True,
    "fresh_dependency_excludes_unknown": True,
    "fresh_other": fresh_by_kind["unknown"],
    "compiled": compiled,
    "compiled_local": compiled_local,
    "compiled_registry": compiled_by_kind["registry"],
    "compiled_git": compiled_by_kind["git"],
    "compiled_unknown": compiled_by_kind["unknown"],
    "compiled_dependency": compiled_dependency,
    "compiled_other": compiled_by_kind["unknown"],
    "compiled_required": compiled_required,
    "fresh_required": fresh_required,
    "cold_rebuild": compiled > 0 and fresh == 0,
    "local_cold_rebuild": compiled_local > 0 and fresh_local == 0,
    "source_kind_classification": "exact-cargo-metadata-package-id",
    "path_prefix_classification": False,
    "metadata": {
        "schema": package_index.get("schema"),
        "path": package_index_path,
        "metadata_path": package_index.get("metadata_path"),
        "metadata_sha256": package_index.get("metadata_sha256"),
        "cargo": package_index.get("cargo"),
        "cargo_version": package_index.get("cargo_version"),
        "package_count": package_index.get("package_count"),
        "source_counts": package_index.get("source_counts"),
        "workspace_root": package_index.get("workspace_root"),
        "workspace_root_matches": package_index.get("workspace_root_matches"),
        "mapped_distinct_package_ids": len(mapped_ids),
        "unmapped_distinct_package_ids": len(unmapped_ids),
        "unmapped_package_ids": sorted(unmapped_ids)[:50],
        "used_kib_delta": int(metadata_delta),
        "classification": "locked-offline-cargo-metadata-exact-id",
    },
    "unknown_source_kinds_reported_separately": True,
    "harness_added_rustc_bootstrap_or_z_flags": False,
    "factory_fork_may_inject_bootstrap": arm == "fork",
    "empty_compiler_artifact_stream": artifacts == 0,
    "du_target_kib": int(du_target),
    "du_debug_kib": int(du_debug),
    "du_incremental_kib": int(du_incremental),
    "du_deps_kib": int(du_deps),
    "du_build_kib": int(du_build),
    "du_output_kib": int(du_output),
    "du_note": "logical per-directory estimates; not physical APFS reclaim",
    "net_df_delta_kib": int(after) - int(before),
    "incremental_mode": incremental_mode,
    "incremental_logical": json.loads(incremental_logical),
    "incremental_logical_detail": (
        f"{os.path.dirname(out)}/incremental-peek-{index}.json"
    ),
    "incremental_logical_note": (
        "raw logical files/bytes from actual Cargo -C incremental roots plus "
        "known worktree/fork paths, deduplicated by (dev, ino), are reported "
        "separately from net df; unmeasured is distinct from a false zero and "
        "neither is physical reclaim"
    ),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
}

loose_object_diagnostic() {
  local target="$1" worktree="$2" index="$3" package_index="$4"
  local build_jsonl="$5" out="$6" phase="${7:-pre-kickstart}"
  local previous="${8:-}" audit="${9:-}" seed="${10:-}"
  local args=(
    --target "$target" --worktree "$worktree" --index "$index"
    --package-index "$package_index" --build-jsonl "$build_jsonl"
    --out "$out" --phase "$phase"
  )
  [ -n "$previous" ] && args+=(--previous "$previous")
  [ -n "$audit" ] && args+=(--audit "$audit")
  [ -n "$seed" ] && args+=(--seed "$seed")
  PREFLIGHT_COMMAND_CAP_SECONDS=20 run_before_preflight_reserve "$PYTHON" -c "$LOOSE_DIAGNOSTIC_PY" \
    "${args[@]}"
}

record_gc_evidence() {
  local audit="$1" gc_stdout="$2" target="$3" index="$4" worktree="$5"
  local rc="$6" used_before="$7" used_after="$8" delta="$9" impl="${10}"
  local diagnostic_path="${11:-}"
  shift 11
  local gc_argv=("$@")
  local evidence="$REPORT_DIR/gc/evidence-$index.json"
  local validation_rc=0
  # One shared validator, also exposed as `--gc-evidence` for the inert
  # preflight test.  No scoped action/path/count rule is duplicated here.
  run_before_preflight_reserve "$PYTHON" -c "$GC_EVIDENCE_PY" --out "$evidence" \
    "$audit" "$gc_stdout" "$target" \
    > "$RAW_DIR/logs/gc-$index.evidence.json" \
    2> "$RAW_DIR/logs/gc-$index.evidence.log" || validation_rc=$?

  local du_target du_debug du_incremental du_deps du_build du_output
  local incremental_logical
  du_target="$(du_kib "$worktree/target")"
  du_debug="$(du_kib "$worktree/target/debug")"
  du_incremental="$(du_kib "$worktree/target/debug/incremental")"
  du_deps="$(du_kib "$worktree/target/debug/deps")"
  du_build="$(du_kib "$worktree/target/debug/build")"
  du_output=$((du_debug - du_incremental))
  if [ "$du_output" -lt 0 ]; then du_output=0; fi
  incremental_logical="$(incremental_logical_json "$worktree" \
    "$RAW_DIR/logs/build-$index.log" "$MEASURED_CARGO_HOME" "$ARM" \
    "$REPORT_DIR/gc/incremental-peek-$index.json")"

  "$PYTHON" - "$evidence" "$REPORT_DIR/gc/gc-$index.json" "$audit" \
    "$gc_stdout" "$target" "$index" "$worktree" "$rc" "$used_before" \
    "$used_after" "$delta" "$du_target" "$du_debug" "$du_incremental" \
    "$du_deps" "$du_build" "$du_output" "$incremental_logical" "$impl" \
    "$diagnostic_path" "${gc_argv[@]}" <<'PY'
import json, os, sys

(evidence_path, out, audit_path, stdout_path, target, index, worktree, rc,
 before, after, delta, du_target, du_debug, du_incremental, du_deps,
 du_build, du_output, incremental_logical, impl,
 diagnostic_path) = sys.argv[1:21]
gc_argv = sys.argv[21:]
try:
    loose = json.load(open(diagnostic_path, encoding="utf-8"))
except (OSError, ValueError):
    loose = None
if not isinstance(loose, dict):
    loose = None

try:
    with open(evidence_path, encoding="utf-8") as stream:
        evidence = json.load(stream)
except (OSError, ValueError) as err:
    evidence = {
        "ok": False,
        "errors": [f"GC evidence parser output unavailable: {err}"],
        "report_items": 0,
        "audit_rows": 0,
        "mutation_count": 0,
        "failed_rows": 0,
        "skipped_rows": 0,
        "audit_action_counts": {},
        "report_action_counts": {},
        "structured_zero": False,
        "requested_proof_action": "evict-incremental",
        "requested_proof_count": 0,
        "supported_report_actions": [],
        "supported_audit_actions": [],
        "expected": [],
        "audited": [],
    }
if not isinstance(evidence, dict):
    evidence = {"ok": False, "errors": ["GC evidence parser output is not an object"]}

errors = list(evidence.get("errors") or [])
if int(rc) != 0:
    errors.append(f"GC maintenance exited {rc}")
evidence_ok = bool(evidence.get("ok")) and int(rc) == 0
removed = int(evidence.get("mutation_count") or 0) if evidence_ok else 0
structured_zero = bool(evidence.get("structured_zero")) and evidence_ok
payload_out = {
    "schema": "ferun.scenario-one.gc/v1",
    "index": index if not index.isdigit() else int(index),
    "worktree": worktree,
    "target": target,
    "maintenance_impl": impl,
    "maintenance_contract": "ABS_FERUN maintain --inputs ABS_FILE",
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "df_delta_kib": int(delta),
    "net_df_delta_kib": int(delta),
    "logical_bytes_used_as_freed": False,
    "exit_code": int(rc),
    "evidence_source": ("stdout+audit" if removed else "stdout") if evidence_ok else None,
    "audit_path": audit_path,
    "audit_exists": os.path.isfile(audit_path),
    "audit_error": None if evidence_ok else "; ".join(errors) or None,
    "stdout_path": stdout_path,
    "stdout_exists": os.path.isfile(stdout_path),
    "stdout_error": None if evidence_ok else "; ".join(errors) or None,
    "record_count": int(evidence.get("audit_rows") or 0),
    "attempted": int(evidence.get("report_items") or 0),
    "succeeded": len(evidence.get("audited") or []),
    "removed": removed,
    "cloned": 0,
    "failed": int(evidence.get("failed_rows") or 0),
    "skipped": int(evidence.get("skipped_rows") or 0),
    "action_counts": evidence.get("audit_action_counts") or {},
    "report_action_counts": evidence.get("report_action_counts") or {},
    "structured_zero": structured_zero,
    "zero_reason": (
        (
            "complete apply report with no planned operations; loose-object "
            f"diagnostic: {loose.get('zero_reason')}"
            if loose and loose.get("zero_reason")
            else "complete apply report with no planned operations"
        )
        if structured_zero else None
    ),
    "no_op": structured_zero,
    "loose_object_diagnostic_path": (
        diagnostic_path if loose is not None else None
    ),
    "loose_object_diagnostic": (
        {
            "schema": loose.get("schema"),
            "candidate_count": loose.get("candidate_count"),
            "local_candidate_count": loose.get("local_candidate_count"),
            "nlink_histogram": loose.get("nlink_histogram"),
            "nlink_histogram_by_unit": loose.get("nlink_histogram_by_unit"),
            "nlink_histogram_unverified_or_nonlocal": loose.get(
                "nlink_histogram_unverified_or_nonlocal"
            ),
            "nlink_histogram_scope": loose.get("nlink_histogram_scope"),
            "incremental_same_inode_match_count": loose.get(
                "incremental_same_inode_match_count"
            ),
            "incremental_same_inode_basis": loose.get(
                "incremental_same_inode_basis"
            ),
            "unresolved_single_link_count": loose.get(
                "unresolved_single_link_count"
            ),
            "resolved_reason_count": loose.get("resolved_reason_count"),
            "unresolved_count": loose.get("unresolved_count"),
            "unresolved_reasons": loose.get("unresolved_reasons"),
            "zero_candidates": loose.get("zero_candidates"),
            "zero_reason": loose.get("zero_reason"),
            "legacy_deps_loose_object_count": loose.get(
                "legacy_deps_loose_object_count"
            ),
            "legacy_deps_nlink_histogram": loose.get(
                "legacy_deps_nlink_histogram"
            ),
            "legacy_deps_incremental_same_inode_match_count": loose.get(
                "legacy_deps_incremental_same_inode_match_count"
            ),
            "archive_member_index_cache_hits": loose.get(
                "archive_member_index_cache_hits"
            ),
            "diagnostic_unavailable": loose.get("diagnostic_unavailable"),
            "logical_only": loose.get("logical_only"),
            "used_as_final_df": loose.get("used_as_final_df"),
        }
        if loose is not None else None
    ),
    "loose_object_diagnostic_zero_reason": (
        loose.get("zero_reason") if loose is not None else None
    ),
    "treatment_applied": removed > 0,
    "evidence_ok": evidence_ok,
    "evidence_errors": errors,
    "evidence_detail": evidence,
    "requested_proof_action": evidence.get("requested_proof_action", "evict-incremental"),
    "requested_proof_count": int(evidence.get("requested_proof_count") or 0),
    "recognized_report_actions": evidence.get("recognized_report_actions") or [],
    "recognized_audit_actions": evidence.get("recognized_audit_actions") or [],
    "mutation_report_actions": evidence.get("mutation_report_actions") or [],
    "mutation_audit_actions": evidence.get("mutation_audit_actions") or [],
    "report_only_report_actions": (
        evidence.get("report_only_report_actions") or []
    ),
    "no_mutation": bool(evidence.get("no_mutation")),
    "supported_report_actions": evidence.get("supported_report_actions") or [],
    "supported_audit_actions": evidence.get("supported_audit_actions") or [],
    "modern_unit_report_only": False,
    "stale_unit_or_loose_object_enabled": False,
    "argv": gc_argv,
    "du_target_kib": int(du_target),
    "du_debug_kib": int(du_debug),
    "du_incremental_kib": int(du_incremental),
    "du_deps_kib": int(du_deps),
    "du_build_kib": int(du_build),
    "du_output_kib": int(du_output),
    "du_note": "logical per-directory estimates; never used as physical frees",
    "incremental_logical": json.loads(incremental_logical),
    "incremental_logical_detail": (
        f"{os.path.dirname(out)}/incremental-peek-{index}.json"
    ),
    "incremental_logical_note": (
        "raw logical files/bytes from actual Cargo -C incremental roots plus "
        "known worktree/fork paths, deduplicated by (dev, ino), are reported "
        "separately from net df; unmeasured is distinct from a false zero and "
        "neither is physical reclaim"
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload_out, indent=2, sort_keys=True) + "\n")
if not evidence_ok:
    for item in errors:
        print(item, file=sys.stderr)
    raise SystemExit(3)
PY
  emit gc "index=$index" "worktree=$worktree" "exit_code=$rc" \
    "maintenance_impl=$impl" "delta_kib=$delta" "validation_rc=$validation_rc"
  if [ "$rc" -ne 0 ]; then
    tail -n 120 "$RAW_DIR/logs/gc-$index.log" || true
    block "Ferun maintenance/gc failed or refused in wt-$index (exit $rc); no substitute is used"
  fi
  if [ "$validation_rc" -ne 0 ]; then
    tail -n 160 "$RAW_DIR/logs/gc-$index.log" || true
    cat "$REPORT_DIR/gc/gc-$index.json" 2>/dev/null || true
    block "GC JSON/audit in wt-$index did not prove a clean zero plan or supported audited evictions; validation_rc=$validation_rc evidence=$REPORT_DIR/gc/gc-$index.json log=$RAW_DIR/logs/gc-$index.log"
  fi
}

# Attach the post-kickstart loose decisions to the already validated GC
# record.  The nested array is path-target-relative and carries the exact
# required fields; an unavailable or unmatched join is reported as an explicit
# unresolved GC issue, never synthesized into a removal or admission.
record_post_kickstart_decisions() {
  local index="$1" worktree="$2" diagnostic="$3"
  local record="$REPORT_DIR/gc/gc-$index.json"
  "$PYTHON" - "$record" "$diagnostic" "$index" "$worktree" <<'PY'
import json
import os
import sys

record_path, diagnostic_path, index, worktree = sys.argv[1:]
try:
    with open(record_path, encoding="utf-8") as stream:
        record = json.load(stream)
except (OSError, ValueError) as error:
    raise SystemExit(f"GC record unavailable for post-kickstart join: {error}")
try:
    with open(diagnostic_path, encoding="utf-8") as stream:
        diagnostic = json.load(stream)
except (OSError, ValueError) as error:
    diagnostic = {
        "diagnostic_unavailable": True,
        "unavailable_reason": str(error),
        "loose_object_decisions": [],
        "decision_count": 0,
        "unresolved_decision_count": 1,
    }
decisions = diagnostic.get("loose_object_decisions")
if not isinstance(decisions, list):
    decisions = []
required = {
    "target_root", "path", "layout", "dev", "ino", "nlink",
    "status", "reason_code", "reason",
}
problems = []
for position, item in enumerate(decisions, 1):
    if not isinstance(item, dict):
        problems.append(f"loose decision {position} is not an object")
        continue
    if not required.issubset(item):
        problems.append(
            f"loose decision {position} is missing required fields: "
            f"{sorted(required - set(item))}"
        )
        continue
    if (not isinstance(item.get("path"), str)
            or os.path.isabs(item["path"])
            or ".." in item["path"].split("/")):
        problems.append(
            f"loose decision {position} path is not target-relative: "
            f"{item.get('path')!r}"
        )
    if not isinstance(item.get("target_root"), str) or not os.path.isabs(
            item["target_root"]):
        problems.append(
            f"loose decision {position} target_root is not absolute"
        )
record["loose_object_decisions"] = decisions
if isinstance(record.get("loose_object_diagnostic"), dict):
    record["loose_object_diagnostic"]["loose_object_decisions"] = decisions
    record["loose_object_diagnostic"]["loose_object_decision_count"] = len(
        decisions
    )
record["loose_object_decisions_path"] = (
    os.path.abspath(diagnostic_path)
)
record["loose_object_decision_count"] = len(decisions)
record["loose_object_decision_path_basis"] = "relative-to-target-root"
record["loose_object_unresolved_decision_count"] = sum(
    1 for item in decisions
    if isinstance(item, dict) and item.get("status") == "unresolved"
)
record["loose_object_decisions_by_status"] = dict(sorted({
    status: sum(
        1 for item in decisions
        if isinstance(item, dict) and item.get("status") == status
    )
    for status in {item.get("status") for item in decisions
                   if isinstance(item, dict)}
}.items()))
record["post_kickstart_loose_diagnostic"] = {
    "path": os.path.abspath(diagnostic_path),
    "schema": diagnostic.get("schema"),
    "phase": diagnostic.get("phase"),
    "after_kickstart": diagnostic.get("after_kickstart"),
    "candidate_count": diagnostic.get("candidate_count"),
    "decision_count": diagnostic.get("decision_count"),
    "unresolved_decision_count": diagnostic.get("unresolved_decision_count"),
    "decision_counts_by_status": diagnostic.get("decision_counts_by_status"),
    "loose_join_evidence": diagnostic.get("loose_join_evidence"),
    "diagnostic_unavailable": bool(
        diagnostic.get("diagnostic_unavailable")
    ),
    "unavailable_reason": diagnostic.get("unavailable_reason"),
    "used_as_final_df": diagnostic.get("used_as_final_df"),
    "logical_only": diagnostic.get("logical_only"),
}
issues = []
for item in decisions:
    if isinstance(item, dict) and item.get("status") == "unresolved":
        issues.append({
            "target_root": item.get("target_root"),
            "path": item.get("path"),
            "status": item.get("status"),
            "reason_code": item.get("reason_code"),
            "reason": item.get("reason"),
        })
join_info = diagnostic.get("loose_join_evidence") or {}
previous_available = join_info.get("previous_available")
evidence_count = (
    int(join_info.get("previous_candidate_count") or 0)
    + int(join_info.get("post_candidate_count") or 0)
)
unavailable = bool(diagnostic.get("diagnostic_unavailable"))
if unavailable or previous_available is False or (
        evidence_count > 0 and not decisions):
    reason = diagnostic.get("unavailable_reason") or (
        "post-kickstart scanner produced no decisions for observed candidates"
        if evidence_count > 0
        else "post-kickstart scanner evidence is unavailable"
    )
    issues.append({
        "target_root": record.get("target"),
        "path": None,
        "status": "unresolved",
        "reason_code": "post_kickstart_evidence_unavailable",
        "reason": reason,
    })
record["unresolved_gc_issues"] = issues
record["unresolved_gc_issue_count"] = len(issues)
record["unresolved_gc_issue_note"] = (
    "unmatched post-kickstart evidence is reported here as an explicit "
    "unresolved GC issue; it is never converted into a fake removal, "
    "admission, or zero proof"
)
if problems:
    record["loose_object_decision_problems"] = problems
try:
    with open(record_path, "w", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
except OSError as error:
    raise SystemExit(f"cannot persist post-kickstart decisions: {error}")
PY
}

# The installed hourly job may fire automatically.  A kickstart can only be
# attributed exclusively to the harness while the monotonic clock since the
# fresh install is strictly below the job's 3600s StartInterval.  An unknown
# anchor or an elapsed >= 3600s fails closed.
# The only scheduler mutation is the product receipt's own
# `launchctl kickstart gui/<uid>/<label>`, issued exactly once after the
# internal install receipt proves the GUI UID, fixed argv/inputs, exact
# definition bytes and owned log device/inode.  Completion is status-only:
# numeric domain/target/kickstart exits plus exactly one fresh validated
# envelope and proof sidecar.  No `launchctl print` state/text is parsed.  No
# direct maintain call, alternate job, or fallback exists.
run_maintenance() {
  local target="$1" audit="$2" worktree="$3" index="$4"
  local diagnostic_path="${5:-}"
  emit maintenance_contract "argv=$CONTRACT_MAINTAIN" "index=$index"
  [ "$MAINTAIN_SUPPORTED" = "1" ] ||
    block "maintenance requested before the B maintain --inputs capability was verified; refusing a gc fallback: MAINTAIN_SUPPORTED=${MAINTAIN_SUPPORTED:-unset}"
  [ "$INSTALL_ACTIVE" = "1" ] ||
    block "scheduled maintenance requested before the product install was verified; no direct maintain fallback: INSTALL_ACTIVE=${INSTALL_ACTIVE:-unset}"
  local stdout_path="$INSTALL_STDOUT_PATH" stderr_path="$INSTALL_STDERR_PATH"
  [ -n "$stdout_path" ] && [ -n "$stderr_path" ] ||
    block "install receipt did not publish scheduler stdout_path/stderr_path; cannot verify a completed run: stdout_path=${stdout_path:-missing} stderr_path=${stderr_path:-missing}"
  local gc_report="$REPORT_DIR/gc/gc-$index.stdout.json"
  local slice="$RAW_DIR/logs/maintenance-$index.appended.json"
  local sidecar="$audit.maintenance.jsonl"
  local outcomes_out="$REPORT_DIR/maintenance-outcomes-$index.json"
  local proof_path="$RAW_DIR/logs/launchd-$index-proof.json"
  local log="$RAW_DIR/logs/maintenance-$index.log"
  local used_before used_after delta validation_rc=0 budget=0 observed
  if [ "$PREFLIGHT" = "1" ]; then
    budget="$PREFLIGHT_BUDGET_SECONDS"
    [ "$budget" -gt 0 ] || block "preflight requires a positive whole-job budget: budget=${budget:-unset} PREFLIGHT_BUDGET_SECONDS=${PREFLIGHT_BUDGET_SECONDS:-unset}"
  fi
  [ ! -e "$audit" ] && [ ! -L "$audit" ] && [ ! -e "$sidecar" ] && [ ! -L "$sidecar" ] ||
    block "maintenance audit or proof sidecar already exists: audit=$audit sidecar=$sidecar"
  # The same owner-controlled document feeds the installed hook and the
  # hourly job.  Point it at this completed tuple immediately before the run.
  write_maintenance_inputs "$worktree" "$target" "$audit"

  used_before="$(df_used_stable "$MOUNT" "maintenance-$index-$ARM-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/gc-$index-before.txt"

  if ! observed="$("$PYTHON" -c "$LAUNCHD_TRUST_PY"$'\n'"$LAUNCHD_RUN_PY" run "$INSTALL_SERVICE_TARGET" "$index" \
    "$RAW_DIR/logs" "$stdout_path" "$stderr_path" "$LAUNCHD_WAIT_SECONDS" \
    "$JOB_START_EPOCH" "$budget" "$PREFLIGHT_RESERVE_SECONDS" \
    "$INSTALL_RECEIPT" "$INSTALL_DEFINITION" "$MAINTENANCE_INPUTS" \
    "$audit" "$sidecar" "$worktree" "$target" \
    "$JOB_INSTALL_MONOTONIC_NS" 2> "$log")"; then
    cat "$log" >&2
    block "launchd maintenance in wt-$index did not prove exactly one fresh receipt-owned maintenance envelope; no direct maintain fallback; service=$INSTALL_SERVICE_TARGET log=$log"
  fi
  used_after="$(df_used_stable "$MOUNT" "maintenance-$index-$ARM-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  delta=$((used_after - used_before))
  df -kP "$MOUNT" > "$REPORT_DIR/df/gc-$index-after.txt"
  exclusive_kickstart_window_ok ||
    block "final measured observation was not strictly <3600s since the fresh install; refusing kickstart attribution"
  printf '%s\n' "$observed" > "$proof_path"

  [ -f "$audit" ] && cp "$audit" "$REPORT_DIR/gc/audit-$index.json" 2>/dev/null || true
  [ -f "$sidecar" ] && cp "$sidecar" "$REPORT_DIR/gc/audit-$index.maintenance.jsonl" 2>/dev/null || true
  [ -f "$slice" ] && cp "$slice" "$REPORT_DIR/gc/maintenance-$index.stdout.json" 2>/dev/null || true
  # Validate the appended maintenance envelope and extract the unchanged gc
  # report.  The gc/audit rows themselves are validated by the shared validator.
  "$PYTHON" - "$slice" "$MAINTENANCE_INPUTS" "$gc_report" "$audit" "$worktree" "$target" "$outcomes_out" "$sidecar" 2>> "$log" <<'PY' || validation_rc=$?
import json, os, sys
(stdout_path, inputs_path, gc_out, audit_path, worktree, target,
 outcomes_out, sidecar_path) = sys.argv[1:]

def load(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)

def real(path):
    return os.path.realpath(path) if isinstance(path, str) and os.path.isabs(path) else None

try:
    output = load(stdout_path)
except (OSError, ValueError) as err:
    raise SystemExit(f"expected exactly one complete maintenance JSON object: {err}")
try:
    inputs = load(inputs_path)
except (OSError, ValueError) as err:
    raise SystemExit(f"maintenance inputs unreadable: {err}")
if (not isinstance(inputs, dict)
        or inputs.get("schema") != "ferun.maintenance.inputs/v1"
        or not isinstance(inputs.get("targets"), list)
        or len(inputs["targets"]) != 1):
    raise SystemExit("maintenance inputs is not exactly one ferun.maintenance.inputs/v1 tuple")
in_tuple = inputs["targets"][0]
if not isinstance(in_tuple, dict):
    raise SystemExit("maintenance inputs target is not an object")
for key in ("worktree", "target", "cargo", "audit"):
    if not isinstance(in_tuple.get(key), str) or not os.path.isabs(in_tuple[key]):
        raise SystemExit(f"maintenance inputs.{key} is not absolute")
if real(in_tuple["worktree"]) != real(worktree) or real(in_tuple["target"]) != real(target):
    raise SystemExit("maintenance inputs worktree/target does not match this invocation")
if real(in_tuple["audit"]) != real(audit_path):
    raise SystemExit("maintenance inputs audit does not match this invocation")
if (not isinstance(output, dict) or output.get("schema") != "ferun.maintenance/v1"
        or not isinstance(output.get("targets"), list) or len(output["targets"]) != 1):
    raise SystemExit("appended stdout is not one ferun.maintenance/v1 target envelope")
out_tuple = output["targets"][0]
if (not isinstance(out_tuple, dict)
        or real(out_tuple.get("worktree")) != real(worktree)
        or real(out_tuple.get("target")) != real(target)):
    raise SystemExit("maintenance output worktree/target does not match the completed tuple")
gc = out_tuple.get("gc")
dedupe = out_tuple.get("dedupe")
for report, command, status, complete in ((gc, "gc", "applied", True),
                                          (dedupe, "dedupe", "refused", False)):
    if (not isinstance(report, dict) or report.get("schema") != "ferun.report/v1"
            or report.get("schema_version") != 1 or report.get("command") != command
            or report.get("mode") != "apply" or report.get("status") != status
            or report.get("complete") is not complete or report.get("roots") != [real(target)]):
        raise SystemExit(f"maintenance output {command} is not the expected {status} report")
if (real(gc.get("audit_path")) != real(audit_path) or not os.path.isfile(audit_path)
        or os.path.islink(audit_path)):
    raise SystemExit("maintenance GC report does not match an actual audit")

# Persist the raw per-target outcomes; the shared inert verifier below owns
# the exact executed/refused/no-change semantics.
outcomes = out_tuple.get("outcomes")
if not isinstance(outcomes, list) or len(outcomes) != 2 or not isinstance(outcomes[1], dict):
    raise SystemExit("maintenance report does not contain the two pinned outcomes")
refused = outcomes[1]
if (real(refused.get("evidence_path")) != real(sidecar_path)
        or not os.path.isfile(sidecar_path) or os.path.islink(sidecar_path)
        or refused.get("refusal") != dedupe.get("refusal")):
    raise SystemExit("maintenance dedupe report/outcome does not match the actual proof sidecar")
expected = {
    "schema": "ferun.maintenance.evidence/v1", "schema_version": 1,
    "kind": "refused-no-change", "operation": "dedupe",
    "worktree": out_tuple["worktree"], "target": out_tuple["target"],
    "refusal": refused.get("refusal"), "zero_change": refused.get("zero_change"),
}
with open(sidecar_path, encoding="utf-8") as stream:
    row = stream.readline()
    if not row.endswith("\n") or stream.read(1) or json.loads(row) != expected:
        raise SystemExit("maintenance proof sidecar is not exactly one matching refusal row")
with open(outcomes_out, "w", encoding="utf-8") as stream:
    json.dump(outcomes, stream, indent=2, sort_keys=True)
    stream.write("\n")
with open(gc_out, "w", encoding="utf-8") as stream:
    json.dump(gc, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
  # The additive Task1 outcomes are validated by the same inert verifier the
  # regression test exercises; a refused/no-change row is never executed proof.
  if [ "$validation_rc" -eq 0 ]; then
    "$PYTHON" -c "$OUTCOMES_VERIFY_PY" \
      --outcomes "$outcomes_out" --target "$target" \
      --out "$REPORT_DIR/outcomes-$index.json" \
      > "$RAW_DIR/logs/outcomes-$index.stdout.json" \
      2>> "$log" || validation_rc=$?
  fi
  "$PYTHON" - "$REPORT_DIR/maintenance-$index.json" "$index" "$worktree" \
    "$INSTALL_SERVICE_TARGET" "$validation_rc" \
    "$outcomes_out" "$sidecar" "$proof_path" <<'PY'
import json, sys
(out, index, worktree, target, validation_rc, outcomes_path, sidecar_path,
 proof_path) = sys.argv[1:]
try:
    outcomes = json.load(open(outcomes_path, encoding="utf-8"))
except Exception:
    outcomes = None
try:
    proof = json.load(open(proof_path, encoding="utf-8"))
except Exception as error:
    raise SystemExit(f"launchd status proof unreadable: {error}")
payload = {
    "schema": "ferun.scenario-one.scheduled-maintenance/v1",
    "index": int(index),
    "worktree": worktree,
    "service_target": target,
    "launchctl_argv": ["launchctl", "kickstart", target],
    "direct_maintain_invocation": False,
    "status_only": True,
    "domain_print_exit_code": proof["domain_print_exit_code"],
    "target_print_exit_code": proof["target_print_exit_code"],
    "kickstart_exit_code": proof["kickstart_exit_code"],
    "kickstart_count": proof["kickstart_count"],
    "kickstart_window_anchor_ns": proof["kickstart_window_anchor_ns"],
    "kickstart_window_elapsed_before_ns": proof["kickstart_window_elapsed_before_ns"],
    "kickstart_window_elapsed_final_ns": proof["kickstart_window_elapsed_final_ns"],
    "kickstart_window_limit_ns": proof["kickstart_window_limit_ns"],
    "receipt_uid": proof["receipt_uid"],
    "receipt_label": proof["receipt_label"],
    "receipt_nonce": proof["receipt_nonce"],
    "definition_sha256": proof["definition_sha256"],
    "owned_stdout_dev": proof["log_dev"],
    "owned_stdout_ino": proof["log_ino"],
    "stdout_size_before": proof["stdout_bytes_before"],
    "stdout_size_after": proof["stdout_bytes_after"],
    "owned_stdout_fresh_bytes": proof["fresh_bytes"],
    "appended_envelope_sha256": proof["envelope_sha256"],
    "appended_envelope_worktree": proof["envelope_worktree"],
    "appended_envelope_target": proof["envelope_target"],
    "appended_envelope_audit": proof["envelope_audit"],
    "proof_sidecar_present": proof["proof_sidecar_present"],
    "envelope_validation_rc": int(validation_rc),
    "outcomes": outcomes,
    "outcomes_path": outcomes_path,
    "proof_sidecar_path": sidecar_path,
    "refused_is_not_executed": True,
    "dedupe_executed_accepted": False,
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
  if [ "$validation_rc" -ne 0 ]; then
    tail -n 120 "$log" 2>/dev/null || true
    cat "$REPORT_DIR/gc/gc-$index.json" 2>/dev/null || true
    block "scheduled maintenance stdout in wt-$index did not match the shared contract; validation_rc=$validation_rc evidence=$REPORT_DIR/maintenance-$index.json log=$log"
  fi
  exclusive_kickstart_window_ok ||
    block "final measured observation in wt-$index is unknown or not strictly <3600s since the fresh install; refusing the exclusive kickstart claim: anchor=${JOB_INSTALL_MONOTONIC_NS:-unset}"
  record_gc_evidence "$audit" "$gc_report" "$target" "$index" "$worktree" \
    "0" "$used_before" "$used_after" "$delta" "launchd-kickstart" \
    "$diagnostic_path" launchctl kickstart "$INSTALL_SERVICE_TARGET"
}

case "$ARM" in ferun|ferun-members) ferun_arm=1 ;; *) ferun_arm=0 ;; esac
for ((i = 0; i < WORKTREES; i++)); do
  WT="$GIT_ROOT/wt-$i"
  # Just in time: wt-0 was added before the shared fetch; wt-1..N-1 are added
  # immediately before their own seed/build, after the donor has been built.
  create_worktree "$i" post-fetch
  [ -d "$WT" ] || fail_arm "missing linked worktree $WT"
  check_capacity "build wt-$i"

  seed_mode="cold"
  if [ "$ferun_arm" -eq 1 ] && [ "$i" -gt 0 ]; then
    if [ "$ARM" = "ferun-members" ]; then
      seed_mode="seeded-members-optin-expected"
    else
      seed_mode="seeded-cold-expected"
    fi
    # The seed already ran inside the just-in-time Git add.  Refuse any
    # missing/invalid evidence; the hook is best-effort only in Git terms, not
    # in this benchmark's proof.
    [ -f "$REPORT_DIR/seed/seed-$i.json" ] ||
      block "wt-$i has no hook seed record; the installed hook did not prove a seed: path=$REPORT_DIR/seed/seed-$i.json"
    [ -f "$REPORT_DIR/seed/hook-evidence-$i.json" ] ||
      block "wt-$i has no hook evidence record: path=$REPORT_DIR/seed/hook-evidence-$i.json"
    seed_ok="$("$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); print(str(d.get("tag_verified") is True and d.get("exit_code")==0 and d.get("source")=="git-post-checkout-hook" and not d.get("no_op_seed")).lower())' "$REPORT_DIR/seed/seed-$i.json")"
    [ "$seed_ok" = "true" ] ||
      block "hook seed in wt-$i is not a verified non-empty whole-target clone; seed=$REPORT_DIR/seed/seed-$i.json evidence=$REPORT_DIR/seed/hook-evidence-$i.json"
    if [ "$ARM" = "ferun-members" ]; then
      seed_admitted="$("$PYTHON" -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("admitted") or 0))' "$REPORT_DIR/seed/seed-$i.json")"
      [ "$seed_admitted" -gt 0 ] ||
        block "ferun-members hook seed wt-$i admitted zero members; structured no-candidate is not a reuse pass: seed=$REPORT_DIR/seed/seed-$i.json"
    fi
    emit seed "index=$i" "destination=$WT" "donor=$GIT_ROOT/wt-0" \
      "source=git-post-checkout-hook" "worktree_delta_kib=${WORKTREE_ADD_KIB[$i]:-unset}" \
      "seed_delta_kib=${WORKTREE_SEED_KIB[$i]:-unset}"
  fi

  run_metadata "$WT" "$i"
  manifest_this_build=0
  manifest_before_ok=0
  manifest_after_ok=0
  if manifest_enabled "$i"; then
    manifest_this_build=1
    if manifest_snapshot "$i" before "$WT"; then manifest_before_ok=1; fi
  fi
  used_before="$(df_used_stable "$MOUNT" "build-$i-$ARM-before" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  df_before="$(df -kP "$MOUNT")"
  printf '%s\n' "$df_before" > "$REPORT_DIR/df/build-$i-before.txt"
  emit build_start "index=$i" "worktree=$WT" "used_kib=$used_before" "seed_mode=$seed_mode"
  start_ms="$(now_ms)"
  set +e
  ( cd "$WT" && "${measured_env[@]}" "$MEASURED_CARGO" \
      build -p leptos --locked --message-format=json -v ) \
    > "$RAW_DIR/logs/build-$i.jsonl" 2> "$RAW_DIR/logs/build-$i.log"
  build_rc=$?
  set -e
  end_ms="$(now_ms)"
  elapsed_ms=$((end_ms - start_ms))
  record_rustc_commands "$i" "$WT" "$build_rc" \
    "$REPORT_DIR/builds/package-index-$i.json"
  if [ "$manifest_this_build" -eq 1 ]; then
    if manifest_snapshot "$i" after "$WT"; then manifest_after_ok=1; fi
    if [ "$manifest_before_ok" -eq 1 ] && [ "$manifest_after_ok" -eq 1 ]; then
      manifest_diff "$i" || true
    else
      note "manifest delta skipped for arm=$ARM wt-$i: before_ok=$manifest_before_ok after_ok=$manifest_after_ok"
    fi
  fi
  used_after="$(df_used_stable "$MOUNT" "build-$i-$ARM-after" "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/build-$i-after.txt"
  parse_build_json "$RAW_DIR/logs/build-$i.jsonl" \
    "$REPORT_DIR/builds/build-$i.json" "$i" "$WT" "$build_rc" "$elapsed_ms" \
    "$used_before" "$used_after" "$seed_mode" "$ARM" \
    "$REPORT_DIR/builds/package-index-$i.json" "$METADATA_DELTA_KIB"
  if ! read -r fresh fresh_local fresh_registry fresh_git \
    fresh_unknown fresh_dependency compiled compiled_local compiled_registry \
    compiled_git compiled_unknown artifacts mapped_distinct unmapped_count \
    <<< "$("$PYTHON" - "$REPORT_DIR/builds/build-$i.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
metadata = record.get("metadata") or {}
keys = [
    "fresh", "fresh_local", "fresh_registry", "fresh_git",
    "fresh_unknown", "fresh_dependency", "compiled", "compiled_local",
    "compiled_registry", "compiled_git", "compiled_unknown",
    "compiler_artifacts",
]
values = [record.get(key, 0) for key in keys]
values.append(metadata.get("mapped_distinct_package_ids", 0))
values.append(metadata.get("unmapped_distinct_package_ids", 0))
print(" ".join(str(value) for value in values))
PY
)"; then
    fail_arm "could not read build record wt-$i; refusing to guess source-kind counts: path=$REPORT_DIR/builds/build-$i.json"
  fi
  log "build wt-$i rc=$build_rc elapsed=${elapsed_ms}ms used=$used_before->$used_after KiB fresh=$fresh local/registry/git/unknown=$fresh_local/$fresh_registry/$fresh_git/$fresh_unknown compiled=$compiled local/registry/git/unknown=$compiled_local/$compiled_registry/$compiled_git/$compiled_unknown artifacts=$artifacts"
  tail -n 20 "$RAW_DIR/logs/build-$i.log" || true
  emit build_done "index=$i" "exit_code=$build_rc" "elapsed_ms=$elapsed_ms" \
    "used_kib_before=$used_before" "used_kib_after=$used_after" \
    "fresh=$fresh" "fresh_local=$fresh_local" \
    "fresh_registry=$fresh_registry" "fresh_git=$fresh_git" \
    "fresh_unknown=$fresh_unknown" "fresh_dependency=$fresh_dependency" \
    "compiled=$compiled" "mapped_distinct=$mapped_distinct" \
    "unmapped_count=$unmapped_count"
  if [ "$build_rc" -ne 0 ]; then
    tail -n 160 "$RAW_DIR/logs/build-$i.log" || true
    fail_arm "cargo build wt-$i failed (exit $build_rc); log=$RAW_DIR/logs/build-$i.log"
  fi
  if [ "$RUSTC_COMPILER_COUNT" -eq 0 ]; then
    all_fresh="$("$PYTHON" -c 'import json,sys; b=json.load(open(sys.argv[1])); print(str(b.get("compiled") == 0 and int(b.get("fresh") or 0) > 0 and int(b.get("compiler_artifacts") or 0) > 0).lower())' "$REPORT_DIR/builds/build-$i.json" 2>/dev/null || echo false)"
    [ "$all_fresh" = "true" ] ||
      fail_arm "wt-$i emitted zero actual --crate-name compiler commands but the build JSON is not verified all-fresh (compiled/fresh/artifacts); the compiler invocation is unproven; evidence=$REPORT_DIR/builds/build-$i.json"
    note "wt-$i: no actual compiler command because the build JSON verified all-fresh (fresh=${fresh}, compiled=${compiled}); allowed only for that parsed state."
  fi
  [ "$RUSTC_UNRECOGNIZED_COUNT" -eq 0 ] ||
    fail_arm "wt-$i emitted $RUSTC_UNRECOGNIZED_COUNT unrecognized compiler program(s) after --crate-name selection; evidence=$REPORT_DIR/builds/rustc-$i.json"
  [ "$RUSTC_PROGRAM_OK" = "true" ] 2>/dev/null ||
    fail_arm "wt-$i selected compiler command is not the absolute stock rustc ($STOCK_RUSTC); evidence=$REPORT_DIR/builds/rustc-$i.json"
  if [ "$INCREMENTAL_MODE" = "on" ]; then
    [ "$RUSTC_LOCAL_CLASSIFICATION_OK" = "true" ] ||
      fail_arm "wt-$i could not classify local units from the locked offline package index; incremental scope is unproven; evidence=$REPORT_DIR/builds/rustc-$i.json"
    if [ "$RUSTC_LOCAL_COUNT" -gt 0 ]; then
      # Prove the `on` input reached local rustc argv.  Partial per-unit
      # coverage is reported with its exact counts (Cargo can legitimately
      # withhold incremental from some unit kinds); only zero coverage means
      # the mode did not take effect.
      [ "$RUSTC_LOCAL_INCREMENTAL_COUNT" -gt 0 ] ||
        fail_arm "wt-$i incremental on: 0/$RUSTC_LOCAL_COUNT local rustc commands carried -C incremental; CARGO_INCREMENTAL=1 did not reach local units"
      if [ "$RUSTC_LOCAL_INCREMENTAL_COUNT" -ne "$RUSTC_LOCAL_COUNT" ]; then
        note "wt-$i incremental on: actual local coverage $RUSTC_LOCAL_INCREMENTAL_COUNT/$RUSTC_LOCAL_COUNT rustc commands; the remainder is reported, not treated as a different unit."
      fi
    else
      note "wt-$i incremental on: no local compiler command (verified all-fresh path); effective local coverage is not measurable for this build."
    fi
    if [ "$RUSTC_NONLOCAL_INCREMENTAL_COUNT" -gt 0 ]; then
      note "wt-$i incremental on: $RUSTC_NONLOCAL_INCREMENTAL_COUNT nonlocal (registry/git/unknown) rustc command(s) carried -C incremental as observed evidence; local coverage remains the required scope."
    fi
  else
    [ "$RUSTC_INCREMENTAL_COUNT" -eq 0 ] ||
      fail_arm "wt-$i actual rustc commands contain $RUSTC_INCREMENTAL_COUNT -C incremental flag(s); mode ci requires CARGO_INCREMENTAL unset and no harness flag"
  fi
  if [ "$ARM" != "fork" ]; then
    [ "$RUSTC_Z_COUNT" -eq 0 ] ||
      fail_arm "measured rustc command in wt-$i contains $RUSTC_Z_COUNT -Z flag(s) for arm $ARM"
  else
    [ "$RUSTC_DISALLOWED_Z_COUNT" -eq 0 ] ||
      fail_arm "fork rustc command in wt-$i contains disallowed -Z flag(s): $RUSTC_DISALLOWED_Z_COUNT (only -Zremap-cwd-prefix=. and -Zallow-features= are allowed)"
  fi
  if [ "$artifacts" -eq 0 ]; then
    fail_arm "cargo build wt-$i emitted no compiler-artifact messages; an empty stream is not a pass"
  fi
  if [ "$mapped_distinct" -eq 0 ]; then
    fail_arm "cargo metadata mapped no compiler-artifact package ids in wt-$i; exact source classification is unavailable"
  fi
  if [ "$unmapped_count" -gt 0 ]; then
    note "wt-$i: $unmapped_count distinct compiler-artifact package ids were absent from locked offline cargo metadata and are reported as unknown (never as dependency or zero)."
  fi
  case "$ARM" in
    stock)
      [ "$compiled_local" -gt 0 ] ||
        fail_arm "native stock build wt-$i compiled no local artifact; independent compilation is required; evidence=$REPORT_DIR/builds/build-$i.json"
      [ "$fresh" -eq 0 ] ||
        fail_arm "native stock build wt-$i observed $fresh Fresh artifacts; stock must be fully cold"
      ;;
    fork)
      if [ "$i" -eq 0 ]; then
        [ "$compiled_local" -gt 0 ] ||
          fail_arm "fork first build wt-0 compiled no local artifact; a real build is required; evidence=$REPORT_DIR/builds/build-0.json"
      else
        if [ "$compiled" -eq 0 ]; then
          note "fork wt-$i was all-fresh (fresh=$fresh, local=$fresh_local registry=$fresh_registry git=$fresh_git unknown=$fresh_unknown); this is legitimate only after the first compiling fork build."
        fi
      fi
      ;;
    ferun)
      [ "$compiled_local" -gt 0 ] ||
        fail_arm "cold ferun build wt-$i compiled no local artifact after seed; real local compilation is required; evidence=$REPORT_DIR/builds/build-$i.json"
      if [ "$i" -gt 0 ] && [ "$fresh" -gt 0 ]; then
        note "cold ferun wt-$i observed $fresh fresh artifacts (local=$fresh_local registry=$fresh_registry git=$fresh_git unknown=$fresh_unknown) alongside compiled=$compiled; recorded, not fabricated."
      fi
      ;;
    ferun-members)
      if [ "$i" -eq 0 ]; then
        [ "$compiled_local" -gt 0 ] ||
          fail_arm "ferun-members donor build wt-0 compiled no local artifact; a real build is required; evidence=$REPORT_DIR/builds/build-0.json"
      else
        [ "$fresh_local" -gt 0 ] ||
          fail_arm "ferun-members seeded build wt-$i produced no local Cargo Fresh artifact; planned member admission did not manifest; evidence=$REPORT_DIR/builds/build-$i.json"
      fi
      ;;
  esac

  # Ferun maintenance runs immediately after every build, including the wt-0
  # donor used for seeding.  Nothing is deferred and no extra cleanup runs;
  # stock/fork keep their factory-native target behavior untouched.
  if [ "$ferun_arm" -eq 1 ]; then
    # Evidence-only inspection immediately before the scheduler kickstart.
    # It reads the actual build target with lstat (no symlink follow), writes
    # only outside the measured image, and never changes GC policy or fails an
    # arm merely because the product GC later reports zero deletions.
    loose_diagnostic_path="$REPORT_DIR/builds/loose-diagnostic-$i.json"
    loose_diagnostic_rc=0
    loose_diagnostic_reason=""
    if [ "$PREFLIGHT" = "1" ] && [ "$(preflight_remaining_seconds)" -lt 20 ]; then
      loose_diagnostic_reason="preflight deadline reserve reached before read-only diagnostic"
    else
      loose_object_diagnostic "$WT/target" "$WT" "$i" \
        "$REPORT_DIR/builds/package-index-$i.json" \
        "$RAW_DIR/logs/build-$i.jsonl" "$loose_diagnostic_path" \
        > "$RAW_DIR/logs/loose-diagnostic-$i.stdout.json" \
        2> "$RAW_DIR/logs/loose-diagnostic-$i.log" || loose_diagnostic_rc=$?
      if [ "$PREFLIGHT" = "1" ] && [ "$loose_diagnostic_rc" -eq 124 ]; then
        loose_diagnostic_reason="read-only diagnostic exceeded its preflight deadline"
      fi
    fi
    if [ -n "$loose_diagnostic_reason" ]; then
      "$PYTHON" - "$loose_diagnostic_path" "$i" "$WT" "$ARM" "$loose_diagnostic_reason" <<'PY'
import json, sys, time
out, index, worktree, arm, reason = sys.argv[1:]
payload = {
    "schema": "ferun.scenario-one.loose-diagnostic/v1",
    "unavailable": True,
    "diagnostic_unavailable": True,
    "unavailable_reason": reason,
    "diagnostic_only": True,
    "not_used_as_df": True,
    "logical_only": True,
    "physical_reclaim_measured": False,
    "before_kickstart": True,
    "phase": "post-build-pre-kickstart",
    "index": int(index),
    "worktree": worktree,
    "arm": arm,
    "candidate_count": None,
    "local_candidate_count": None,
    "nlink_histogram": {},
    "incremental_same_inode_match_count": None,
    "resolved_reason_count": None,
    "unresolved_count": None,
    "unresolved_reasons": {},
    "categories_logical": {},
    "zero_candidates": None,
    "zero_reason": None,
    "generated_unix_ms": int(time.time() * 1000),
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
      loose_diagnostic_rc=0
      note "wt-$i loose-object diagnostic unavailable: $loose_diagnostic_reason; recorded separately"
    fi
    if [ "$loose_diagnostic_rc" -eq 0 ]; then
      if ! "$PYTHON" - "$REPORT_DIR/builds/build-$i.json" \
        "$loose_diagnostic_path" <<'PY'
import json, sys
build_path, diagnostic_path = sys.argv[1:3]
record = json.load(open(build_path, encoding="utf-8"))
diagnostic = json.load(open(diagnostic_path, encoding="utf-8"))
summary = {
    "path": diagnostic_path,
    "schema": diagnostic.get("schema"),
    "candidate_count": diagnostic.get("candidate_count"),
    "local_candidate_count": diagnostic.get("local_candidate_count"),
    "nlink_histogram": diagnostic.get("nlink_histogram"),
    "nlink_histogram_by_unit": diagnostic.get("nlink_histogram_by_unit"),
    "nlink_histogram_unverified_or_nonlocal": diagnostic.get(
        "nlink_histogram_unverified_or_nonlocal"
    ),
    "nlink_histogram_scope": diagnostic.get("nlink_histogram_scope"),
    "incremental_same_inode_match_count": diagnostic.get(
        "incremental_same_inode_match_count"
    ),
    "incremental_same_inode_basis": diagnostic.get(
        "incremental_same_inode_basis"
    ),
    "unresolved_single_link_count": diagnostic.get(
        "unresolved_single_link_count"
    ),
    "resolved_reason_count": diagnostic.get("resolved_reason_count"),
    "unresolved_count": diagnostic.get("unresolved_count"),
    "unresolved_reasons": diagnostic.get("unresolved_reasons"),
    "zero_candidates": diagnostic.get("zero_candidates"),
    "zero_reason": diagnostic.get("zero_reason"),
    "legacy_deps_loose_object_count": diagnostic.get(
        "legacy_deps_loose_object_count"
    ),
    "legacy_deps_nlink_histogram": diagnostic.get(
        "legacy_deps_nlink_histogram"
    ),
    "legacy_deps_incremental_same_inode_match_count": diagnostic.get(
        "legacy_deps_incremental_same_inode_match_count"
    ),
    "logical_only": diagnostic.get("logical_only"),
    "physical_reclaim_measured": diagnostic.get("physical_reclaim_measured"),
    "used_as_final_df": diagnostic.get("used_as_final_df"),
    "before_kickstart": diagnostic.get("before_kickstart"),
    "walk_error_count": diagnostic.get("walk_error_count"),
    "symlink_skip_count": diagnostic.get("symlink_skip_count"),
    "diagnostic_error": diagnostic.get("diagnostic_error"),
    "diagnostic_unavailable": bool(diagnostic.get("diagnostic_unavailable")),
    "unavailable_reason": diagnostic.get("unavailable_reason"),
    "archive_member_index_cache_hits": diagnostic.get(
        "archive_member_index_cache_hits"
    ),
    "archive_member_index_cache_basis": diagnostic.get(
        "archive_member_index_cache_basis"
    ),
}
record["loose_object_diagnostic"] = summary
record["loose_object_diagnostic_path"] = diagnostic_path
record["loose_object_nlink_histogram"] = diagnostic.get("nlink_histogram")
record["loose_object_zero_reason"] = diagnostic.get("zero_reason")
record["loose_object_unresolved_count"] = diagnostic.get("unresolved_count")
record["loose_object_diagnostic_note"] = (
    "logical lstat only; scan runs after the build df and before the "
    "launchd kickstart; no measured-volume writes and never used as df"
)
with open(build_path, "w", encoding="utf-8") as stream:
    json.dump(record, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
      then
        :
      else
        loose_diagnostic_path=""
        note "wt-$i loose-object diagnostic merge failed; raw diagnostic retained and no failure introduced"
      fi
    else
      loose_diagnostic_path=""
      note "wt-$i loose-object diagnostic did not produce evidence; raw log retained and no failure introduced"
    fi
    run_maintenance "$WT/target" "$BASE/maintenance/audit-$i.json" "$WT" "$i" \
      "$loose_diagnostic_path"
    # Re-run the same inert scanner after the installed launchctl kickstart.
    # The decisions join survivors to this exact worktree/unit, Cargo Fresh or
    # rebuilt state, and member-seed admission only when that evidence exists.
    post_loose_diagnostic_path="$REPORT_DIR/builds/loose-diagnostic-$i-post.json"
    post_loose_rc=0
    loose_object_diagnostic "$WT/target" "$WT" "$i" \
      "$REPORT_DIR/builds/package-index-$i.json" \
      "$RAW_DIR/logs/build-$i.jsonl" "$post_loose_diagnostic_path" \
      "post-kickstart" "$loose_diagnostic_path" \
      "$BASE/maintenance/audit-$i.json" "$REPORT_DIR/seed/seed-$i.json" \
      > "$RAW_DIR/logs/loose-diagnostic-$i-post.stdout.json" \
      2> "$RAW_DIR/logs/loose-diagnostic-$i-post.log" || post_loose_rc=$?
    if [ "$post_loose_rc" -ne 0 ] && [ ! -f "$post_loose_diagnostic_path" ]; then
      "$PYTHON" - "$post_loose_diagnostic_path" "$i" "$WT" "$ARM" \
        "post-kickstart diagnostic exited $post_loose_rc" <<'PY'
import json, sys, time
out, index, worktree, arm, reason = sys.argv[1:]
payload = {
    "schema": "ferun.scenario-one.loose-diagnostic/v1",
    "unavailable": True,
    "diagnostic_unavailable": True,
    "unavailable_reason": reason,
    "diagnostic_only": True,
    "not_used_as_df": True,
    "logical_only": True,
    "physical_reclaim_measured": False,
    "before_kickstart": False,
    "after_kickstart": True,
    "phase": "post-launchctl-kickstart",
    "index": int(index),
    "worktree": worktree,
    "arm": arm,
    "candidate_count": None,
    "loose_object_decisions": [],
    "decision_count": 0,
    "unresolved_decision_count": 1,
    "unresolved_reasons": {"post_kickstart_evidence_unavailable": 1},
    "generated_unix_ms": int(time.time() * 1000),
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    fi
    record_post_kickstart_decisions "$i" "$WT" "$post_loose_diagnostic_path"
    if [ "$post_loose_rc" -ne 0 ]; then
      note "wt-$i post-kickstart loose diagnostic exited $post_loose_rc; explicit unresolved GC issue retained, no removal claim"
    fi
  fi
done

if [ "$ferun_arm" -eq 1 ]; then
  note "per-build Ferun maintenance completed immediately after wt-0..wt-$((WORKTREES - 1)); no donor GC was deferred and no extra cleanup was run."
  note "both Ferun cells (ferun, ferun-members) use the single public B commit $FERUN_B_COMMIT, which descends A $FERUN_A_COMMIT; B adds the installer, post-checkout hook and maintenance CLI, not a GC/reuse change."
fi

# All five worktrees exist now (JIT adds are complete); record their immutable
# common HEAD and the bare-repository count once.
WORKTREE_COUNT="$(git --git-dir="$GIT_DIR" worktree list --porcelain | grep -c '^worktree ' || true)"
[ "$WORKTREE_COUNT" = "$((WORKTREES + 1))" ] ||
  fail_arm "expected $WORKTREES linked worktrees plus the bare repository, found $WORKTREE_COUNT entries"
"$PYTHON" - "$REPORT_DIR/worktrees.json" "$GIT_ROOT" "$LEPTOS_URL" "$LEPTOS_TAG" \
  "$LEPTOS_COMMIT" "$GIT_DIR" "$WORKTREES" <<'PY'
import json, subprocess, sys
out, root, url, tag, commit, git_dir, count = sys.argv[1:8]
trees = []
for index in range(int(count)):
    path = f"{root}/wt-{index}"
    head = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=False).stdout.strip()
    trees.append({"index": index, "path": path, "head": head,
                  "same_commit": head == commit})
payload = {
    "schema": "ferun.scenario-one.worktrees/v1",
    "repo": url,
    "tag": tag,
    "commit": commit,
    "git_dir": git_dir,
    "count": int(count),
    "worktrees": trees,
    "all_same_commit": all(item["same_commit"] for item in trees),
    "materialization": "jit-worktree-add-before-each-seed-or-build",
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
if not payload["all_same_commit"]:
    raise SystemExit("worktree HEAD mismatch")
PY

# Record the fork's hard-coded shared target directory if this arm exercised it.
if [ -d "$MEASURED_CARGO_HOME/targets" ]; then
  du -sk "$MEASURED_CARGO_HOME/targets" > "$REPORT_DIR/df/cargo-targets-shared.txt" 2>&1 || true
  note "fork shared target directory present on the measured image: $MEASURED_CARGO_HOME/targets"
fi

df -kP "$MOUNT" > "$REPORT_DIR/df/final.txt"
FINAL_USED_KIB="$(df_used_stable "$MOUNT" final "$MEASUREMENT_DEVICE" "$MEASUREMENT_ST_DEV")"
BASELINE_TO_FINAL_GROWTH_KIB=$((FINAL_USED_KIB - BASELINE_USED_KIB))
POST_FETCH_TO_FINAL_GROWTH_KIB=$((FINAL_USED_KIB - POST_FETCH_USED_KIB))
emit final_df "used_kib=$FINAL_USED_KIB" "mount=$MOUNT" \
  "baseline_to_final_growth_kib=$BASELINE_TO_FINAL_GROWTH_KIB" \
  "post_fetch_to_final_growth_kib=$POST_FETCH_TO_FINAL_GROWTH_KIB"
log "final measured df used KiB: $FINAL_USED_KIB"
log "baseline pre-install/fetch -> final growth KiB: $BASELINE_TO_FINAL_GROWTH_KIB"
log "post-fetch -> final growth KiB ($WORKTREES builds only): $POST_FETCH_TO_FINAL_GROWTH_KIB"
record_final_output_identity
write_measured_state

# Dedicated fixture APFS volume used by the exact hosted regressions in both
# preflight and formal runs.  It is created after the measured final df so it
# cannot enter the build-only headline; the measured mount is checked before
# and after fixture execution.
preflight_fixture_volume() {
  [ -z "$FIXTURE_BINDING" ] || fail_arm "refusing to remount or replace a bound fixture volume"
  local host_free
  host_free="$(free_mib "$REAL_HOME")"
  if [ "$host_free" -lt "$MIN_FIXTURE_HOST_FREE_MIB" ]; then
    fail_arm "host free ${host_free} MiB < ${MIN_FIXTURE_HOST_FREE_MIB} MiB for the preflight fixture APFS volume"
  fi
  create_apfs_volume fixture "$FIXTURE_IMAGE_SIZE" FerunScenarioPreflightFixture
  FIXTURE_MOUNT="$VOLUME_MOUNT"
  FIXTURE_VOLUME_ARGS=("${VOLUME_ARGS[@]}")
  FIXTURE_BINDING="$VOLUME_BINDING"
  FIXTURE_ST_DEV="$ACCOUNTING_EXPECTED_ST_DEV"
  local measured_st fixture_st home_st
  measured_st="$MEASUREMENT_ST_DEV"
  fixture_st="$FIXTURE_ST_DEV"
  home_st="$(stat -f '%d' "$REAL_HOME")"
  [ -n "$measured_st" ] && [ -n "$fixture_st" ] &&
    [ "$measured_st" != "$fixture_st" ] &&
    [ "$measured_st" != "$home_st" ] && [ "$fixture_st" != "$home_st" ] ||
    fail_arm "measurement/fixture/system st_dev identities are not separate: measured=$measured_st fixture=$fixture_st system=$home_st"
  # Explicit measurement arguments remain authoritative; restore the default
  # accounting identity so no later implicit df sample can silently target the
  # fixture volume.
  ACCOUNTING_EXPECTED_DEVICE="$MEASUREMENT_DEVICE"
  ACCOUNTING_EXPECTED_ST_DEV="$MEASUREMENT_ST_DEV"
}

# Hosted loose-object GC regression from the checked-out B commit. Runs on the
# same dedicated fixture APFS volume as hosted_seed_env, after the benchmark
# final df, with the same absolute stock Cargo and isolated environment,
# inheriting GITHUB_ACTIONS from the caller. The exact command is
# `cargo test --locked --test hosted_gc_loose -- --ignored --exact
# ordinary_cli_gc_apply_prunes_embedded_loose_object --nocapture`; that case
# contains the separate deleted-.o LLDB probe and full call-stack regression.
# Evidence failure sets the arm failed; reports are retained by the EXIT trap.
run_hosted_gc_loose_fixture() {
  local FIXTURE_GC_LOOSE_STATUS="not_run"
  local FIXTURE_GC_LOOSE_REASON=""
  local FIXTURE_GC_LOOSE_RC=""
  local FIXTURE_GC_LOOSE_ELAPSED_MS=""
  local FIXTURE_GC_LOOSE_PASSED="0"
  local FIXTURE_GC_LOOSE_FAILED="0"
  local FIXTURE_GC_LOOSE_IGNORED="0"
  local FIXTURE_GC_LOOSE_EVIDENCE_COUNT="0"
  local FIXTURE_GC_LOOSE_DELETED_TOTAL="0"
  local FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL="0"
  local FIXTURE_GC_LOOSE_POSITIVE_EVIDENCE="false"
  local FIXTURE_GC_LOOSE_EXACT_CASE_OK="false"
  local FIXTURE_GC_LOOSE_TEST_PATH="$A_SRC/tests/${HOSTED_GC_LOOSE_TEST}.rs"
  if [ ! -f "$FIXTURE_GC_LOOSE_TEST_PATH" ]; then
    FIXTURE_GC_LOOSE_REASON="tests/${HOSTED_GC_LOOSE_TEST}.rs is absent from the checked-out B commit $(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true); hosted regression not run"
  elif [ -z "$FIXTURE_MOUNT" ] || ! mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
    FIXTURE_GC_LOOSE_REASON="fixture APFS mount unavailable for the hosted loose-object GC regression"
  else
    FIXTURE_GC_LOOSE_HOME="$FIXTURE_MOUNT/gc-loose-home"
    FIXTURE_GC_LOOSE_CARGO_HOME="$REAL_HOME/.cargo"
    FIXTURE_GC_LOOSE_TARGET="${SCENARIO_FIXTURE_TARGET_DIR:-$HOST_BUILD/fixture-test-target}/$HOSTED_GC_LOOSE_TEST"
    FIXTURE_GC_LOOSE_TMP="$FIXTURE_GC_LOOSE_HOME/tmp"
    fixture_paths_guard_begin "gc-loose-$ARM" \
      "$FIXTURE_GC_LOOSE_HOME" "$FIXTURE_GC_LOOSE_TMP" "$FIXTURE_GC_LOOSE_CARGO_HOME" \
      "$FIXTURE_GC_LOOSE_TARGET" "$FIXTURE_GC_LOOSE_TARGET"
    FIXTURE_GC_LOOSE_START_MS="$(now_ms)"
    set +e
    (
      enter_measured_env
      export FERUN_HOSTED_TEST_VOLUME="$FIXTURE_MOUNT"
      export FERUN_TEST_CARGO="$STOCK_CARGO"
      export HOME="$FIXTURE_GC_LOOSE_HOME"
      export CARGO_HOME="$FIXTURE_GC_LOOSE_CARGO_HOME"
      export TMPDIR="$FIXTURE_GC_LOOSE_TMP" TMP="$FIXTURE_GC_LOOSE_TMP"
      export TEMP="$FIXTURE_GC_LOOSE_TMP"
      export CARGO_TARGET_DIR="$FIXTURE_GC_LOOSE_TARGET"
      run_hosted_test_process "$HOSTED_GC_LOOSE_TEST" \
        --ignored --exact "$HOSTED_GC_LOOSE_CASE" --nocapture
    ) > "$REPORT_DIR/fixture-gc-loose.stdout.log" 2> "$REPORT_DIR/fixture-gc-loose.stderr.log"
    FIXTURE_GC_LOOSE_RC=$?
    set -e
    fixture_paths_guard_end
    FIXTURE_GC_LOOSE_END_MS="$(now_ms)"
    FIXTURE_GC_LOOSE_ELAPSED_MS=$((FIXTURE_GC_LOOSE_END_MS - FIXTURE_GC_LOOSE_START_MS))
    FIXTURE_GC_LOOSE_SUMMARY="$(run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture-gc-loose.stdout.log" \
      "$REPORT_DIR/fixture-gc-loose.stderr.log" "$HOSTED_GC_LOOSE_EVIDENCE_MARKER" \
      "$HOSTED_GC_LOOSE_CASE" <<'PY'
import re, sys
raw = ""
for path in sys.argv[1:3]:
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except Exception:
        pass
marker = sys.argv[3] if len(sys.argv) > 3 else ""
case = sys.argv[4] if len(sys.argv) > 4 else ""
summary = None
for match in re.finditer(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed(?:; (\d+) ignored)?",
    raw, re.MULTILINE,
):
    summary = {
        "result": match.group(1).lower(),
        "passed": int(match.group(2)),
        "failed": int(match.group(3)),
        "ignored": int(match.group(4)) if match.group(4) else 0,
    }
case_statuses = {}
for match in re.finditer(
    r"^test (\S+) \.\.\. (ok|FAILED|ignored)\s*$", raw, re.MULTILINE
):
    case_statuses[match.group(1)] = match.group(2)
exact_case_ok = bool(case) and case_statuses.get(case) == "ok"
evidence = [
    (int(match.group(1)), int(match.group(2)))
    for match in re.finditer(
        r"^\s*" + re.escape(marker) + r" deleted=(\d+) audit_rows=(\d+)\s*$",
        raw, re.MULTILINE,
    )
] if marker else []
positive = any(deleted > 0 and rows > 0 for deleted, rows in evidence)
if summary is None:
    print("none 0 0 0 0 0 0 false false")
else:
    print(f"{summary['result']} {summary['passed']} {summary['failed']} "
          f"{summary['ignored']} {len(evidence)} {sum(d for d, _ in evidence)} "
          f"{sum(r for _, r in evidence)} {str(positive).lower()} "
          f"{str(exact_case_ok).lower()}")
PY
    )"
    read -r FIXTURE_GC_LOOSE_RESULT_WORD FIXTURE_GC_LOOSE_PASSED \
      FIXTURE_GC_LOOSE_FAILED FIXTURE_GC_LOOSE_IGNORED \
      FIXTURE_GC_LOOSE_EVIDENCE_COUNT FIXTURE_GC_LOOSE_DELETED_TOTAL \
      FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL FIXTURE_GC_LOOSE_POSITIVE_EVIDENCE \
      FIXTURE_GC_LOOSE_EXACT_CASE_OK \
      <<< "$FIXTURE_GC_LOOSE_SUMMARY"
    if [ "$FIXTURE_GC_LOOSE_RC" -eq 0 ] \
        && [ "$FIXTURE_GC_LOOSE_RESULT_WORD" = "ok" ] \
        && [ "$FIXTURE_GC_LOOSE_PASSED" -eq 1 ] 2>/dev/null \
        && [ "$FIXTURE_GC_LOOSE_FAILED" -eq 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_LOOSE_IGNORED" -eq 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_LOOSE_POSITIVE_EVIDENCE" = "true" ] \
        && [ "$FIXTURE_GC_LOOSE_EXACT_CASE_OK" = "true" ] \
        && [ "$FIXTURE_GC_LOOSE_DELETED_TOTAL" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL" -gt 0 ] 2>/dev/null; then
      FIXTURE_GC_LOOSE_STATUS="passed"
      note "${HOSTED_GC_LOOSE_TEST} hosted regression passed in ${FIXTURE_GC_LOOSE_ELAPSED_MS} ms (passed=${FIXTURE_GC_LOOSE_PASSED}, failed=${FIXTURE_GC_LOOSE_FAILED}, ignored=${FIXTURE_GC_LOOSE_IGNORED}, loose markers=${FIXTURE_GC_LOOSE_EVIDENCE_COUNT}, deleted=${FIXTURE_GC_LOOSE_DELETED_TOTAL}, audit_rows=${FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL}); supported loose-object proof recorded."
    elif [ "$FIXTURE_GC_LOOSE_RC" -ne 0 ]; then
      FIXTURE_GC_LOOSE_STATUS="failed"
      FIXTURE_GC_LOOSE_REASON="${HOSTED_GC_LOOSE_TEST} exited ${FIXTURE_GC_LOOSE_RC}; proof unsupported, raw output retained"
      note "${HOSTED_GC_LOOSE_TEST} hosted regression failed with exit ${FIXTURE_GC_LOOSE_RC}; raw stdout/stderr retained, no proof claimed."
    elif [ "$FIXTURE_GC_LOOSE_RESULT_WORD" != "ok" ] \
        || [ "$FIXTURE_GC_LOOSE_PASSED" -le 0 ] 2>/dev/null; then
      FIXTURE_GC_LOOSE_STATUS="not_run"
      FIXTURE_GC_LOOSE_REASON="${HOSTED_GC_LOOSE_TEST} cargo exited 0 but no successful test case ran (result=${FIXTURE_GC_LOOSE_RESULT_WORD}, passed=${FIXTURE_GC_LOOSE_PASSED}); proof unsupported"
      note "${HOSTED_GC_LOOSE_TEST} did not run a successful test case (including an environment skip); raw output retained, no proof claimed."
    else
      FIXTURE_GC_LOOSE_STATUS="not_run"
      FIXTURE_GC_LOOSE_REASON="${HOSTED_GC_LOOSE_TEST} passed ${FIXTURE_GC_LOOSE_PASSED} test(s) but emitted no positive ${HOSTED_GC_LOOSE_EVIDENCE_MARKER} deleted=N audit_rows=M assertion (markers=${FIXTURE_GC_LOOSE_EVIDENCE_COUNT}, deleted=${FIXTURE_GC_LOOSE_DELETED_TOTAL}, audit_rows=${FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL}); report-only output is not mutation evidence"
      note "${HOSTED_GC_LOOSE_TEST} produced no positive loose-object evidence; raw output retained, no proof claimed."
    fi
  fi

  run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture-gc-loose.json" "$FIXTURE_GC_LOOSE_STATUS" \
  "$FIXTURE_GC_LOOSE_REASON" "$FIXTURE_GC_LOOSE_RC" "$FIXTURE_GC_LOOSE_ELAPSED_MS" \
  "$HOSTED_GC_LOOSE_TEST" "$FIXTURE_GC_LOOSE_PASSED" "$FIXTURE_GC_LOOSE_FAILED" \
  "$FIXTURE_GC_LOOSE_IGNORED" "$FIXTURE_GC_LOOSE_EVIDENCE_COUNT" \
  "$FIXTURE_GC_LOOSE_DELETED_TOTAL" "$FIXTURE_GC_LOOSE_AUDIT_ROWS_TOTAL" \
  "$HOSTED_GC_LOOSE_EVIDENCE_MARKER" "$FIXTURE_GC_LOOSE_POSITIVE_EVIDENCE" \
  "$HOSTED_GC_LOOSE_CASE" "$FIXTURE_GC_LOOSE_EXACT_CASE_OK" \
  "$A_SRC" <<'PY'
import json, os, sys
(out, status, reason, rc, elapsed, test_name, passed, failed, ignored,
 evidence_count, deleted_total, audit_rows_total, evidence_marker,
 positive_evidence, test_case, exact_case_ok, a_src) = sys.argv[1:]
positive_evidence = str(positive_evidence).lower() == "true"
exact_case_ok = str(exact_case_ok).lower() == "true"
payload = {
    "schema": "ferun.scenario-one.fixture-gc-loose/v1",
    "status": status,
    "reason": reason or None,
    "proof_supported": (
        status == "passed" and positive_evidence and exact_case_ok
    ),
    "test_name": test_name,
    "test_case": test_case,
    "exact_case_ok": exact_case_ok,
    "exit_code": int(rc) if str(rc).lstrip("-").isdigit() else None,
    "elapsed_ms": int(elapsed) if str(elapsed).isdigit() else None,
    "tests_passed": int(passed) if str(passed).isdigit() else 0,
    "tests_failed": int(failed) if str(failed).isdigit() else 0,
    "tests_ignored": int(ignored) if str(ignored).isdigit() else 0,
    "loose_object_evidence_marker": evidence_marker or None,
    "loose_object_evidence_count": (
        int(evidence_count) if str(evidence_count).isdigit() else 0
    ),
    "loose_object_deleted_total": (
        int(deleted_total) if str(deleted_total).isdigit() else 0
    ),
    "loose_object_audit_rows_total": (
        int(audit_rows_total) if str(audit_rows_total).isdigit() else 0
    ),
    "positive_loose_object_evidence": positive_evidence,
    "command": [
        "cargo", "test", "--locked", "--test", test_name,
        "--", "--ignored", "--exact", test_case, "--nocapture",
    ],
    "environment_reused_from_measured": True,
    "environment_additions": ["FERUN_HOSTED_TEST_VOLUME", "FERUN_TEST_CARGO"],
    "a_source_dir": a_src if a_src else None,
    "stdout_path": os.path.join(os.path.dirname(out), "fixture-gc-loose.stdout.log"),
    "stderr_path": os.path.join(os.path.dirname(out), "fixture-gc-loose.stderr.log"),
    "note": (
        "Hosted loose-object GC regression from the checked-out B commit. "
        "Runs outside the measured volume after the benchmark final df on the "
        "dedicated fixture volume with absolute stock Cargo. Proof is "
        "supported only by the exact ignored ordinary_cli_gc_apply_prunes_"
        "embedded_loose_object case passing and emitting the exact "
        "FERUN_HOSTED_LOOSE_EVIDENCE action=remove-loose-object status=evicted "
        "marker with positive deleted and audit_rows; that case contains the "
        "separate deleted-.o LLDB source-line probe and full call-stack "
        "regression. Otherwise status is failed/not_run and the arm must fail "
        "while reports are retained."
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  if [ "$FIXTURE_GC_LOOSE_STATUS" = "failed" ] || [ "$FIXTURE_GC_LOOSE_STATUS" = "not_run" ]; then
    tail -n 160 "$REPORT_DIR/fixture-gc-loose.stderr.log" || true
    fail_arm "${HOSTED_GC_LOOSE_TEST} fixture ${FIXTURE_GC_LOOSE_STATUS}: ${FIXTURE_GC_LOOSE_REASON}; benchmark evidence retained"
  fi
}

# Hosted maintenance regression from the checked-out B commit.  This is the
# real `tests/hosted_maintenance.rs` case, not a harness-invented marker.  It
# runs outside the measured APFS volume on the shared fixture volume with the
# host CARGO_HOME/target and disposable HOME/TMPDIR, exactly as the other
# Ferun-members fixtures do.  The caller must opt in by observing
# GITHUB_ACTIONS=true; the harness sets it explicitly.  Success requires one
# exact `test <case> ... ok` line, exactly one `1 passed; 0 failed` summary,
# no environment-skip literal, and zero error lines.  The same fixture phase
# then runs the supplied A3 parent-Cargo-target case exactly once with
# `--ignored --exact <case> --nocapture`; it additionally requires the exact
# FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE marker.  Both cases are exact filters,
# so the old one-case gate cannot accidentally include the new ignored test.
run_hosted_maintenance_fixture() {
  local status="not_run"
  local reason=""
  local rc=""
  local elapsed_ms=""
  local result_word="none"
  local passed="0"
  local failed="0"
  local ok_lines="0"
  local summary_lines="0"
  local skip_lines="0"
  local error_lines="0"
  local parent_ok="false"
  local parent_reason=""
  local parent_rc=""
  local parent_elapsed_ms=""
  local parent_result_word="none"
  local parent_passed="0"
  local parent_failed="0"
  local parent_ok_lines="0"
  local parent_summary_lines="0"
  local parent_skip_lines="0"
  local parent_error_lines="0"
  local parent_marker_lines="0"
  local tmp=""
  local test_path="$A_SRC/tests/${HOSTED_MAINTENANCE_TEST}.rs"
  if [ ! -f "$test_path" ]; then
    reason="tests/${HOSTED_MAINTENANCE_TEST}.rs is absent from the checked-out B commit $(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true); hosted maintenance regression not run"
  elif [ -z "$FIXTURE_MOUNT" ] || ! mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
    reason="fixture APFS mount unavailable for the hosted maintenance regression"
  else
    local home="$FIXTURE_MOUNT/hosted-maintenance-home"
    local cargo_home="$REAL_HOME/.cargo"
    local target="${SCENARIO_FIXTURE_TARGET_DIR:-$HOST_BUILD/fixture-test-target}/$HOSTED_MAINTENANCE_TEST"
    local tmp="$home/tmp"
    local stdout="$REPORT_DIR/fixture-maintenance.stdout.log"
    local stderr="$REPORT_DIR/fixture-maintenance.stderr.log"
    local start_ms end_ms summary
    fixture_paths_guard_begin "maintenance-$ARM" "$home" "$tmp" "$cargo_home" "$target" "$target"
    start_ms="$(now_ms)"
    set +e
    (
      enter_measured_env
      export GITHUB_ACTIONS=true
      export FERUN_TEST_CARGO="$STOCK_CARGO"
      export HOME="$home" CARGO_HOME="$cargo_home"
      export TMPDIR="$tmp" TMP="$tmp" TEMP="$tmp"
      export CARGO_TARGET_DIR="$target"
      export FERUN_HOSTED_ARGV_OUT="$REPORT_DIR/fixture-maintenance.argv.json"
      run_hosted_test_process "$HOSTED_MAINTENANCE_TEST" \
        --ignored --exact "$HOSTED_MAINTENANCE_CASE" --nocapture
    ) > "$stdout" 2> "$stderr"
    rc=$?
    set -e
    fixture_paths_guard_check >/dev/null || fail_arm "maintenance fixture write paths changed before A3: before=$FIXTURE_PATH_GUARD_BEFORE after=$FIXTURE_PATH_GUARD_AFTER"
    end_ms="$(now_ms)"
    elapsed_ms=$((end_ms - start_ms))
    summary="$(run_before_preflight_reserve "$PYTHON" - "$stdout" "$stderr" "$HOSTED_MAINTENANCE_CASE" \
      "$HOSTED_MAINTENANCE_SKIP" <<'PY'
import re, sys
stdout_path, stderr_path, case, skip_text = sys.argv[1:5]
raw = ""
for path in (stdout_path, stderr_path):
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except OSError:
        pass
lines = raw.splitlines()
ok_lines = sum(
    1 for line in lines
    if re.fullmatch(r"test " + re.escape(case) + r" \.\.\. ok", line)
)
summaries = [
    {"result": match.group(1).lower(), "passed": int(match.group(2)),
     "failed": int(match.group(3))}
    for match in (
        re.match(
            r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed"
            r"(?:; (\d+) ignored)?",
            line,
        )
        for line in lines
    )
    if match is not None
]
skip_lines = raw.count(skip_text) if skip_text else 0
error_lines = sum(
    1 for line in lines if re.match(r"^\s*error(\[|:)", line)
)
summary = summaries[-1] if summaries else {
    "result": "none", "passed": 0, "failed": 0,
}
print(f"{summary['result']} {summary['passed']} {summary['failed']} "
      f"{ok_lines} {len(summaries)} {skip_lines} {error_lines}")
PY
)"
    read -r result_word passed failed ok_lines summary_lines skip_lines \
      error_lines <<< "$summary"
    if [ "$rc" -ne 0 ]; then
      status="failed"
      reason="${HOSTED_MAINTENANCE_TEST} exited ${rc}; proof unsupported, raw output retained"
      note "${HOSTED_MAINTENANCE_TEST} hosted regression failed with exit ${rc}; raw stdout/stderr retained, no proof claimed."
    elif [ "$result_word" = "ok" ] \
      && [ "$passed" -eq 1 ] 2>/dev/null \
      && [ "$failed" -eq 0 ] 2>/dev/null \
      && [ "$ok_lines" -eq 1 ] 2>/dev/null \
      && [ "$summary_lines" -eq 1 ] 2>/dev/null \
      && [ "$skip_lines" -eq 0 ] 2>/dev/null \
      && [ "$error_lines" -eq 0 ] 2>/dev/null; then
      status="passed"
      note "${HOSTED_MAINTENANCE_TEST} hosted regression passed in ${elapsed_ms} ms (exact ok lines=${ok_lines}, passed=${passed}, failed=${failed}, GITHUB_ACTIONS skip lines=${skip_lines}, error lines=${error_lines}); real typed-outcome proof recorded."
    else
      status="not_run"
      reason="${HOSTED_MAINTENANCE_TEST} did not produce exactly one passing case (result=${result_word}, passed=${passed}, failed=${failed}, ok_lines=${ok_lines}, summaries=${summary_lines}, GITHUB_ACTIONS skip lines=${skip_lines}, error lines=${error_lines}); proof unsupported"
      note "${HOSTED_MAINTENANCE_TEST} did not meet the exact one-case success contract; raw output retained, no proof claimed."
    fi
    # A3: run the exact supplied case once in this same fixture phase, on the
    # same disposable APFS volume and with the same measured environment.  The
    # verified shared artifact must contain the case; a zero-test filter result
    # is not a pass.
    local parent_stdout="$REPORT_DIR/fixture-maintenance-parent-paths.stdout.log"
    local parent_stderr="$REPORT_DIR/fixture-maintenance-parent-paths.stderr.log"
    local parent_rc parent_elapsed_ms parent_result_word="none"
    local parent_passed="0" parent_failed="0" parent_ok_lines="0"
    local parent_summary_lines="0" parent_skip_lines="0" parent_error_lines="0"
    local parent_summary parent_ok=false
    local parent_start_ms parent_end_ms
    parent_start_ms="$(now_ms)"
    set +e
    (
      enter_measured_env
      export GITHUB_ACTIONS=true
      export FERUN_TEST_CARGO="$STOCK_CARGO"
      export HOME="$home" CARGO_HOME="$cargo_home"
      export TMPDIR="$tmp" TMP="$tmp" TEMP="$tmp"
      export CARGO_TARGET_DIR="$target"
      export FERUN_HOSTED_ARGV_OUT="$REPORT_DIR/fixture-maintenance-parent-paths.argv.json"
      run_hosted_test_process "$HOSTED_MAINTENANCE_TEST" \
        --ignored --exact "$HOSTED_MAINTENANCE_PARENT_PATHS_CASE" --nocapture
    ) > "$parent_stdout" 2> "$parent_stderr"
    parent_rc=$?
    set -e
    fixture_paths_guard_end
    parent_end_ms="$(now_ms)"
    parent_elapsed_ms=$((parent_end_ms - parent_start_ms))
    parent_summary="$(run_before_preflight_reserve "$PYTHON" - "$parent_stdout" "$parent_stderr" \
      "$HOSTED_MAINTENANCE_PARENT_PATHS_CASE" "$HOSTED_MAINTENANCE_SKIP" \
      "$HOSTED_MAINTENANCE_ENV_EVIDENCE_MARKER" <<'PY'
import re, sys
stdout_path, stderr_path, case, skip_text, evidence_marker = sys.argv[1:6]
raw = ""
for path in (stdout_path, stderr_path):
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except OSError:
        pass
lines = raw.splitlines()
ok_lines = sum(
    1 for line in lines
    if re.fullmatch(r"test " + re.escape(case) + r" \.\.\. ok", line)
)
marker_lines = sum(
    1 for line in lines if line.strip() == evidence_marker
)
summaries = [
    {"result": match.group(1).lower(), "passed": int(match.group(2)),
     "failed": int(match.group(3))}
    for match in (
        re.match(
            r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed"
            r"(?:; (\d+) ignored)?",
            line,
        )
        for line in lines
    )
    if match is not None
]
skip_lines = raw.count(skip_text) if skip_text else 0
error_lines = sum(
    1 for line in lines if re.match(r"^\s*error(\[|:)", line)
)
summary = summaries[-1] if summaries else {
    "result": "none", "passed": 0, "failed": 0,
}
print(f"{summary['result']} {summary['passed']} {summary['failed']} "
      f"{ok_lines} {len(summaries)} {skip_lines} {error_lines} {marker_lines}")
PY
)"
    read -r parent_result_word parent_passed parent_failed parent_ok_lines \
      parent_summary_lines parent_skip_lines parent_error_lines \
      parent_marker_lines <<< "$parent_summary"
    if [ "$parent_rc" -eq 0 ] \
      && [ "$parent_result_word" = "ok" ] \
      && [ "$parent_passed" -eq 1 ] 2>/dev/null \
      && [ "$parent_failed" -eq 0 ] 2>/dev/null \
      && [ "$parent_ok_lines" -eq 1 ] 2>/dev/null \
      && [ "$parent_marker_lines" -eq 1 ] 2>/dev/null \
      && [ "$parent_summary_lines" -eq 1 ] 2>/dev/null \
      && [ "$parent_skip_lines" -eq 0 ] 2>/dev/null \
      && [ "$parent_error_lines" -eq 0 ] 2>/dev/null; then
      parent_ok=true
      parent_reason=""
      note "${HOSTED_MAINTENANCE_PARENT_PATHS_CASE} passed once in ${parent_elapsed_ms} ms (exact ok lines=1, passed=1, failed=0); A3 proof recorded."
    else
      parent_reason="${HOSTED_MAINTENANCE_PARENT_PATHS_CASE} did not produce exactly one passing case with the exact environment marker (result=${parent_result_word}, passed=${parent_passed}, failed=${parent_failed}, ok_lines=${parent_ok_lines}, summaries=${parent_summary_lines}, skip lines=${parent_skip_lines}, error lines=${parent_error_lines}, marker lines=${parent_marker_lines}); A3 proof unsupported"
      note "${HOSTED_MAINTENANCE_PARENT_PATHS_CASE} did not meet the exact-one-case A3 contract; raw output retained, no proof claimed."
    fi
  fi

  run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture-maintenance.json" "$status" "$reason" \
    "$rc" "$elapsed_ms" "$HOSTED_MAINTENANCE_TEST" "$HOSTED_MAINTENANCE_CASE" \
    "$result_word" "$passed" "$failed" "$ok_lines" "$summary_lines" \
    "$skip_lines" "$error_lines" "$REPORT_DIR/fixture-maintenance.stdout.log" \
    "$REPORT_DIR/fixture-maintenance.stderr.log" "$A_SRC" \
    "$(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true)" "$STOCK_CARGO" \
    "$HOSTED_MAINTENANCE_SKIP" "$parent_ok" "$parent_rc" \
    "$parent_elapsed_ms" "$parent_result_word" "$parent_passed" \
    "$parent_failed" "$parent_ok_lines" "$parent_summary_lines" \
    "$parent_skip_lines" "$parent_error_lines" "$parent_marker_lines" \
    "$REPORT_DIR/fixture-maintenance-parent-paths.stdout.log" \
    "$REPORT_DIR/fixture-maintenance-parent-paths.stderr.log" \
    "$HOSTED_MAINTENANCE_PARENT_PATHS_CASE" \
    "$HOSTED_MAINTENANCE_ENV_EVIDENCE_MARKER" "$parent_reason" \
    "$REPORT_DIR/fixture-maintenance.argv.json" \
    "$REPORT_DIR/fixture-maintenance-parent-paths.argv.json" \
    "$FERUN_BIN" "$A_SRC" "$tmp" "$STOCK_CARGO" "$FERUN_B_COMMIT" <<'PY'
import json, os, sys
(out, status, reason, rc, elapsed, test_name, case, result_word, passed,
 failed, ok_lines, summary_lines, skip_lines, error_lines, stdout_path,
 stderr_path, a_src, a_head, cargo, skip_text, parent_ok, parent_rc,
 parent_elapsed, parent_result, parent_passed, parent_failed,
 parent_ok_lines, parent_summary_lines, parent_skip_lines,
 parent_error_lines, parent_marker_lines, parent_stdout, parent_stderr,
 parent_case, parent_evidence_marker, parent_reason, original_argv_path,
 parent_argv_path, runtime_binary, runtime_source_root,
 runtime_tmpdir, runtime_cargo, runtime_commit) = sys.argv[1:]
def load_argv(path):
    try:
        with open(path, encoding="utf-8") as stream:
            value = json.load(stream)
        return value if isinstance(value, list) and value else None
    except (OSError, ValueError):
        return None
payload = {
    "schema": "ferun.scenario-one.hosted-maintenance/v1",
    "status": status,
    "reason": reason or None,
    "proof_supported": status == "passed",
    "original_proof_supported": status == "passed",
    "a3_proof_supported": parent_ok == "true",
    "all_required_proofs_supported": (
        status == "passed" and parent_ok == "true"
    ),
    "test_name": test_name,
    "test_case": case,
    "actual_argv": load_argv(original_argv_path),
    "actual_argv_path": original_argv_path,
    "parent_paths": {
        "test_case": parent_case,
        "status": (
            "passed" if parent_ok == "true"
            else "failed" if str(parent_rc) != "0"
            else "not_run"
        ),
        "reason": parent_reason or None,
        "proof_supported": parent_ok == "true",
        "independent_of_original": True,
        "actual_argv": load_argv(parent_argv_path),
        "actual_argv_path": parent_argv_path,
        "exit_code": int(parent_rc) if str(parent_rc).lstrip("-").isdigit() else None,
        "elapsed_ms": (
            int(parent_elapsed) if str(parent_elapsed).isdigit() else None
        ),
        "result": parent_result,
        "tests_passed": (
            int(parent_passed) if str(parent_passed).isdigit() else 0
        ),
        "tests_failed": (
            int(parent_failed) if str(parent_failed).isdigit() else 0
        ),
        "exact_ok_lines": (
            int(parent_ok_lines) if str(parent_ok_lines).isdigit() else 0
        ),
        "result_summary_lines": (
            int(parent_summary_lines)
            if str(parent_summary_lines).isdigit() else 0
        ),
        "github_actions_skip_lines": (
            int(parent_skip_lines) if str(parent_skip_lines).isdigit() else 0
        ),
        "error_lines": (
            int(parent_error_lines) if str(parent_error_lines).isdigit() else 0
        ),
        "marker_lines": (
            int(parent_marker_lines) if str(parent_marker_lines).isdigit() else 0
        ),
        "evidence_marker": parent_evidence_marker,
        "runtime_binary": runtime_binary,
        "runtime_binary_exists": os.path.isfile(runtime_binary),
        "runtime_source_root": runtime_source_root,
        "runtime_source_root_exists": os.path.isdir(runtime_source_root),
        "runtime_tmpdir": runtime_tmpdir,
        "runtime_tmpdir_exists": os.path.isdir(runtime_tmpdir),
        "runtime_cargo": runtime_cargo,
        "runtime_cargo_exists": os.path.isfile(runtime_cargo),
        "runtime_commit": runtime_commit,
        "exactly_one_pass": parent_ok == "true",
        "exact_1_pass_plus_marker": (
            parent_ok == "true"
            and str(parent_marker_lines) == "1"
        ),
        "stdout_path": parent_stdout,
        "stderr_path": parent_stderr,
        "stdout_exists": os.path.isfile(parent_stdout),
        "stderr_exists": os.path.isfile(parent_stderr),
        "command": [
            "cargo", "test", "--locked", "--test", test_name,
            "--", "--ignored", "--exact", parent_case, "--nocapture",
        ],
    },
    "result": result_word,
    "exit_code": int(rc) if str(rc).lstrip("-").isdigit() else None,
    "elapsed_ms": int(elapsed) if str(elapsed).isdigit() else None,
    "tests_passed": int(passed) if str(passed).isdigit() else 0,
    "tests_failed": int(failed) if str(failed).isdigit() else 0,
    "exact_ok_lines": int(ok_lines) if str(ok_lines).isdigit() else 0,
    "result_summary_lines": (
        int(summary_lines) if str(summary_lines).isdigit() else 0
    ),
    "github_actions_skip_lines": (
        int(skip_lines) if str(skip_lines).isdigit() else 0
    ),
    "error_lines": int(error_lines) if str(error_lines).isdigit() else 0,
    "github_actions_skip_literal": skip_text,
    "command": [
        "cargo", "test", "--locked", "--test", test_name,
        "--", "--ignored", "--exact", case, "--nocapture",
    ],
    "environment_additions": [
        "GITHUB_ACTIONS", "FERUN_TEST_CARGO",
    ],
    "github_actions": True,
    "a_source_dir": a_src if a_src else None,
    "checked_out_head": a_head or None,
    "toolchain": {"cargo": cargo},
    "stdout_path": stdout_path,
    "stderr_path": stderr_path,
    "stdout_exists": os.path.isfile(stdout_path),
    "stderr_exists": os.path.isfile(stderr_path),
    "note": (
        "Real tests/hosted_maintenance.rs case from the checked-out B commit. "
        "Runs outside the measured volume on the shared fixture APFS volume "
        "after the benchmark final df with the host CARGO_HOME/target and "
        "disposable HOME/TMPDIR. Proof is supported only by exactly one "
        "`test <case> ... ok` line and one `1 passed; 0 failed` summary, with "
        "no GITHUB_ACTIONS environment-skip literal and zero error lines."
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  if [ "$status" = "failed" ] || [ "$status" = "not_run" ] ||
    [ "$parent_ok" != "true" ]; then
    tail -n 160 "$REPORT_DIR/fixture-maintenance.stderr.log" 2>/dev/null || true
    fail_arm "hosted maintenance proofs not both supported: original=${status}: ${reason:-none}; A3=${parent_ok}: ${parent_reason:-none}; benchmark evidence retained"
  fi
}

# Hosted modern GC regression from the checked-out B commit. This runs outside
# the measured APFS volume, after the benchmark final df, on the same dedicated
# fixture volume with the same absolute stock Cargo and isolated environment,
# inheriting GITHUB_ACTIONS from the caller. The exact command is
# `cargo test --locked --test hosted_gc_modern -- --ignored --nocapture`.
# If the test, volume, or environment is unavailable, record not_run; the
# caller fails the arm. Never claim a pass without a real passing test, positive
# evict-incremental audit rows, and the exact APFS df marker.
run_hosted_gc_modern_fixture() {
  local phase="${1:-unknown}"
  local FIXTURE_GC_MODERN_STATUS="not_run"
  local FIXTURE_GC_MODERN_REASON=""
  local FIXTURE_GC_MODERN_RC=""
  local FIXTURE_GC_MODERN_ELAPSED_MS=""
  local FIXTURE_GC_MODERN_PASSED="0"
  local FIXTURE_GC_MODERN_FAILED="0"
  local FIXTURE_GC_MODERN_IGNORED="0"
  local FIXTURE_GC_MODERN_EVIDENCE_COUNT="0"
  local FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS="0"
  local FIXTURE_GC_MODERN_DF_EVIDENCE="false"
  local FIXTURE_GC_MODERN_DF_COUNT="0"
  local FIXTURE_GC_MODERN_DF_DIRECTION="none"
  local FIXTURE_GC_MODERN_DF_BEFORE="0"
  local FIXTURE_GC_MODERN_DF_AFTER="0"
  local FIXTURE_GC_MODERN_DF_RECLAIMED="0"
  local FIXTURE_GC_MODERN_DF_EXPECTED="0"
  local FIXTURE_GC_MODERN_DF_EXPECTED_INODES="0"
  local FIXTURE_GC_MODERN_DF_EXTERNAL_INODES="0"
  local FIXTURE_GC_MODERN_IMMEDIATE_DIR="$REPORT_DIR/${phase}-negative-control"
  local FIXTURE_GC_MODERN_WRAPPER="$FIXTURE_GC_MODERN_IMMEDIATE_DIR/fixture-gc-modern-ferun-wrapper.sh"
  local FIXTURE_GC_MODERN_REPORT="$FIXTURE_GC_MODERN_IMMEDIATE_DIR/fixture-gc-modern-report.json"
  local FIXTURE_GC_MODERN_STDERR="$FIXTURE_GC_MODERN_IMMEDIATE_DIR/fixture-gc-modern.stderr.log"
  local FIXTURE_GC_MODERN_ROOT=""
  local FIXTURE_GC_MODERN_AUDIT=""
  local FIXTURE_GC_MODERN_KEPT="$FIXTURE_GC_MODERN_IMMEDIATE_DIR/fixture-gc-modern-fixture.json"
  local FIXTURE_GC_MODERN_KEPT_VALID="false"
  local FIXTURE_GC_MODERN_KEPT_ERROR=""
  local FIXTURE_GC_MODERN_TEST_PATH="$A_SRC/tests/${HOSTED_GC_MODERN_TEST}.rs"
  if [ ! -f "$FIXTURE_GC_MODERN_TEST_PATH" ]; then
    FIXTURE_GC_MODERN_REASON="tests/${HOSTED_GC_MODERN_TEST}.rs is absent from the checked-out B commit $(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true); hosted regression not run, result unsupported"
  elif [ -z "$FIXTURE_MOUNT" ] || ! mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
    FIXTURE_GC_MODERN_REASON="fixture APFS mount unavailable for the hosted modern GC regression; result unsupported"
  else
    FIXTURE_GC_MODERN_HOME="$FIXTURE_MOUNT/gc-modern-home"
    FIXTURE_GC_MODERN_CARGO_HOME="$REAL_HOME/.cargo"
    FIXTURE_GC_MODERN_TARGET="${SCENARIO_FIXTURE_TARGET_DIR:-$HOST_BUILD/fixture-test-target}/$HOSTED_GC_MODERN_TEST"
    FIXTURE_GC_MODERN_TMP="$FIXTURE_GC_MODERN_HOME/tmp"
    fixture_paths_guard_begin "gc-modern-$ARM" \
      "$FIXTURE_GC_MODERN_HOME" "$FIXTURE_GC_MODERN_TMP" "$FIXTURE_GC_MODERN_CARGO_HOME" \
      "$FIXTURE_GC_MODERN_TARGET" "$FIXTURE_GC_MODERN_TARGET"
    mkdir -m 700 "$FIXTURE_GC_MODERN_IMMEDIATE_DIR" ||
      fail_arm "cannot create fresh private modern GC evidence directory"
    (
      set -C
      printf '%s' "$GC_EVIDENCE_PY" \
        > "$FIXTURE_GC_MODERN_IMMEDIATE_DIR/gc-evidence-validator.py"
      printf '%s' "$IMMEDIATE_CONTROL_PY" \
        > "$FIXTURE_GC_MODERN_IMMEDIATE_DIR/immediate-control.py"
      cat > "$FIXTURE_GC_MODERN_WRAPPER" <<'SH'
#!/bin/bash
set -o pipefail
"$FERUN_HOSTED_REAL_BINARY" "$@" | "$FERUN_HOSTED_PYTHON" \
  "$FERUN_HOSTED_IMMEDIATE_HELPER" --tee-report "$FERUN_HOSTED_REPORT_CAPTURE"
status=$?
if [ "$status" -eq 0 ]; then
  "$FERUN_HOSTED_PYTHON" "$FERUN_HOSTED_IMMEDIATE_HELPER" \
    --directory "$FERUN_HOSTED_IMMEDIATE_DIR" \
    --phase "$FERUN_HOSTED_PHASE" \
    --arm "$FERUN_HOSTED_ARM" \
    --mode "$FERUN_HOSTED_MODE" \
    --mount "$FERUN_HOSTED_TEST_VOLUME" \
    --keep-log "$FERUN_HOSTED_KEEP_LOG" \
    --report "$FERUN_HOSTED_REPORT_CAPTURE" \
    -- "$@" || true
fi
exit "$status"
SH
    )
    chmod 0700 "$FIXTURE_GC_MODERN_WRAPPER"
    FIXTURE_GC_MODERN_START_MS="$(now_ms)"
    set +e
    # The wrapper reads the already-emitted KEEP line while the fixture waits for it.
    # shellcheck disable=SC2094
    (
      enter_measured_env
      export FERUN_HOSTED_TEST_VOLUME="$FIXTURE_MOUNT"
      export FERUN_TEST_CARGO="$STOCK_CARGO"
      export FERUN_HOSTED_TEST_KEEP=1
      export FERUN_HOSTED_BINARY_OVERRIDE="$FIXTURE_GC_MODERN_WRAPPER"
      export FERUN_HOSTED_REAL_BINARY="$FERUN_BIN"
      export FERUN_HOSTED_REPORT_CAPTURE="$FIXTURE_GC_MODERN_REPORT"
      export FERUN_HOSTED_PYTHON="$PYTHON"
      export FERUN_HOSTED_IMMEDIATE_HELPER="$FIXTURE_GC_MODERN_IMMEDIATE_DIR/immediate-control.py"
      export FERUN_HOSTED_IMMEDIATE_DIR="$FIXTURE_GC_MODERN_IMMEDIATE_DIR"
      export FERUN_HOSTED_KEEP_LOG="$FIXTURE_GC_MODERN_STDERR"
      export FERUN_HOSTED_PHASE="$phase"
      export FERUN_HOSTED_ARM="$ARM"
      export FERUN_HOSTED_MODE="$INCREMENTAL_MODE"
      export HOME="$FIXTURE_GC_MODERN_HOME"
      export CARGO_HOME="$FIXTURE_GC_MODERN_CARGO_HOME"
      export TMPDIR="$FIXTURE_GC_MODERN_TMP" TMP="$FIXTURE_GC_MODERN_TMP"
      export TEMP="$FIXTURE_GC_MODERN_TMP"
      export CARGO_TARGET_DIR="$FIXTURE_GC_MODERN_TARGET"
      run_hosted_test_process "$HOSTED_GC_MODERN_TEST" --ignored --nocapture
    ) > "$REPORT_DIR/fixture-gc-modern.stdout.log" 2> "$FIXTURE_GC_MODERN_STDERR"
    FIXTURE_GC_MODERN_RC=$?
    set -e
    fixture_paths_guard_end
    FIXTURE_GC_MODERN_END_MS="$(now_ms)"
    FIXTURE_GC_MODERN_ELAPSED_MS=$((FIXTURE_GC_MODERN_END_MS - FIXTURE_GC_MODERN_START_MS))
    fixture_kept_rc=0
    FIXTURE_GC_MODERN_ROOT="$(run_before_preflight_reserve "$PYTHON" - \
      "$FIXTURE_GC_MODERN_IMMEDIATE_DIR/immediate-control.py" "$FIXTURE_MOUNT" \
      "$FIXTURE_GC_MODERN_STDERR" "$FIXTURE_GC_MODERN_REPORT" "$FIXTURE_GC_MODERN_KEPT" <<'PY'
import json, os, runpy, sys, time
helper, mount, log, report, out = sys.argv[1:]
tools = runpy.run_path(helper)
errors = []
root = audit = workspace = target = None
audit_sha = report_sha = None
rows, identities = [], {}
try:
    root = tools["kept_root"](log)
    workspace = os.path.join(root, "workspace")
    target = os.path.join(workspace, "target")
    audit = os.path.join(root, "gc-audit.jsonl")
    audit_data, report_data, rows, _, identities = tools["fixture_snapshot"](
        mount, root, workspace, target, audit, report)
    audit_sha = tools["digest"](audit_data)
    report_sha = tools["digest"](report_data)
    immediate_path = os.path.join(os.path.dirname(out), "immediate-control.json")
    before = json.loads(tools["read_file"](immediate_path)[0].decode("utf-8"))
    if (not isinstance(before, dict) or before.get("ok") is not True
            or before.get("fixture_root") != root or not tools["same_objects"](identities, before)
            or before.get("real_audit_sha256_before") != audit_sha
            or before.get("real_report_sha256_before") != report_sha):
        raise ValueError("kept audit/report did not survive the fixture from a valid pre-rebuild capture")
except (OSError, ValueError) as error:
    errors.append(str(error))
payload = {
    "schema": "ferun.scenario-one.fixture-gc-modern-kept/v1",
    "valid": not errors,
    "errors": errors,
    "fixture_root": root or None,
    "fixture_root_direct_child_of_mount": not errors,
    "fixture_mount": mount or None,
    "workspace": workspace,
    "target": target,
    "audit_path": audit or None,
    "audit_sha256": audit_sha,
    "audit_row_count": len(rows),
    "report_path": report,
    "report_sha256": report_sha,
    "report_is_ferun_gc_apply": not errors,
    **identities,
    "allowlisted_root_files": ["gc-audit.jsonl"],
    "trust_basis": (
        "exact tempdir root printed by the pinned fixture; direct child "
        "of the dedicated fixture mount; only gc-audit.jsonl is read from it; "
        "report stdout capture is outside the root"
    ),
    "follows_symlinks": False,
    "report_capture_seam": (
        "narrow fixture-only wrapper execs the same digest-verified Ferun "
        "binary and tees its exact stdout; no product report is fabricated"
    ),
    "captured_unix": time.time(),
}
tools["write_new"](out, tools["json_bytes"](payload))
print(root or "")
raise SystemExit(0 if not errors else 3)
PY
    )" || fixture_kept_rc=$?
    FIXTURE_GC_MODERN_KEPT_VALID="false"
    if [ "$fixture_kept_rc" -eq 0 ]; then
      FIXTURE_GC_MODERN_KEPT_VALID="true"
    else
      FIXTURE_GC_MODERN_KEPT_ERROR="fixture root/audit/report capture validation failed; evidence retained"
    fi
    FIXTURE_GC_MODERN_AUDIT="$FIXTURE_GC_MODERN_ROOT/gc-audit.jsonl"
    FIXTURE_GC_MODERN_SUMMARY="$(run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture-gc-modern.stdout.log" \
      "$FIXTURE_GC_MODERN_STDERR" "$HOSTED_GC_MODERN_EVIDENCE_MARKER" <<'PY'
import re, sys
raw = ""
for path in sys.argv[1:3]:
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except Exception:
        pass
marker = sys.argv[3] if len(sys.argv) > 3 else ""
summary = None
for match in re.finditer(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed(?:; (\d+) ignored)?",
    raw, re.MULTILINE,
):
    summary = {
        "result": match.group(1).lower(),
        "passed": int(match.group(2)),
        "failed": int(match.group(3)),
        "ignored": int(match.group(4)) if match.group(4) else 0,
    }
evidence = [
    int(match.group(1))
    for match in re.finditer(
        r"^\s*" + re.escape(marker) + r" audit_rows=(\d+)\s*$",
        raw, re.MULTILINE,
    )
] if marker else []
df_evidence = []
for match in re.finditer(
    r"^FERUN_HOSTED_GC_EVIDENCE df_direction=(up|down|flat) "
    r"df_before=(\d+) df_after=(\d+) reclaimed_kib=(\d+) "
    r"expected_kib=(\d+) expected_inodes=(\d+) "
    r"external_linked_inodes=(\d+)\s*$",
    raw, re.MULTILINE,
):
    df_evidence.append({
        "df_direction": match.group(1),
        "df_before": int(match.group(2)),
        "df_after": int(match.group(3)),
        "reclaimed_kib": int(match.group(4)),
        "expected_kib": int(match.group(5)),
        "expected_inodes": int(match.group(6)),
        "external_linked_inodes": int(match.group(7)),
    })
df = df_evidence[-1] if df_evidence else {
    "df_direction": "none", "df_before": 0, "df_after": 0,
    "reclaimed_kib": 0, "expected_kib": 0, "expected_inodes": 0,
    "external_linked_inodes": 0,
}
if summary is None:
    print("none 0 0 0 0 0 0 none 0 0 0 0 0 0")
else:
    print(f"{summary['result']} {summary['passed']} {summary['failed']} {summary['ignored']} "
          f"{len(evidence)} {sum(evidence)} {len(df_evidence)} "
          f"{df['df_direction']} {df['df_before']} {df['df_after']} "
          f"{df['reclaimed_kib']} {df['expected_kib']} "
          f"{df['expected_inodes']} {df['external_linked_inodes']}")
PY
    )" || fail_arm "modern GC fixture evidence analysis did not complete"
    read -r FIXTURE_GC_MODERN_RESULT_WORD FIXTURE_GC_MODERN_PASSED \
      FIXTURE_GC_MODERN_FAILED FIXTURE_GC_MODERN_IGNORED \
      FIXTURE_GC_MODERN_EVIDENCE_COUNT FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS \
      FIXTURE_GC_MODERN_DF_COUNT FIXTURE_GC_MODERN_DF_DIRECTION \
      FIXTURE_GC_MODERN_DF_BEFORE FIXTURE_GC_MODERN_DF_AFTER \
      FIXTURE_GC_MODERN_DF_RECLAIMED FIXTURE_GC_MODERN_DF_EXPECTED \
      FIXTURE_GC_MODERN_DF_EXPECTED_INODES \
      FIXTURE_GC_MODERN_DF_EXTERNAL_INODES \
      <<< "$FIXTURE_GC_MODERN_SUMMARY"
    # The pinned test prints the exact df marker after its APFS assertion.
    # Require an actual upward movement with positive reclaim; a marker with
    # direction down/flat, zero reclaim, or missing inodes is not proof.
    if [ "$FIXTURE_GC_MODERN_DF_COUNT" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_DF_DIRECTION" = "up" ] \
        && [ "$FIXTURE_GC_MODERN_DF_AFTER" -gt "$FIXTURE_GC_MODERN_DF_BEFORE" ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_DF_RECLAIMED" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_DF_EXPECTED_INODES" -gt 0 ] 2>/dev/null; then
      FIXTURE_GC_MODERN_DF_EVIDENCE="true"
    else
      FIXTURE_GC_MODERN_DF_EVIDENCE="false"
    fi
    # Require at least one actual passing test case and at least one exact
    # evict-incremental assertion with a positive audit row count: `0 passed;
    # 0 failed`, report-only output and an empty audit are not mutation
    # evidence and are never reported as passed.
    if [ "$FIXTURE_GC_MODERN_RC" -eq 0 ] \
        && [ "$FIXTURE_GC_MODERN_RESULT_WORD" = "ok" ] \
        && [ "$FIXTURE_GC_MODERN_PASSED" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_FAILED" -eq 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_EVIDENCE_COUNT" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS" -gt 0 ] 2>/dev/null \
        && [ "$FIXTURE_GC_MODERN_DF_EVIDENCE" = "true" ] \
        && [ "$FIXTURE_GC_MODERN_KEPT_VALID" = "true" ]; then
      FIXTURE_GC_MODERN_STATUS="passed"
      note "${HOSTED_GC_MODERN_TEST} hosted regression passed in ${FIXTURE_GC_MODERN_ELAPSED_MS} ms (passed=${FIXTURE_GC_MODERN_PASSED}, failed=${FIXTURE_GC_MODERN_FAILED}, ignored=${FIXTURE_GC_MODERN_IGNORED}, evict-incremental markers=${FIXTURE_GC_MODERN_EVIDENCE_COUNT}, audit rows=${FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS}, df_direction=${FIXTURE_GC_MODERN_DF_DIRECTION}, reclaimed=${FIXTURE_GC_MODERN_DF_RECLAIMED} KiB); supported evict-incremental proof recorded."
    elif [ "$FIXTURE_GC_MODERN_RC" -ne 0 ]; then
      FIXTURE_GC_MODERN_STATUS="failed"
      FIXTURE_GC_MODERN_REASON="${HOSTED_GC_MODERN_TEST} exited ${FIXTURE_GC_MODERN_RC}; proof unsupported, raw output retained"
      note "${HOSTED_GC_MODERN_TEST} hosted regression failed with exit ${FIXTURE_GC_MODERN_RC}; raw stdout/stderr retained, no proof claimed."
    elif [ "$FIXTURE_GC_MODERN_RESULT_WORD" != "ok" ] \
        || [ "$FIXTURE_GC_MODERN_PASSED" -le 0 ] 2>/dev/null; then
      FIXTURE_GC_MODERN_STATUS="not_run"
      FIXTURE_GC_MODERN_REASON="${HOSTED_GC_MODERN_TEST} cargo exited 0 but no successful test case ran (result=${FIXTURE_GC_MODERN_RESULT_WORD}, passed=${FIXTURE_GC_MODERN_PASSED}); proof unsupported"
      note "${HOSTED_GC_MODERN_TEST} did not run a successful test case (including an environment skip); raw output retained, no proof claimed."
    elif [ "$FIXTURE_GC_MODERN_KEPT_VALID" != "true" ]; then
      FIXTURE_GC_MODERN_STATUS="not_run"
      FIXTURE_GC_MODERN_REASON="${FIXTURE_GC_MODERN_KEPT_ERROR}; no exact kept fixture root and real nonempty gc-audit.jsonl pair is available for the unknown-action negative control"
      note "${HOSTED_GC_MODERN_TEST} passed but its kept fixture root/audit/report capture was invalid; raw output retained, no proof claimed."
    else
      FIXTURE_GC_MODERN_STATUS="not_run"
      FIXTURE_GC_MODERN_REASON="${HOSTED_GC_MODERN_TEST} passed ${FIXTURE_GC_MODERN_PASSED} test(s) but emitted no positive ${HOSTED_GC_MODERN_EVIDENCE_MARKER} audit_rows=N assertion (markers=${FIXTURE_GC_MODERN_EVIDENCE_COUNT}, audit rows=${FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS}); report-only or skipped output is not mutation evidence and proof is unsupported"
      note "${HOSTED_GC_MODERN_TEST} produced no positive evict-incremental evidence; raw output retained, no proof claimed."
    fi
  fi

  run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture-gc-modern.json" "$FIXTURE_GC_MODERN_STATUS" \
  "$FIXTURE_GC_MODERN_REASON" "$FIXTURE_GC_MODERN_RC" "$FIXTURE_GC_MODERN_ELAPSED_MS" \
  "$HOSTED_GC_MODERN_TEST" "$FIXTURE_GC_MODERN_PASSED" "$FIXTURE_GC_MODERN_FAILED" \
  "$FIXTURE_GC_MODERN_IGNORED" "$FIXTURE_GC_MODERN_EVIDENCE_COUNT" \
  "$HOSTED_GC_MODERN_EVIDENCE_MARKER" "$FIXTURE_GC_MODERN_EVIDENCE_AUDIT_ROWS" \
  "$FIXTURE_GC_MODERN_DF_COUNT" "$FIXTURE_GC_MODERN_DF_EVIDENCE" \
  "$FIXTURE_GC_MODERN_DF_DIRECTION" "$FIXTURE_GC_MODERN_DF_BEFORE" \
  "$FIXTURE_GC_MODERN_DF_AFTER" "$FIXTURE_GC_MODERN_DF_RECLAIMED" \
  "$FIXTURE_GC_MODERN_DF_EXPECTED" "$FIXTURE_GC_MODERN_DF_EXPECTED_INODES" \
  "$FIXTURE_GC_MODERN_DF_EXTERNAL_INODES" "$HOSTED_GC_MODERN_DF_MARKER" \
  "$FIXTURE_GC_MODERN_KEPT" "$FIXTURE_GC_MODERN_KEPT_VALID" \
  "$FIXTURE_GC_MODERN_KEPT_ERROR" "$FIXTURE_GC_MODERN_ROOT" \
  "$FIXTURE_GC_MODERN_AUDIT" "$FIXTURE_GC_MODERN_REPORT" "$A_SRC" \
  "$FIXTURE_GC_MODERN_STDERR" <<'PY'
import json, os, sys
(out, status, reason, rc, elapsed, test_name, passed, failed, ignored,
 evidence_count, evidence_marker, evidence_audit_rows, df_count,
 df_evidence, df_direction, df_before, df_after, reclaimed, expected_kib,
 expected_inodes, external_inodes, df_marker, kept_path, kept_valid,
 kept_error, kept_root, kept_audit, kept_report, a_src, stderr) = sys.argv[1:]
positive_evidence = (
    str(evidence_count).isdigit() and int(evidence_count) > 0
    and str(evidence_audit_rows).isdigit() and int(evidence_audit_rows) > 0
)
positive_df_evidence = (
    str(df_count).isdigit() and int(df_count) > 0
    and df_evidence == "true"
    and df_direction == "up"
    and str(df_after).lstrip("-").isdigit()
    and str(df_before).lstrip("-").isdigit()
    and int(df_after) > int(df_before)
    and str(reclaimed).isdigit() and int(reclaimed) > 0
    and str(expected_inodes).isdigit() and int(expected_inodes) > 0
)
payload = {
    "schema": "ferun.scenario-one.fixture-gc-modern/v1",
    "status": status,
    "reason": reason or None,
    "proof_supported": (
        status == "passed" and positive_evidence and positive_df_evidence
        and kept_valid == "true"
    ),
    "kept_fixture": {
        "path": kept_path,
        "valid": kept_valid == "true",
        "error": kept_error or None,
        "root": kept_root or None,
        "audit_path": kept_audit or None,
        "report_path": kept_report or None,
    },
    "test_name": test_name,
    "exit_code": int(rc) if str(rc).lstrip("-").isdigit() else None,
    "elapsed_ms": int(elapsed) if str(elapsed).isdigit() else None,
    "tests_passed": int(passed) if str(passed).isdigit() else 0,
    "tests_failed": int(failed) if str(failed).isdigit() else 0,
    "tests_ignored": int(ignored) if str(ignored).isdigit() else 0,
    "evict_incremental_evidence_marker": evidence_marker or None,
    "evict_incremental_evidence_count": (
        int(evidence_count) if str(evidence_count).isdigit() else 0
    ),
    "evict_incremental_evidence_audit_rows": (
        int(evidence_audit_rows) if str(evidence_audit_rows).isdigit() else 0
    ),
    "positive_evict_incremental_evidence": positive_evidence,
    "df_marker": df_marker or None,
    "df_marker_count": int(df_count) if str(df_count).lstrip("-").isdigit() else 0,
    "df_evidence": df_evidence,
    "df_direction": df_direction,
    "df_before_kib": int(df_before) if str(df_before).lstrip("-").isdigit() else None,
    "df_after_kib": int(df_after) if str(df_after).lstrip("-").isdigit() else None,
    "reclaimed_kib": int(reclaimed) if str(reclaimed).isdigit() else 0,
    "expected_kib": int(expected_kib) if str(expected_kib).isdigit() else 0,
    "expected_inodes": int(expected_inodes) if str(expected_inodes).isdigit() else 0,
    "external_linked_inodes": int(external_inodes) if str(external_inodes).isdigit() else 0,
    "positive_df_evidence": positive_df_evidence,
    "command": [
        "cargo", "test", "--locked", "--test", test_name,
        "--", "--ignored", "--nocapture",
    ],
    "environment_reused_from_measured": True,
    "environment_additions": [
        "FERUN_HOSTED_TEST_VOLUME", "FERUN_TEST_CARGO",
        "FERUN_HOSTED_TEST_KEEP",
    ],
    "a_source_dir": a_src if a_src else None,
    "stdout_path": os.path.join(os.path.dirname(out), "fixture-gc-modern.stdout.log"),
    "stderr_path": stderr,
    "note": (
        "Hosted modern GC regression from the checked-out B commit. Runs "
        "outside the measured volume after the benchmark final df with the "
        "dedicated fixture-volume/absolute-stock-cargo environment and "
        "inherited GITHUB_ACTIONS. Proof is supported only by a real passing "
        "ignored test that emits the exact evict-incremental marker with "
        "positive audit_rows; missing, environment-skipped, zero-row, or "
        "report-only output is unsupported and never counts as overall "
        "correctness."
    ),
}
open(out, "x", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
}

# Promote the unknown-action negative control only after the entire real
# hosted_gc_modern fixture has passed.  The baseline and copied-action replay
# already ran inside the fixture-only wrapper immediately after the verified
# Ferun stdout, before the fixture could rebuild the evicted path.  This
# function is the atomic status gate: pending immediate evidence is never
# reported as a passing control on its own.
run_hosted_gc_modern_negative_control() {
  local phase="$1"
  local dir="$REPORT_DIR/${phase}-negative-control"
  local immediate="$dir/immediate-control.json"
  local final="$dir/negative-control.json"
  local modern="$REPORT_DIR/fixture-gc-modern.json"
  local kept="$dir/fixture-gc-modern-fixture.json"
  local rc=0
  set +e
  run_before_preflight_reserve "$PYTHON" - "$immediate" "$final" "$modern" "$kept" "$phase" "$ARM" \
    "$INCREMENTAL_MODE" "$FIXTURE_MOUNT" <<'PY'
import json, os, runpy, sys

(immediate_path, final_path, modern_path, kept_path, phase, arm, mode, mount) = sys.argv[1:]
directory = os.path.dirname(immediate_path)
tools = runpy.run_path(os.path.join(directory, "immediate-control.py"))


def load(path):
    try:
        doc = json.loads(tools["read_file"](path)[0].decode("utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def dump(path, payload):
    tools["write_new"](path, tools["json_bytes"](payload))

immediate = load(immediate_path)
modern = load(modern_path)
kept = load(kept_path)
errors = []
if not isinstance(immediate, dict):
    errors.append("immediate negative-control evidence is missing or unreadable")
elif immediate.get("pending") is not True or immediate.get("fixture_complete") is not False:
    errors.append("immediate evidence is not pending with fixture_complete=false")
elif (immediate.get("schema") != "ferun.scenario-one.immediate-negative-control/v1"
        or immediate.get("ok") is not True or immediate.get("control_pass") is not False
        or immediate.get("evidence_path") != immediate_path
        or immediate.get("executed_before_fixture_rebuild") is not True
        or immediate.get("real_evidence_unmodified") is not True
        or immediate.get("only_unsupported_action_error") is not True
        or (immediate.get("phase"), immediate.get("arm"), immediate.get("mode")) != (phase, arm, mode)):
    errors.append("immediate negative-control checks did not pass")
if (not isinstance(modern, dict) or modern.get("schema") != "ferun.scenario-one.fixture-gc-modern/v1"
        or modern.get("test_name") != "hosted_gc_modern" or modern.get("status") != "passed"
        or modern.get("exit_code") != 0 or modern.get("tests_passed") != 1
        or modern.get("tests_failed") != 0 or modern.get("tests_ignored") != 0
        or modern.get("positive_df_evidence") is not True or modern.get("proof_supported") is not True):
    errors.append("the entire real hosted_gc_modern fixture did not pass")
if (not isinstance(kept, dict) or kept.get("schema") != "ferun.scenario-one.fixture-gc-modern-kept/v1"
        or kept.get("valid") is not True):
    errors.append("kept fixture root/audit/report capture is invalid")
if not errors:
    try:
        log = os.path.join(directory, "fixture-gc-modern.stderr.log")
        root = tools["kept_root"](log)
        workspace = os.path.join(root, "workspace")
        target = os.path.join(workspace, "target")
        audit = os.path.join(root, "gc-audit.jsonl")
        report = os.path.join(directory, "fixture-gc-modern-report.json")
        bound = (mount, root, workspace, target, audit, report)
        if (bound != tuple(kept.get(k) for k in (
                "fixture_mount", "fixture_root", "workspace", "target", "audit_path", "report_path"))
                or bound != tuple(immediate.get(k) for k in (
                    "fixture_mount", "fixture_root", "fixture_workspace", "fixture_target",
                    "fixture_audit_path", "fixture_report_path"))
                or modern.get("stderr_path") != log
                or modern.get("kept_fixture") != {"path": kept_path, "valid": True, "error": None,
                                                  "root": root, "audit_path": audit, "report_path": report}):
            raise ValueError("immediate replay and passing test identify different fixtures")
        audit_data, report_data, rows, _, identities = tools["fixture_snapshot"](*bound)
        if not (tools["same_objects"](identities, kept) and tools["same_objects"](identities, immediate)):
            raise ValueError("fixture device/inode changed since immediate or kept capture")
        sha = tools["digest"]
        audit_sha, report_sha = sha(audit_data), sha(report_data)
        replay = os.path.join(directory, "replay")
        names = ("original-audit.jsonl", "baseline-evidence.json", "unknown-action-audit.json",
                 "unknown-action-report.json", "unknown-action-evidence.json")
        files = {name: tools["read_file"](os.path.join(replay, name))[0] for name in names}
        if (files["original-audit.jsonl"] != audit_data or immediate.get("replay_sha256") !=
                {name: sha(data) for name, data in files.items()}
                or immediate.get("original_audit_copy_path") != os.path.join(replay, names[0])
                or any(immediate.get(key) != audit_sha for key in (
                    "original_audit_copy_sha256", "real_audit_sha256_before", "real_audit_sha256_after"))
                or any(immediate.get(key) != report_sha for key in (
                    "real_report_sha256_before", "real_report_sha256_after"))
                or kept.get("audit_sha256") != audit_sha or kept.get("report_sha256") != report_sha
                or kept.get("audit_row_count") != len(rows)
                or modern.get("evict_incremental_evidence_count") != 1
                or modern.get("evict_incremental_evidence_audit_rows") != len(rows)):
            raise ValueError("audit/report/replay bytes or test audit row count do not match")
        baseline = json.loads(files[names[1]])
        negative = json.loads(files[names[4]])
        literal = "unsupported GC audit action 'not-a-product-action'"
        if (not isinstance(baseline, dict) or baseline.get("ok") is not True
                or baseline.get("target") != target or baseline.get("audit_path") != audit
                or baseline.get("report_path") != report or baseline.get("audit_rows") != len(rows)
                or not baseline.get("requested_proof_count")
                or not isinstance(negative, dict) or negative.get("ok") is not False
                or negative.get("target") != target or negative.get("audit_rows") != len(rows) + 1
                or negative.get("audit_path") != os.path.join(replay, names[2])
                or negative.get("report_path") != os.path.join(replay, names[3])
                or not isinstance(negative.get("errors"), list) or len(negative["errors"]) != 1
                or not isinstance(negative["errors"][0], str) or literal not in negative["errors"][0]):
            raise ValueError("validator evidence does not bind both runs to this audit and target")
    except (OSError, ValueError) as error:
        errors.append(str(error))
if errors:
    payload = {
        "schema": "ferun.scenario-one.negative-control/v1",
        "ok": False,
        "pending": False,
        "fixture_complete": True,
        "control_pass": False,
        "phase": phase,
        "arm": arm,
        "mode": mode,
        "error": "; ".join(errors),
        "immediate_control_path": immediate_path,
        "evidence_path": final_path,
    }
    dump(final_path, payload)
    print(json.dumps(payload, sort_keys=True))
    raise SystemExit(3)
payload = dict(immediate)
payload.update({
    "schema": "ferun.scenario-one.negative-control/v1",
    "ok": True,
    "pending": False,
    "fixture_complete": True,
    "control_pass": True,
    "phase": phase,
    "arm": arm,
    "mode": mode,
    "fixture_root": kept.get("fixture_root"),
    "fixture_audit_path": kept.get("audit_path"),
    "fixture_report_path": kept.get("report_path"),
    "fixture_target": kept.get("target"),
    "fixture_audit_row_count": kept.get("audit_row_count"),
    "fixture_report_capture_sha256": kept.get("report_sha256"),
    "modern_fixture_status": modern.get("status"),
    "modern_fixture_proof_supported": modern.get("proof_supported"),
    "immediate_control_path": immediate_path,
    "promoted_after_full_fixture": True,
    "evidence_path": final_path,
})
dump(final_path, payload)
print(json.dumps(payload, sort_keys=True))
raise SystemExit(0)
PY
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    fail_arm "hosted_gc_modern negative control ($phase $ARM/$INCREMENTAL_MODE) did not promote; immediate evidence and full fixture retained"
  fi
}

"$PYTHON" - "$REPORT_DIR/df-summary.json" "$BASELINE_USED_KIB" \
  "$POST_SETUP_PRE_FETCH_USED_KIB" "$POST_FETCH_USED_KIB" \
  "$FINAL_USED_KIB" "$BASELINE_TO_FINAL_GROWTH_KIB" \
  "$POST_FETCH_TO_FINAL_GROWTH_KIB" "$IMAGE_SIZE" "$FILESYSTEM" "$CLONE_PROBE" \
  "$REPORT_DIR/df/baseline-pre-install-fetch.txt" \
  "$REPORT_DIR/df/post-setup-pre-fetch.txt" \
  "$REPORT_DIR/df/post-fetch.txt" "$REPORT_DIR/df/final.txt" <<'PY'
import json, os, sys
(out, baseline, post_setup_pre_fetch, post_fetch, final,
 baseline_growth, post_growth,
 size, filesystem, clone, baseline_path, setup_path,
 post_path, final_path) = sys.argv[1:15]
def raw(path):
    try:
        return open(path, encoding="utf-8").read()
    except Exception:
        return None
worktree_setup = int(post_setup_pre_fetch) - int(baseline)
dependency_download = int(post_fetch) - int(post_setup_pre_fetch)
headline = int(final) - int(post_fetch)
payload = {
    "schema": "ferun.scenario-one.df/v1",
    "checkpoint_order": [
        "baseline-pre-install-fetch",
        "post-setup-pre-fetch",
        "post-fetch",
        f"jit worktree add wt-1..{int(os.environ.get('SCENARIO_WORKTREES', '5')) - 1}",
        "seed/build/per-build-maintenance per worktree (wt-0 first)",
        "final",
    ],
    "baseline_pre_install_fetch_used_kib": int(baseline),
    "post_setup_pre_fetch_used_kib": int(post_setup_pre_fetch),
    "post_fetch_used_kib": int(post_fetch),
    "final_used_kib": int(final),
    "baseline_relative_final_growth_kib": int(baseline_growth),
    "post_fetch_to_final_growth_kib": int(post_growth),
    "pre_install_used_kb": int(baseline),
    "final_quiescence_used_kb": int(final),
    "physical_growth_kb": int(baseline_growth),
    "post_fetch_delta_kb": int(post_growth),
    "equal_volume_requested_size": size,
    "equal_volume_env": os.environ.get("SCENARIO_IMAGE_SIZE"),
    "equal_volume_same_for_all_matrix_cells": (
        os.environ.get("SCENARIO_IMAGE_SIZE") == size
    ),
    "filesystem": filesystem,
    "clone_probe": clone,
    "raw": {
        "baseline-pre-install-fetch": raw(baseline_path),
        "post-setup-pre-fetch": raw(setup_path),
        "post-fetch": raw(post_path),
        "final": raw(final_path),
    },
    "logical_bytes_used_as_freed": False,
    "headline_basis": "final-minus-post-fetch on the dedicated APFS image",
    "excluded_setup_kib": {
        "worktree_setup_kib": worktree_setup,
        "worktree_setup_basis": (
            "baseline-pre-install-fetch -> post-setup-pre-fetch: git object store, "
            "donor worktree, and the arm-local Cargo config"
        ),
        "dependency_download_kib": dependency_download,
        "dependency_download_basis": (
            "post-setup-pre-fetch -> post-fetch: one shared cargo fetch --locked"
        ),
    },
    "jit_worktree_adds_basis": (
        f"worktrees one through {int(os.environ.get('SCENARIO_WORKTREES', '5')) - 1} "
        "are added just-in-time after the post-fetch checkpoint; their signed "
        "df deltas are measured individually and subtracted into the build-only "
        "headline"
    ),
    "headline_excludes": [
        "common cargo dependency downloads",
        "git object store and donor worktree materialization",
        "toolchains, fork payload installation, and Ferun A build outside the image",
    ],
    "note": (
        "Baseline-relative growth includes setup downloads and is not the "
        "headline; raw final-minus-post-fetch is reported beside the build-only "
        "headline that subtracts post-fetch just-in-time worktree adds."
    ),
    "checkpoint_note": (
        "Raw df -kP checkpoints: baseline is after APFS mount and before "
        "toolchain/fork/A/worktree/fetch; post-setup-pre-fetch is after the "
        "donor worktree and arm-local config but before the shared dependency "
        f"download; post-fetch is after that fetch; worktrees one through "
        f"{int(os.environ.get('SCENARIO_WORKTREES', '5')) - 1} are then added "
        "just-in-time with signed df deltas; final is after the "
        f"{int(os.environ.get('SCENARIO_WORKTREES', '5'))} builds and any GC. "
        "Both the raw and the build-only headline are "
        "reconciled per worktree."
    ),
}
samples = []
samples_path = os.path.join(os.path.dirname(out), "df", "samples.jsonl")
try:
    with open(samples_path, encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                samples.append(json.loads(line))
except (OSError, ValueError) as error:
    payload["df_sampling_error"] = str(error)
hook_endpoints = []
seed_dir = os.path.join(os.path.dirname(out), "seed")
try:
    for name in sorted(os.listdir(seed_dir)):
        if not (name.startswith("hook-evidence-") and name.endswith(".json")):
            continue
        with open(os.path.join(seed_dir, name), encoding="utf-8") as stream:
            evidence = json.load(stream)
        for phase in ("before_df", "after_df"):
            value = evidence.get(phase)
            if isinstance(value, dict):
                hook_endpoints.append({
                    "phase": phase,
                    "index": evidence.get("index"),
                    "samples_used_kib": value.get("samples_used_kib"),
                    "used_kib": value.get("used_kib"),
                    "read_count": value.get("read_count"),
                    "drift_kib": value.get("drift_kib"),
                })
except OSError:
    pass
payload["df_sampling"] = {
    "schema": "ferun.scenario-one.df-sampling/v1",
    "samples": samples,
    "sample_count": len(samples),
    "read_count": sum(int(item.get("read_count") or 0) for item in samples),
    "drift_peak_to_peak_kib": {
        item.get("label"): item.get("drift_kib") for item in samples
    },
    "max_drift_kib": max(
        (int(item.get("drift_kib") or 0) for item in samples), default=0
    ),
    "synced_before_every_sample_series": all(
        item.get("synced_before_sampling") is True for item in samples
    ),
    "hook_marker_endpoints": hook_endpoints,
    "hook_marker_endpoints_included": bool(hook_endpoints),
    "note": (
        "raw df samples, read counts and peak-to-peak drift are retained "
        "separately; hook before_df/after_df marker endpoints are included "
        "verbatim and are never substituted for local accounting"
    ),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

build_records="$(find "$REPORT_DIR/builds" -name 'build-*.json' -type f | wc -l | tr -d ' ')"
[ "$build_records" -eq "$WORKTREES" ] ||
  fail_arm "expected $WORKTREES build records, found $build_records; an incomplete matrix is not a pass"
empty_streams="$("$PYTHON" - "$REPORT_DIR/builds" <<'PY'
import glob, json, sys
empty = 0
for path in glob.glob(sys.argv[1] + "/build-*.json"):
    value = json.load(open(path, encoding="utf-8"))
    if value.get("empty_compiler_artifact_stream"):
        empty += 1
print(empty)
PY
)"
[ "$empty_streams" -eq 0 ] ||
  fail_arm "$empty_streams build(s) had an empty compiler-artifact stream; not a pass"
compiled_units_total="$("$PYTHON" - "$REPORT_DIR/builds" <<'PY'
import glob, json, sys
total = 0
for path in glob.glob(sys.argv[1] + "/build-*.json"):
    try:
        total += int(json.load(open(path, encoding="utf-8")).get("compiled") or 0)
    except Exception:
        pass
print(total)
PY
)"
[ "$compiled_units_total" -gt 0 ] ||
  fail_arm "completed arm has zero compiled units across all $WORKTREES parsed build records; all-fresh output is not a completed treatment"

if [ "$ferun_arm" -eq 1 ]; then
  ferun_summary="$("$PYTHON" - "$REPORT_DIR/builds" "$REPORT_DIR/seed" <<'PY'
import glob, json, sys
builds = [json.load(open(p, encoding="utf-8"))
          for p in glob.glob(sys.argv[1] + "/build-*.json")]
seeded = [b for b in builds if b.get("index", 0) > 0]
local_cold = [b for b in seeded if b.get("local_cold_rebuild")]
seeds = [
    value for value in (json.load(open(p, encoding="utf-8"))
                        for p in glob.glob(sys.argv[2] + "/seed-*.json"))
    if value.get("schema") == "ferun.scenario-one.seed/v1"
]
invalid = [s for s in seeds if not s.get("seed_stdout_json_valid")]
source_kinds = {}
for seed in seeds:
    for kind, count in (seed.get("copied_source_kinds") or {}).items():
        source_kinds[kind] = source_kinds.get(kind, 0) + int(count)
print(json.dumps({
    "seeded_builds": len(seeded),
    "seeded_local_cold_rebuild_true": len(local_cold),
    "seed_records": len(seeds),
    "seed_stdout_invalid": len(invalid),
    "fresh_local_total": sum(b.get("fresh_local", 0) for b in builds),
    "fresh_registry_total": sum(b.get("fresh_registry", 0) for b in builds),
    "fresh_git_total": sum(b.get("fresh_git", 0) for b in builds),
    "fresh_unknown_total": sum(b.get("fresh_unknown", 0) for b in builds),
    "compiled_local_total": sum(b.get("compiled_local", 0) for b in builds),
    "compiled_registry_total": sum(b.get("compiled_registry", 0) for b in builds),
    "compiled_git_total": sum(b.get("compiled_git", 0) for b in builds),
    "compiled_unknown_total": sum(b.get("compiled_unknown", 0) for b in builds),
    "admitted_local_path_packages_total": sum(int(s.get("admitted") or 0) for s in seeds),
    "structured_zero_seed_count": sum(1 for s in seeds if s.get("structured_no_candidate")),
    "copied_source_kinds_total": source_kinds,
    "seeded_fresh_total": sum(int(b.get("fresh") or 0) for b in seeded),
    "seeded_compiled_total": sum(int(b.get("compiled") or 0) for b in seeded),
}, sort_keys=True))
PY
)"
  note "Ferun seed/build summary: $ferun_summary"
  note "du figures are logical per-directory estimates, not physical APFS reclaim."
fi

# Exact existing hosted_seed_env regression (four seed/Fresh/LLDB-backtrace
# cases), reused by formal ferun-members and by preflight.  The Cargo test
# executable is compiled with Ferun's already-populated real host CARGO_HOME
# and a host target; the test fixture itself creates its disposable HOME,
# CARGO_HOME and workspace on the separate APFS volume.
run_hosted_seed_env_fixture() {
  [ -n "$FIXTURE_BINDING" ] || preflight_fixture_volume
  check_fixture_volume || fail_arm "seed-env fixture volume binding did not revalidate: binding=${FIXTURE_BINDING:-missing} fixture_st_dev=${FIXTURE_ST_DEV:-missing} measurement_st_dev=${MEASUREMENT_ST_DEV:-missing}"
  FIXTURE_HOME="$FIXTURE_MOUNT/hosted-seed-env-home"
  FIXTURE_CARGO_HOME="$REAL_HOME/.cargo"
  FIXTURE_COMPILE_TARGET="${SCENARIO_FIXTURE_TARGET_DIR:-$HOST_BUILD/fixture-test-target}"
  FIXTURE_TARGET="$FIXTURE_COMPILE_TARGET/hosted_seed_env"
  FIXTURE_TMP="$FIXTURE_HOME/tmp"
  fixture_status="not_run"
  fixture_reason=""
  fixture_rc=""
  fixture_elapsed_ms=""
  fixture_test_result="none 0 0"
  fixture_parse_json=""
  fixture_positive_evidence="false"
  fixture_tests_passed="0"
  fixture_tests_failed="0"
  fixture_measured_used_before=""
  fixture_measured_used_after=""
  fixture_measured_df_delta=""
  fixture_clone="not_tested"
  fixture_head="$(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true)"
  fixture_test="$A_SRC/tests/hosted_seed_env.rs"
  if [ ! -f "$fixture_test" ]; then
    fail_arm "tests/hosted_seed_env.rs is absent from the B build commit $fixture_head; no seed/Fresh/LLDB fixture result is claimed"
  fi
  fixture_volume_ok=1
  fixture_paths_guard_begin "seed-env-$ARM" "$FIXTURE_HOME" "$FIXTURE_TMP" \
    "$FIXTURE_CARGO_HOME" "$FIXTURE_TARGET" "$FIXTURE_TARGET" "$REPORT_DIR/fixture"
  if [ "$fixture_volume_ok" -eq 1 ]; then
      if "$PYTHON" -c "$VOLUME_VERIFY_PY" "${FIXTURE_VOLUME_ARGS[@]}" \
        --action clone-probe --binding "$FIXTURE_BINDING"; then
        fixture_clone="yes"
      else
        fixture_clone="no"
      fi
      if [ "$fixture_clone" != "yes" ]; then
        fixture_reason="separate fixture APFS volume failed the clonefile probe"
      else
        # The benchmark final df is already captured above.  This fixture runs
        # on its own APFS volume and its own HOME/CARGO_HOME/TMPDIR/target; the
        # measured mount is observed and manifest-fingerprinted around the
        # child.  Equal df without an identical nofollow manifest is not a pass.
        fixture_integrity_begin "seed-env-$ARM" "$FIXTURE_HOME" "$FIXTURE_TMP"
        fixture_measured_used_before="$FIXTURE_INTEGRITY_DF_BEFORE"
        fixture_start_ms="$(now_ms)"
        set +e
        (
          enter_measured_env
          export FERUN_HOSTED_TEST_VOLUME="$FIXTURE_MOUNT"
          export FERUN_TEST_CARGO="$STOCK_CARGO"
          export HOME="$FIXTURE_HOME" CARGO_HOME="$FIXTURE_CARGO_HOME"
          export TMPDIR="$FIXTURE_TMP" TMP="$FIXTURE_TMP" TEMP="$FIXTURE_TMP"
          export CARGO_TARGET_DIR="$FIXTURE_TARGET"
          run_hosted_test_process hosted_seed_env --ignored --nocapture
        ) > "$REPORT_DIR/fixture/stdout.log" 2> "$REPORT_DIR/fixture/stderr.log"
        fixture_rc=$?
        set -e
        fixture_paths_guard_check >/dev/null || fail_arm "seed-env fixture write paths changed during execution: before=$FIXTURE_PATH_GUARD_BEFORE after=$FIXTURE_PATH_GUARD_AFTER"
        fixture_end_ms="$(now_ms)"
        fixture_elapsed_ms=$((fixture_end_ms - fixture_start_ms))
        fixture_integrity_end
        fixture_measured_used_after="$FIXTURE_INTEGRITY_DF_AFTER"
        fixture_measured_df_delta=$((fixture_measured_used_after - fixture_measured_used_before))
        fixture_parse_json="$REPORT_DIR/fixture/test-result.json"
        fixture_test_result="$(run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture/stdout.log" \
          "$REPORT_DIR/fixture/stderr.log" "$FIXTURE_EXPECTED_IGNORED_CASES" \
          "$fixture_parse_json" <<'PY'
import json, re, sys
raw = ""
for path in sys.argv[1:3]:
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except Exception:
        pass
expected = int(sys.argv[3])
cases = []
for match in re.finditer(
    r"^test (\S+) \.\.\. (ok|FAILED|ignored)\s*$", raw, re.MULTILINE,
):
    cases.append({"name": match.group(1), "status": match.group(2)})
summary = None
for match in re.finditer(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed(?:; (\d+) ignored)?",
    raw, re.MULTILINE,
):
    summary = {
        "result": match.group(1).lower(),
        "passed": int(match.group(2)),
        "failed": int(match.group(3)),
        "ignored": int(match.group(4)) if match.group(4) else None,
    }
case_names = [case["name"] for case in cases]
passed_names = sorted(
    case["name"] for case in cases if case["status"] == "ok"
)
result_lines = [
    line for line in raw.splitlines() if line.startswith("test result:")
]
all_passed = (
    bool(cases)
    and len(cases) == expected
    and len(set(case_names)) == expected
    and all(case["status"] == "ok" for case in cases)
    and summary is not None
    and len(result_lines) == 1
    and summary["result"] == "ok"
    and summary["passed"] == expected
    and summary["failed"] == 0
    and (summary["ignored"] == 0 or summary["ignored"] is None)
)
payload = {
    "schema": "ferun.scenario-one.fixture-test-result/v1",
    "expected_ignored_cases": expected,
    "observed_ignored_case_count": len(cases),
    "observed_ignored_case_names": sorted(case_names),
    "observed_ignored_case_names_distinct": len(set(case_names)),
    "passed_case_names": passed_names,
    "case_statuses": {case["name"]: case["status"] for case in cases},
    "result_lines": len(result_lines),
    "summary": summary,
    "all_expected_ignored_cases_passed": bool(all_passed),
}
open(sys.argv[4], "w", encoding="utf-8").write(
    json.dumps(payload, indent=2, sort_keys=True) + "\n"
)
summary = payload["summary"] or {}
print(f"{summary.get('result') or 'none'} "
      f"{int(summary.get('passed') or 0)} "
      f"{int(summary.get('failed') or 0)} "
      f"{str(payload['all_expected_ignored_cases_passed']).lower()} "
      f"{payload['observed_ignored_case_count']}")
PY
)"
        read -r fixture_result_word fixture_tests_passed \
          fixture_tests_failed fixture_cases_ok fixture_case_count \
          <<< "$fixture_test_result"
        fixture_positive_evidence="false"
        if [ "$fixture_result_word" = "ok" ] && \
           [ "$fixture_cases_ok" = "true" ]; then
          fixture_positive_evidence="true"
        fi
        if [ "$fixture_rc" -eq 0 ] && [ "$fixture_positive_evidence" = "true" ]; then
          fixture_status="passed"
          note "hosted_seed_env fixture passed in $fixture_elapsed_ms ms from B $fixture_head (tests passed=$fixture_tests_passed, required ignored cases=$fixture_case_count/$fixture_case_count)."
        elif [ "$fixture_rc" -ne 0 ]; then
          fixture_status="failed"
          fixture_reason="hosted_seed_env exited $fixture_rc"
          note "hosted_seed_env fixture failed with exit $fixture_rc; raw stdout/stderr retained."
        else
          fixture_status="not_run"
          fixture_reason="cargo exited 0 but the required $FIXTURE_EXPECTED_IGNORED_CASES ignored hosted_seed_env cases did not all pass (observed $fixture_case_count, all ok=$fixture_cases_ok)"
          note "fixture not run: $fixture_reason; raw output retained."
        fi
      fi
    fi
    if [ "$fixture_volume_ok" -ne 1 ] && [ -z "$fixture_reason" ]; then
      fixture_reason="fixture volume setup failed without a specific reason"
    fi
  if [ "$fixture_status" = "not_run" ]; then
    note "fixture not run: ${fixture_reason:-unknown reason}; direct alternative: dispatch the same fixture on a dedicated larger-headroom runner; no fixture result is claimed here."
  fi
  fixture_paths_guard_end
  if [ "$fixture_measured_df_delta" -ne 0 ]; then
    note "fixture measured-mount df changed by $fixture_measured_df_delta KiB during the fixture child; recorded evidence; this is asserted separately outside the measured APFS."
  fi
  run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR/fixture.json" "$fixture_status" "$fixture_reason" \
    "$fixture_rc" "$fixture_elapsed_ms" "$A_SRC" "$fixture_head" \
    "$A_SRC/tests/hosted_seed_env.rs" "$STOCK_CARGO" "$STOCK_RUSTC" \
    "$STOCK_RUSTDOC" "$FIXTURE_MOUNT" "$FIXTURE_IMAGE_SIZE" \
    "$REPORT_DIR/fixture/stdout.log" "$REPORT_DIR/fixture/stderr.log" \
    "$fixture_parse_json" "$fixture_test_result" "$fixture_positive_evidence" \
    "$fixture_tests_passed" "$fixture_tests_failed" "$fixture_clone" \
    "$MOUNT" "$fixture_measured_used_before" "$fixture_measured_used_after" \
    "$fixture_measured_df_delta" <<'PY'
import json, os, sys
(out, status, reason, rc, elapsed, src, head, test_path, cargo, rustc,
 rustdoc, fixture_mount, image_size, stdout_path, stderr_path,
 test_result_detail_path, test_result, positive, tests_passed, tests_failed,
 clone_probe, measured_mount, measured_before, measured_after,
 measured_delta) = sys.argv[1:26]
try:
    detail = json.load(open(test_result_detail_path, encoding="utf-8"))
except Exception:
    detail = {}
if not isinstance(detail, dict):
    detail = {}
payload = {
    "schema": "ferun.scenario-one.fixture/v1",
    "status": status,
    "reason": reason or None,
    "passed": status == "passed",
    "run": status in ("passed", "failed"),
    "invoked": str(rc).isdigit(),
    "exit_code": int(rc) if str(rc).isdigit() else None,
    "elapsed_ms": int(elapsed) if str(elapsed).isdigit() else None,
    "test_result": test_result,
    "test_result_detail": detail,
    "positive_test_evidence": positive == "true",
    "expected_ignored_cases": (
        int(detail.get("expected_ignored_cases") or 0) if detail else 0
    ),
    "observed_ignored_cases": (
        int(detail.get("observed_ignored_case_count") or 0) if detail else 0
    ),
    "ignored_case_names": detail.get("observed_ignored_case_names") or [],
    "ignored_case_names_distinct": (
        int(detail.get("observed_ignored_case_names_distinct") or 0)
    ),
    "ignored_case_statuses": detail.get("case_statuses") or {},
    "test_result_summary": detail.get("summary") or {},
    "all_expected_ignored_cases_passed": (
        bool(detail.get("all_expected_ignored_cases_passed"))
    ),
    "tests_passed": int(tests_passed) if str(tests_passed).isdigit() else 0,
    "tests_failed": int(tests_failed) if str(tests_failed).isdigit() else 0,
    "source_dir": src,
    "checked_out_head": head,
    "test_path": test_path,
    "test_exists": os.path.isfile(test_path),
    "command": ["cargo", "test", "--locked",
                "--test", "hosted_seed_env", "--", "--ignored", "--nocapture"],
    "cwd": src,
    "toolchain": {"cargo": cargo, "rustc": rustc, "rustdoc": rustdoc,
                  "rustup_home": None, "rustup_toolchain": None,
                  "absolute_no_proxy_dispatch": True},
    "separate_apfs": {"mount": fixture_mount, "requested_size": image_size,
                      "clone_probe": clone_probe},
    "environment_reused_from_measured": True,
    "environment_overrides": ["HOME", "CARGO_HOME", "TMPDIR", "TMP", "TEMP",
                              "CARGO_TARGET_DIR"],
    "stdout_path": stdout_path,
    "stderr_path": stderr_path,
    "stdout_exists": os.path.isfile(stdout_path),
    "stderr_exists": os.path.isfile(stderr_path),
    "benchmark_paths_contaminated": False,
    "environment_additions": ["FERUN_HOSTED_TEST_VOLUME", "FERUN_TEST_CARGO"],
    "test_volume_env": {"FERUN_HOSTED_TEST_VOLUME": fixture_mount,
                        "FERUN_TEST_CARGO": cargo},
    "measured_mount": measured_mount,
    "measured_mount_used_kib_before": (
        int(measured_before) if str(measured_before).isdigit() else None
    ),
    "measured_mount_used_kib_after": (
        int(measured_after) if str(measured_after).isdigit() else None
    ),
    "measured_mount_used_kib_delta": (
        int(measured_delta) if str(measured_delta).lstrip("-").isdigit()
        else None
    ),
    "measured_mount_unchanged_during_fixture": (
        str(measured_delta).isdigit() and int(measured_delta) == 0
    ),
    "not_run_alternative": (
        "Re-run on a dedicated larger-headroom runner with the reviewed B commit "
        "that contains tests/hosted_seed_env.rs; no fixture result is claimed when "
        "status is not_run."
    ) if status == "not_run" else None,
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

  if [ "$fixture_status" != "passed" ]; then
    tail -n 160 "$REPORT_DIR/fixture/stderr.log" || true
    fail_arm "hosted_seed_env fixture not passed (status=$fixture_status, exit=${fixture_rc}, reason=${fixture_reason:-none}); four actual passing ignored cases required, benchmark evidence retained"
  fi

}

# Formal Ferun fixtures run only in the formal phase.  ferun-members keeps all
# four exact hosted regressions: the four seed/Fresh/LLDB-backtrace cases, the
# real incremental eviction, the loose-object eviction, and the real
# typed-outcome maintenance case.  Both Ferun arms additionally run the exact
# hosted_gc_modern fixture once because it supplies the real nonempty audit and
# captured gc stdout for the unknown-action negative control.  Preflight also
# runs hosted_gc_modern in every Ferun cell and keeps its split seed/loose or
# modern/maintenance fixture responsibilities.
if [ "$PREFLIGHT" = "0" ] && [ "$ferun_arm" -eq 1 ]; then
  if [ "$ARM" = "ferun-members" ]; then
    run_hosted_seed_env_fixture
  elif [ -z "$FIXTURE_MOUNT" ] ||
    ! mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
    preflight_fixture_volume
  fi
  fixture_integrity_begin "formal-$ARM"
  formal_fixture_measured_apfs_before="$FIXTURE_INTEGRITY_DF_BEFORE"
  run_hosted_gc_modern_fixture formal
  run_hosted_gc_loose_fixture
  if [ "$ARM" = "ferun-members" ]; then
    run_hosted_maintenance_fixture
  fi
  fixture_integrity_end
  formal_fixture_measured_apfs_after="$FIXTURE_INTEGRITY_DF_AFTER"
  [ "$formal_fixture_measured_apfs_before" = "$formal_fixture_measured_apfs_after" ] ||
    fail_arm "formal hosted fixtures changed the measured APFS by $((formal_fixture_measured_apfs_after - formal_fixture_measured_apfs_before)) KiB after final df; fixtures must stay outside the measured volume"
  run_hosted_gc_modern_negative_control formal
fi

# Preflight evidence gate.  It reuses the exact same validator and hosted
# fixtures as formal runs.  Measured maintenance zero is structured evidence,
# not a failure; positive loose-object proof comes from the real
# hosted_gc_loose fixture (once per Ferun cell), and on + ferun-members also
# requires the real hosted_gc_modern evict-incremental fixture.
if [ "$PREFLIGHT" = "1" ]; then
  require_modern=false
  require_seed=false
  require_loose_fixture=false
  negative_control_required=false
  modern_fixture_required=false
  if [ "$ARM" = "ferun-members" ] && [ "$INCREMENTAL_MODE" = "ci" ]; then
    require_seed=true
  fi
  if [ "$ARM" = "ferun-members" ] && [ "$INCREMENTAL_MODE" = "on" ]; then
    require_modern=true
  fi
  if [ "$ferun_arm" -eq 1 ]; then
    negative_control_required=true
    require_loose_fixture=true
  fi
  if [ "$require_modern" = "true" ] ||
    [ "$negative_control_required" = "true" ]; then
    modern_fixture_required=true
  fi
  preflight_fixtures_required=false
  if [ "$require_seed" = "true" ]; then
    preflight_fixture_budget_required "hosted_seed_env" 120
    rm -f "$REPORT_DIR/fixture.json"
    run_hosted_seed_env_fixture
    seed_status="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status") or "missing")' "$REPORT_DIR/fixture.json" 2>/dev/null || echo missing)"
    if [ "$seed_status" != "passed" ]; then
      tail -n 160 "$REPORT_DIR/fixture/stderr.log" || true
      fail_arm "hosted_seed_env preflight fixture evidence not passed (status=$seed_status); no skip is a pass"
    fi
  fi
  if [ "$require_loose_fixture" = "true" ] ||
    [ "$modern_fixture_required" = "true" ] ||
    [ "$require_modern" = "true" ]; then
    preflight_fixtures_required=true
    # The seed fixture creates its own dedicated volume; otherwise create the
    # fixture volume before the shared integrity window begins.
    if [ -z "$FIXTURE_MOUNT" ] ||
      ! mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
      preflight_fixture_budget_required "fixture volume" 90
      preflight_fixture_volume
    fi
    fixture_integrity_begin "preflight-$ARM"
    preflight_measured_apfs_before="$FIXTURE_INTEGRITY_DF_BEFORE"
  fi
  if [ "$require_loose_fixture" = "true" ]; then
    preflight_fixture_budget_required "hosted_gc_loose" 90
    rm -f "$REPORT_DIR/fixture-gc-loose.json"
    run_hosted_gc_loose_fixture
    loose_status="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status") or "missing")' "$REPORT_DIR/fixture-gc-loose.json" 2>/dev/null || echo missing)"
    loose_proof="$("$PYTHON" -c 'import json,sys; print(str(json.load(open(sys.argv[1])).get("proof_supported")).lower())' "$REPORT_DIR/fixture-gc-loose.json" 2>/dev/null || echo false)"
    if [ "$loose_status" != "passed" ] || [ "$loose_proof" != "true" ]; then
      tail -n 160 "$REPORT_DIR/fixture-gc-loose.stderr.log" || true
      fail_arm "hosted_gc_loose preflight fixture evidence not passed (status=$loose_status, proof=$loose_proof); no skip is a pass"
    fi
  fi
  if [ "$modern_fixture_required" = "true" ]; then
    preflight_fixture_budget_required "hosted_gc_modern" 90
    run_hosted_gc_modern_fixture preflight
    modern_status="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status") or "missing")' "$REPORT_DIR/fixture-gc-modern.json" 2>/dev/null || echo missing)"
    if [ "$modern_status" != "passed" ]; then
      tail -n 160 "$REPORT_DIR/preflight-negative-control/fixture-gc-modern.stderr.log" || true
      fail_arm "${HOSTED_GC_MODERN_TEST} preflight fixture evidence not passed (status=$modern_status); no skip is a pass"
    fi
  fi
  if [ "$require_modern" = "true" ]; then
    preflight_fixture_budget_required "hosted_maintenance" 90
    rm -f "$REPORT_DIR/fixture-maintenance.json"
    run_hosted_maintenance_fixture
    maintenance_status="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status") or "missing")' "$REPORT_DIR/fixture-maintenance.json" 2>/dev/null || echo missing)"
    if [ "$maintenance_status" != "passed" ]; then
      tail -n 160 "$REPORT_DIR/fixture-maintenance.stderr.log" || true
      fail_arm "${HOSTED_MAINTENANCE_TEST} preflight fixture evidence not passed (status=$maintenance_status); no skip is a pass"
    fi
  fi
  if [ "$preflight_fixtures_required" = "true" ]; then
    fixture_integrity_end
    preflight_measured_apfs_after="$FIXTURE_INTEGRITY_DF_AFTER"
    [ "$preflight_measured_apfs_before" = "$preflight_measured_apfs_after" ] ||
      fail_arm "preflight hosted fixtures changed the measured APFS by $((preflight_measured_apfs_after - preflight_measured_apfs_before)) KiB after final df; fixtures must stay outside the measured volume"
  fi
  # Unknown-action negative control for every Ferun arm in this preflight
  # phase.  It runs after the kept hosted_gc_modern fixture and before the
  # evidence gate so the gate can require its real baseline/replay fields.
  if [ "$negative_control_required" = "true" ]; then
    run_hosted_gc_modern_negative_control preflight
  fi
  run_before_preflight_reserve "$PYTHON" - "$REPORT_DIR" "$ARM" "$INCREMENTAL_MODE" "$WORKTREES" \
    "$require_modern" "$require_seed" \
    "$require_loose_fixture" "$negative_control_required" \
    <<'PY' || fail_arm "preflight scoped GC evidence gate failed"
import glob, json, os, sys
(report_dir, arm, mode, worktrees, require_modern,
 require_seed, require_loose_fixture,
 negative_control_required) = sys.argv[1:9]
require_modern = require_modern == "true"
require_seed = require_seed == "true"
require_loose_fixture = require_loose_fixture == "true"
negative_control_required = negative_control_required == "true"
negative_control = None
negative_control_path = os.path.join(
    report_dir, "preflight-negative-control", "negative-control.json"
)
if os.path.isfile(negative_control_path):
    with open(negative_control_path, encoding="utf-8") as stream:
        negative_control = json.load(stream)
negative_control_ok = bool(
    negative_control and negative_control.get("ok") is True
)
if negative_control_required and not negative_control_ok:
    raise SystemExit(
        "preflight Ferun cell requires a successful unknown-action negative "
        f"control from the kept hosted_gc_modern fixture; got {negative_control}"
    )
rows = []
audit_counts = {}
report_counts = {}
evidence_ok = True
removed_total = 0
for path in sorted(glob.glob(os.path.join(report_dir, "gc", "gc-*.json"))):
    with open(path, encoding="utf-8") as stream:
        record = json.load(stream)
    counts = record.get("action_counts") or {}
    reports = record.get("report_action_counts") or {}
    for name, count in counts.items():
        audit_counts[name] = audit_counts.get(name, 0) + int(count)
    for name, count in reports.items():
        report_counts[name] = report_counts.get(name, 0) + int(count)
    evidence_ok = evidence_ok and bool(record.get("evidence_ok"))
    removed_total += int(record.get("removed") or 0)
    rows.append({
        "index": record.get("index"),
        "worktree": record.get("worktree"),
        "maintenance_impl": record.get("maintenance_impl"),
        "exit_code": record.get("exit_code"),
        "evidence_ok": bool(record.get("evidence_ok")),
        "removed": int(record.get("removed") or 0),
        "structured_zero": bool(record.get("structured_zero")),
        "loose_object_zero_reason": record.get(
            "loose_object_diagnostic_zero_reason"
        ),
        "loose_object_nlink_histogram": (
            record.get("loose_object_diagnostic") or {}
        ).get("nlink_histogram"),
        "audit_action_counts": counts,
        "report_action_counts": reports,
    })
modern = None
modern_path = os.path.join(report_dir, "fixture-gc-modern.json")
if os.path.isfile(modern_path):
    with open(modern_path, encoding="utf-8") as stream:
        modern = json.load(stream)
loose_fixture = None
loose_fixture_path = os.path.join(report_dir, "fixture-gc-loose.json")
if os.path.isfile(loose_fixture_path):
    with open(loose_fixture_path, encoding="utf-8") as stream:
        loose_fixture = json.load(stream)
loose = int(audit_counts.get("remove-loose-object") or 0)
incremental = int(audit_counts.get("evict-incremental") or 0)
modern_ok = bool(modern and modern.get("status") == "passed"
                 and modern.get("proof_supported") is True)
loose_fixture_ok = bool(
    loose_fixture and loose_fixture.get("status") == "passed"
    and loose_fixture.get("proof_supported") is True
)
if not rows and arm in ("ferun", "ferun-members"):
    raise SystemExit("preflight Ferun cell has no actual maintenance GC records")
if require_loose_fixture and not loose_fixture_ok:
    raise SystemExit(
        "preflight Ferun cell requires the real hosted_gc_loose positive "
        f"loose-object proof; status={(loose_fixture or {}).get('status')}"
    )
if require_modern and not modern_ok:
    raise SystemExit(
        "preflight on ferun-members requires the exact hosted_gc_modern "
        f"evict-incremental/fixture proof; status={(modern or {}).get('status')}"
    )
payload = {
    "schema": "ferun.scenario-one.preflight-evidence/v1",
    "phase": "preflight",
    "arm": arm,
    "incremental_mode": mode,
    "worktrees": int(worktrees),
    "validator": "--gc-evidence (same shared GC_EVIDENCE_PY)",
    "gc_records": rows,
    "evidence_ok": evidence_ok,
    "removed_total": removed_total,
    "audit_action_counts": audit_counts,
    "report_action_counts": report_counts,
    "require_modern": require_modern,
    "require_seed": require_seed,
    "require_loose_fixture": require_loose_fixture,
    "loose_audit_action_count": loose,
    "incremental_audit_action_count": incremental,
    "hosted_gc_modern": modern,
    "hosted_gc_modern_passed": modern_ok,
    "hosted_gc_loose": loose_fixture,
    "hosted_gc_loose_passed": loose_fixture_ok,
    "negative_control_required": negative_control_required,
    "negative_control": negative_control,
    "negative_control_ok": negative_control_ok,
    "hosted_seed_env": (
        json.load(open(os.path.join(report_dir, "fixture.json"), encoding="utf-8"))
        if os.path.isfile(os.path.join(report_dir, "fixture.json")) else None
    ),
}
with open(os.path.join(report_dir, "preflight-evidence.json"), "w",
          encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
print(json.dumps({
    "audit_action_counts": audit_counts,
    "report_action_counts": report_counts,
    "removed_total": removed_total,
    "evidence_ok": evidence_ok,
    "hosted_gc_modern_passed": modern_ok,
    "negative_control_ok": negative_control_ok,
}, sort_keys=True))
PY
fi


# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Recipient debug provenance (ferun-members only; after the benchmark final df)
#
# This is a diagnostic, not a benchmark phase.  It reads only the actual wt-1
# build-1.json / raw build-1.jsonl / package-index-1.json, links two tiny
# external callers against the exact .rlibs those units name, asserts the
# linked CU belongs to those actual units through dwarfdump, and reports
# whether an absolute recipient file:line breakpoint actually stops (never
# resolve-only), the displayed path, and explicit no-hit/no-source.  The donor
# worktree is then removed inside the script's disposable hosted APFS and the
# same probes are repeated.  It never runs cargo, never rebuilds a selected
# artifact, and never rewrites the original manifests/config/source.
# ---------------------------------------------------------------------------
run_recipient_debug_provenance() {
  # ferun-members is the strict cell; fork is the matching observational
  # before/after control.  Both use the exact same actual-build selection,
  # plain CLI LLDB probe and verified donor removal.
  if [ "$ARM" != "ferun-members" ] && [ "$ARM" != "fork" ]; then
    return 0
  fi
  if [ "$PREFLIGHT" = "1" ]; then
    note "recipient debug provenance skipped in preflight: the formal-only LLDB diagnostic is not a preflight pass and no formal acceptance is claimed."
    return 0
  fi
  if [ "$INCREMENTAL_MODE" != "on" ]; then
    note "recipient debug provenance skipped: the C debugger observation runs only in the 'on' incremental ferun-members cell and its fork observational control (current mode=$INCREMENTAL_MODE)."
    return 0
  fi
  local out_json="$REPORT_DIR/recipient-debug-provenance.json"
  local prov_dir="$REPORT_DIR/provenance"
  local rc=0
  mkdir -p "$prov_dir"
  FERUN_SCENARIO_INSTALL_REUSE_FLAG="${INSTALL_REUSE_FLAG:-}" \
  "$PYTHON" - "$ARM" "$GIT_ROOT/wt-1" "$GIT_ROOT/wt-0" "$GIT_DIR" \
    "$STOCK_RUSTC" "$prov_dir" "$out_json" \
    "$REPORT_DIR/builds/build-1.json" "$RAW_DIR/logs/build-1.jsonl" \
    "$REPORT_DIR/builds/package-index-1.json" \
    "$(command -v dwarfdump 2>/dev/null || true)" \
    "$(command -v lldb 2>/dev/null || true)" \
    "$MOUNT" "$BASE" \
    "${FINAL_USED_KIB:-}" "$LEPTOS_COMMIT" "$INCREMENTAL_MODE" <<'PY' || rc=$?
"""External recipient debug-provenance diagnostic for scenario-one ferun-members.

Runs only after the benchmark final df.  It reads the actual wt-1 Cargo build
JSON, links two tiny external callers against the exact .rlibs that JSON names,
asserts the linked CU belongs to those units, and reports the selected function
file/line, the dwarfdump comp_dir, and whether an absolute recipient file:line
breakpoint actually stops (never resolve-only), with the displayed path or an
explicit no-hit/no-source.  The donor is then removed inside the script's owned
disposable APFS and the same diagnostics are repeated without rewriting the
selected artifacts.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import traceback

SCHEMA = "ferun.scenario-one.recipient-debug-provenance/v1"
SELECTION_SCHEMA = "ferun.scenario-one.recipient-debug-selection/v1"
LEPTOS_REPO = "https://github.com/leptos-rs/leptos.git"
LEPTOS_TAG = "v0.8.12"

SPECS = [
    {
        "label": "fresh-hydration_context",
        "kind": "fresh",
        "crate": "hydration_context",
        "rel": "hydration_context/src/lib.rs",
        "line": 50,
        "line_text": "SerializedDataId(id)",
        "function": "hydration_context::SerializedDataId::new",
        "call_expression": "hydration_context::SerializedDataId::new(7usize)",
        "expect_fresh": True,
        "main_rs": (
            "fn main() {\n"
            "    let value = hydration_context::SerializedDataId::new(7usize);\n"
            '    println!("PROVENANCE_CALLED unit=fresh-hydration_context value={}", '
            "value.into_inner());\n"
            "}\n"
        ),
    },
    {
        "label": "rebuilt-reactive_stores",
        "kind": "rebuilt",
        "crate": "reactive_stores",
        "rel": "reactive_stores/src/path.rs",
        "line": 32,
        "line_text": "Self(Vec::new())",
        "function": "reactive_stores::StorePath::new",
        "call_expression": "reactive_stores::StorePath::new()",
        "expect_fresh": False,
        "main_rs": (
            "fn main() {\n"
            "    let value = reactive_stores::StorePath::new();\n"
            '    println!("PROVENANCE_CALLED unit=rebuilt-reactive_stores len={}", '
            "value.len());\n"
            "}\n"
        ),
    },
]


def now_ms():
    return time.time_ns() // 1_000_000


def write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(tmp, path)


def read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tail_text(path, limit=4000):
    try:
        with open(path, encoding="utf-8", errors="replace") as stream:
            data = stream.read()
    except OSError as err:
        return f"<unreadable {path}: {err}>"
    return data[-limit:]


def real(path):
    try:
        return os.path.realpath(path)
    except OSError:
        return os.path.abspath(path)


def under(path, root):
    if not isinstance(path, str) or not path:
        return False
    left = real(path)
    right = real(root)
    if right == os.sep:
        return left.startswith(os.sep)
    return left == right or left.startswith(right + os.sep)


def scope_of(path, wt1, donor):
    if not isinstance(path, str) or not path:
        return "missing"
    if under(path, wt1):
        return "recipient"
    if under(path, donor):
        return "donor"
    return "other"


def clean_env(prov_dir):
    env = dict(os.environ)
    for key in (
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_BUILD_DIR",
        "SCCACHE_DIR",
        "SCCACHE_CACHE_SIZE",
        "CARGO_INCREMENTAL",
        "RUSTC_BOOTSTRAP",
        "FERUN_HOSTED_TRIAL",
    ):
        env.pop(key, None)
    home = os.path.join(prov_dir, "home")
    tmp = os.path.join(prov_dir, "tmp")
    os.makedirs(home, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    env["HOME"] = home
    env["TMPDIR"] = tmp
    env["TMP"] = tmp
    env["TEMP"] = tmp
    env["NO_COLOR"] = "1"
    env["CI"] = "1"
    return env


def du_kib(path):
    if not os.path.isdir(path):
        return None
    try:
        proc = subprocess.run(
            ["du", "-sk", path],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        return int(proc.stdout.split()[0])
    except (IndexError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Pure probe evidence: an exact hit is a stop at the exact recipient file:line
# with rendered source and the expected line text.  Nothing below converts a
# shifted stop, an empty render, a resolve-only result or a tool failure into a
# hit.  The A gate needs that exact evidence for the same selected probes both
# before and after donor removal.
# ---------------------------------------------------------------------------


def probe_evidence(probe):
    probe = probe or {}
    exact = bool(
        probe.get("stopped_at_requested_line")
        and probe.get("source_available")
        and probe.get("expected_line_in_rendered_excerpt")
    )
    return {
        "exact_recipient_stop_with_source_and_expected_line": exact,
        "stopped_at_requested_line": bool(probe.get("stopped_at_requested_line")),
        "source_rendered": bool(probe.get("source_available")),
        "expected_line_in_rendered_excerpt": bool(
            probe.get("expected_line_in_rendered_excerpt")
        ),
        "status": probe.get("status"),
        "stopped": bool(probe.get("stopped")),
        "bp_moved": bool(probe.get("bp_moved")),
        "no_source": bool(probe.get("no_source")),
        "resolved_only": bool(probe.get("resolved_only")),
        "no_hit": bool(probe.get("no_hit")),
        "caller_completed": bool(probe.get("caller_completed")),
        "caller_marker": probe.get("program_marker"),
    }


def exact_hit(unit, phase):
    return probe_evidence((unit.get(phase) or {}).get("recipient_breakpoint"))


def before_after_gate(by_unit):
    values = list(by_unit.values())
    key = "exact_recipient_stop_with_source_and_expected_line"
    phase1 = [
        bool(value.get("phase1_donor_present", {}).get(key)) for value in values
    ]
    phase2 = [
        bool(value.get("phase2_donor_removed", {}).get(key)) for value in values
    ]
    return {
        "requirement": (
            "exact recipient file:line stop with rendered source and the "
            "expected line text for the same selected probes both before and "
            "after donor removal"
        ),
        "unit_count": len(values),
        "phase1_exact_hits": sum(1 for hit in phase1 if hit),
        "phase2_exact_hits": sum(1 for hit in phase2 if hit),
        "all_selected_probes_hit_both_phases": bool(values)
        and all(phase1)
        and all(phase2),
        "any_phase1_exact_hit_with_source": any(phase1),
        "any_phase2_exact_hit_with_source": any(phase2),
    }


def treatment_verification(arm, install_reuse_flag, a_mapping_mode, control,
                           gate_passed):
    # A6 is the measured ferun-members arm that actually installed the exact
    # --reuse-members flag; the default install is cold.  Verification also
    # needs the explicit mapping switch and the complete before/after gate.
    # Mapping-off evidence can be reported but never verifies A6.
    enabled = bool(
        arm == "ferun-members" and install_reuse_flag == "--reuse-members"
    )
    verified = bool(
        enabled
        and a_mapping_mode == "on"
        and not control
        and gate_passed
    )
    return {
        "enabled": enabled,
        "verified": verified,
        "gate_passed": bool(gate_passed),
        "install_reuse_flag": install_reuse_flag or None,
        "measured_member_arm_opted_in": enabled,
        "a_mapping_mode": a_mapping_mode,
        "reason": (
            "A6 is verified only by the measured ferun-members install that "
            "actually passed the explicit --reuse-members flag, with A mapping "
            "on and the full before/after exact recipient stop gate."
            if verified else
            "A6 is enabled only by the explicit --reuse-members install flag "
            "on the measured ferun-members arm; mapping-off evidence or a "
            "before/after miss never verifies it."
        ),
    }


def probe_stop_class(probe):
    probe = probe or {}
    if probe.get("status") == "skipped":
        return "skipped"
    if probe.get("tool_failure") or probe.get("status") in (
        "tool_failure", "not_run"
    ):
        return "tool_failure"
    if probe_evidence(probe)[
        "exact_recipient_stop_with_source_and_expected_line"
    ]:
        return "exact_hit"
    if probe.get("stopped"):
        if not probe.get("stopped_at_requested_line"):
            return "stopped_unexpected_line"
        if not probe.get("source_available"):
            return "stopped_no_source"
        return "stopped_unexpected_source"
    if probe.get("no_hit") and probe.get("caller_completed"):
        return "no_hit"
    return "incomplete"


def classify_fork_status(probes):
    classes = [
        value for value in (probe_stop_class(probe) for probe in probes if probe)
        if value != "skipped"
    ]
    if not classes:
        return "observational_incomplete"
    if "tool_failure" in classes:
        return "observational_tool_failure"
    if "exact_hit" in classes:
        return "observational_hit"
    if all(value == "no_hit" for value in classes):
        return "observational_no_hit"
    if "stopped_unexpected_line" in classes:
        return "observational_stopped_unexpected_line"
    if "stopped_no_source" in classes:
        return "observational_stopped_no_source"
    if "stopped_unexpected_source" in classes:
        return "observational_stopped_unexpected_source"
    return "observational_incomplete"


def selected_probes(units):
    probes = []
    for unit in units:
        if (unit.get("compile") or {}).get("status") != "compiled":
            continue
        for phase_key in ("phase1", "phase2"):
            phase = unit.get(phase_key) or {}
            for probe_key in (
                "recipient_breakpoint", "recorded_path_breakpoint"
            ):
                probe = phase.get(probe_key) or {}
                if not probe or probe.get("status") == "skipped":
                    continue
                probes.append(probe)
    return probes


def summarize_probes(probes):
    counts = {}
    for probe in probes:
        value = probe_stop_class(probe)
        counts[value] = counts.get(value, 0) + 1
    return {
        "counts": counts,
        "exact_hits": counts.get("exact_hit", 0),
        "genuine_caller_completed_no_hits": counts.get("no_hit", 0),
        "real_stops": {
            "unexpected_line": counts.get("stopped_unexpected_line", 0),
            "no_source": counts.get("stopped_no_source", 0),
            "unexpected_source": counts.get("stopped_unexpected_source", 0),
        },
        "all_genuine_caller_completed_misses": bool(counts)
        and set(counts) == {"no_hit"},
    }


# ---------------------------------------------------------------------------
# Selection: actual JSON units only
# ---------------------------------------------------------------------------


class SelectionError(Exception):
    pass


class InsufficientSplit(Exception):
    """The actual JSON did not yield one Fresh and one recompiled unit."""

    def __init__(self, message, kinds):
        super().__init__(message)
        self.kinds = kinds


def require(condition, message):
    if not condition:
        raise SelectionError(message)


def select_units(ctx):
    build_path = ctx["build_json"]
    jsonl_path = ctx["build_jsonl"]
    index_path = ctx["package_index"]
    wt1 = ctx["wt1"]
    control = bool(ctx.get("control"))

    build = read_json(build_path)
    require(
        build.get("schema") == "ferun.scenario-one.build/v1",
        "wt-1 build record is not ferun.scenario-one.build/v1",
    )
    require(
        build.get("index") == 1,
        f"wt-1 build record index is {build.get('index')!r}, expected 1",
    )
    require(
        real(str(build.get("worktree") or "")) == real(wt1),
        "wt-1 build record does not belong to the actual recipient worktree",
    )
    metadata = build.get("metadata") or {}
    require(
        metadata.get("workspace_root_matches") is True,
        "wt-1 locked offline metadata workspace root does not match the worktree",
    )
    if control:
        # The fork control observes whichever actual fresh/rebuilt unit the
        # factory build produced; it never fabricates a split.
        require(
            int(build.get("fresh_local") or 0) > 0
            or int(build.get("compiled_local") or 0) > 0,
            "fork control build record has no local Cargo unit to observe",
        )
    else:
        require(
            int(build.get("fresh_local") or 0) > 0,
            "wt-1 build record has no local Cargo Fresh unit",
        )
        require(
            int(build.get("compiled_local") or 0) > 0,
            "wt-1 build record has no local recompiled unit",
        )

    package_index = read_json(index_path)
    packages = {
        str(package.get("id")): package
        for package in (package_index.get("packages") or [])
    }

    artifacts = {}
    search_dirs = set()
    with open(jsonl_path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                message = json.loads(line)
            except Exception:
                continue
            if message.get("reason") != "compiler-artifact":
                continue
            package_id = str(message.get("package_id") or "")
            artifacts.setdefault(package_id, []).append(message)
            for name in message.get("filenames") or []:
                if isinstance(name, str) and os.path.isabs(name):
                    parent = os.path.dirname(name)
                    if parent and os.path.isdir(parent):
                        search_dirs.add(parent)

    units = []
    skipped_specs = []

    def select_one(spec):
        crate = spec["crate"]
        matches = [
            package_id
            for package_id in packages
            if f"/{crate}#" in package_id
        ]
        require(
            len(matches) == 1,
            f"{crate}: expected exactly one exact package id in the locked "
            f"package index, found {len(matches)}",
        )
        package_id = matches[0]
        package = packages[package_id]
        require(
            package.get("kind") == "local",
            f"{crate}: package index source kind is {package.get('kind')!r}, not local",
        )
        manifest = package.get("manifest_path")
        require(
            isinstance(manifest, str) and os.path.isabs(manifest) and under(manifest, wt1),
            f"{crate}: exact package manifest is not under the recipient worktree",
        )
        require(
            os.path.isfile(manifest),
            f"{crate}: exact package manifest does not exist: {manifest}",
        )

        libs = []
        for message in artifacts.get(package_id) or []:
            target = message.get("target") or {}
            kinds = target.get("kind") or []
            rlibs = [
                name
                for name in (message.get("filenames") or [])
                if isinstance(name, str) and name.endswith(".rlib")
            ]
            if "lib" in kinds and len(rlibs) == 1:
                libs.append((message, rlibs[0]))
        require(
            len(libs) == 1,
            f"{crate}: expected exactly one local lib artifact in the actual "
            f"build-1.jsonl, found {len(libs)}",
        )
        message, rlib = libs[0]
        fresh = message.get("fresh")
        require(
            isinstance(fresh, bool),
            f"{crate}: build JSON compiler-artifact fresh field is not boolean",
        )
        expected_fresh = spec.get("expect_fresh")
        require(
            isinstance(expected_fresh, bool),
            f"{crate}: SPECS entry has no boolean expect_fresh requirement",
        )
        if not control:
            require(
                fresh == expected_fresh,
                f"{crate}: actual wt-1 compiler-artifact fresh={fresh!r} but the "
                f"required C case is {spec['label']} fresh={expected_fresh!r}",
            )
        if control:
            # The factory fork may place the actual target outside the
            # worktree (its hard-coded shared target); use the exact absolute
            # path from the actual JSON instead of pretending it is under wt-1.
            require(
                os.path.isabs(rlib),
                f"{crate}: fork control selected rlib is not absolute: {rlib}",
            )
        else:
            require(
                os.path.isabs(rlib) and under(rlib, wt1),
                f"{crate}: selected rlib is not an absolute recipient-worktree path: {rlib}",
            )
        require(os.path.isfile(rlib), f"{crate}: selected rlib does not exist: {rlib}")

        source = os.path.join(wt1, spec["rel"])
        require(
            os.path.isfile(source),
            f"{crate}: selected pinned source file does not exist in wt-1: {source}",
        )
        with open(source, encoding="utf-8", errors="replace") as stream:
            lines = stream.read().splitlines()
        line = int(spec["line"])
        require(
            1 <= line <= len(lines),
            f"{crate}: selected line {line} is outside {spec['rel']}",
        )
        actual_text = lines[line - 1].strip()
        require(
            actual_text == spec["line_text"],
            f"{crate}: pinned source drift at {spec['rel']}:{line}: "
            f"{actual_text!r} != {spec['line_text']!r}",
        )
        require(
            rlib in (message.get("filenames") or []),
            f"{crate}: rlib is not one of the exact filenames in the actual JSON unit",
        )
        search_dirs.add(os.path.dirname(rlib))

        unit = (
            {
                "label": spec["label"],
                "kind": "fresh" if fresh else "rebuilt",
                "expect_fresh": expected_fresh,
                "kind_matches_expected": fresh == expected_fresh,
                "crate": crate,
                "function": spec["function"],
                "call_expression": spec["call_expression"],
                "expected_line_text": spec["line_text"],
                "main_rs": spec["main_rs"],
                "source_rel": spec["rel"],
                "source_abs_recipient": source,
                "line": line,
                "package_id": package_id,
                "package_kind": package.get("kind"),
                "manifest_path": manifest,
                "target_name": (message.get("target") or {}).get("name"),
                "target_kinds": (message.get("target") or {}).get("kind") or [],
                "json_fresh": fresh,
                "rlib": rlib,
                "rlib_matches_json_filenames": True,
                "rlib_sha256_at_selection": sha256_file(rlib),
                "rlib_size_at_selection": os.path.getsize(rlib),
            }
        )
        return unit

    for spec in SPECS:
        try:
            units.append(select_one(spec))
        except SelectionError as err:
            if not control:
                raise
            skipped_specs.append({
                "label": spec["label"],
                "reason": str(err),
            })

    kinds = sorted({unit["kind"] for unit in units})
    if control:
        require(units, "fork control found no actual fresh/rebuilt local unit")
    elif kinds != ["fresh", "rebuilt"]:
        raise InsufficientSplit(
            "the actual wt-1 JSON units did not yield exactly one local Fresh "
            f"and one local recompiled callable; observed kinds={kinds!r}",
            kinds,
        )
    by_label = {unit["label"]: unit for unit in units}
    if not control:
        require(
            by_label["fresh-hydration_context"]["json_fresh"] is True
            and by_label["rebuilt-reactive_stores"]["json_fresh"] is False,
            "the exact C split is not hydration_context=reuse/Fresh and "
            "reactive_stores=recompiled",
        )

    debug_root = os.path.join(wt1, "target", "debug")
    if os.path.isdir(debug_root):
        search_dirs.add(debug_root)

    selection = {
        "schema": SELECTION_SCHEMA,
        "status": "selected",
        "leptos": {
            "repo": LEPTOS_REPO,
            "tag": LEPTOS_TAG,
            "commit": ctx.get("leptos_commit"),
        },
        "arm": ctx["arm"],
        "worktree": wt1,
        "worktree_real": real(wt1),
        "donor": ctx["donor"],
        "donor_real": real(ctx["donor"]),
        "build_record": build_path,
        "build_record_sha256": sha256_file(build_path),
        "raw_jsonl": jsonl_path,
        "raw_jsonl_sha256": sha256_file(jsonl_path),
        "package_index": index_path,
        "package_index_sha256": sha256_file(index_path),
        "build_index": build.get("index"),
        "fresh_local": build.get("fresh_local"),
        "compiled_local": build.get("compiled_local"),
        "workspace_root_matches": metadata.get("workspace_root_matches"),
        "selected_units": units,
        "control": control,
        "skipped_specs": skipped_specs,
        "search_dir_count": len(search_dirs),
        "selection_rule": (
            "exact locked package id + exact compiler-artifact fresh flag "
            "(hydration_context Fresh/reuse, reactive_stores recompiled) + "
            "exact .rlib filename from the actual wt-1 JSON; never path-prefix "
            "guessing"
            if not control else
            "fork observational control: exact locked package id + exact "
            "compiler-artifact fresh flag as actually observed (the factory "
            "split need not match the ferun-members split) + exact .rlib "
            "filename from the actual wt-1 JSON; never path-prefix guessing"
        ),
    }
    ctx["selection"] = selection
    ctx["units"] = units
    ctx["search_dirs"] = sorted(search_dirs)
    ctx["build_record"] = build
    return selection


# ---------------------------------------------------------------------------
# Compile the two external callers against the exact recipient rlibs
# ---------------------------------------------------------------------------


def compile_unit(ctx, unit):
    unit_dir = os.path.join(ctx["prov_dir"], "unit-" + unit["label"])
    os.makedirs(unit_dir, exist_ok=True)
    main_path = os.path.join(unit_dir, "main.rs")
    exe = os.path.join(unit_dir, "diagnostic")
    with open(main_path, "w", encoding="utf-8") as stream:
        stream.write(unit["main_rs"])

    argv = [
        ctx["stock_rustc"],
        "--edition",
        "2021",
        "-C",
        "debuginfo=0",
        "-C",
        "metadata=ferun-provenance-" + unit["label"],
        "-C",
        "strip=none",
        "-o",
        exe,
        main_path,
        "--extern",
        f"{unit['crate']}={unit['rlib']}",
    ]
    for directory in ctx["search_dirs"]:
        argv.extend(["-L", f"dependency={directory}"])
        if "/build/" in directory and directory.endswith("/out"):
            argv.extend(["-L", f"native={directory}"])

    log_path = os.path.join(unit_dir, "compile.log")
    env = clean_env(ctx["prov_dir"])
    started = now_ms()
    rc = None
    timed_out = False
    try:
        with open(log_path, "w", encoding="utf-8") as log:
            proc = subprocess.run(
                argv,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
                timeout=1800,
                check=False,
            )
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
    except OSError as err:
        with open(log_path, "a", encoding="utf-8") as log:
            log.write(f"\nspawn error: {err}\n")
    elapsed = now_ms() - started

    compiled = rc == 0 and os.path.isfile(exe) and os.access(exe, os.X_OK)
    unit["compile"] = {
        "status": "compiled" if compiled else "compile_failed",
        "rc": rc,
        "timed_out": timed_out,
        "elapsed_ms": elapsed,
        "exe": exe,
        "exe_exists": os.path.isfile(exe),
        "exe_executable": os.access(exe, os.X_OK),
        "main_rs": main_path,
        "log": log_path,
        "argv": argv,
        "argv_note": (
            "pinned absolute stock rustc; exact actual wt-1 .rlib via --extern; "
            "actual artifact directories via -L dependency/native; output outside "
            "the recipient worktree"
        ),
        "selected_artifact_rebuilt_or_rewritten": False,
        "cargo_invoked": False,
    }
    if compiled:
        unit["compile"]["exe_sha256"] = sha256_file(exe)
        unit["compile"]["exe_size"] = os.path.getsize(exe)
    return compiled


# ---------------------------------------------------------------------------
# dwarfdump: assert the linked CU belongs to the selected actual JSON unit
# ---------------------------------------------------------------------------


def parse_cus(text):
    units = []
    current = None
    for line in text.splitlines():
        if "Compile Unit:" in line:
            if current is not None:
                units.append(current)
            current = {"header": line.strip(), "name": None, "comp_dir": None,
                       "producer": None}
            continue
        if current is None:
            continue
        for attribute, key in (("DW_AT_name", "name"),
                               ("DW_AT_comp_dir", "comp_dir"),
                               ("DW_AT_producer", "producer")):
            if attribute not in line:
                continue
            match = re.search(
                attribute + r"\s*\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)]*))\s*\)",
                line,
            )
            if match and current.get(key) is None:
                # The compile-unit DIE's producer/name/comp_dir are the first
                # occurrences; later DW_AT_name entries belong to namespaces,
                # types and subprograms and must not overwrite the CU name.
                value = next(
                    (group for group in match.groups() if group is not None), ""
                )
                current[key] = value.strip()
    if current is not None:
        units.append(current)
    return units


def absolute_cu_name(cu):
    name = cu.get("name") or ""
    comp_dir = cu.get("comp_dir") or ""
    if name and not os.path.isabs(name):
        return os.path.normpath(os.path.join(comp_dir, name))
    return name


def crate_root_of(cu):
    name = absolute_cu_name(cu)
    if not name:
        return ""
    # rustc 1.100 names a CU `<crate root>/@/<crate>.<hash>-cgu.N`; the
    # crate root before `/@/` is the real source root for the unit.
    return name.split("/@/", 1)[0]


def find_cu(cus, crate):
    def matches(cu):
        name = absolute_cu_name(cu)
        root = crate_root_of(cu)
        return f"/{crate}/src/" in name or f"/{crate}/src/" in root

    candidates = [
        cu for cu in cus
        if matches(cu) and "rustc" in (cu.get("producer") or "").lower()
    ]
    if not candidates:
        candidates = [cu for cu in cus if matches(cu)]
    return candidates


def inspect_cu(ctx, unit, dump_text, dump_path, dump_rc, phase):
    cus = parse_cus(dump_text)
    candidates = find_cu(cus, unit["crate"])
    roots = sorted({
        crate_root_of(cu) for cu in candidates if crate_root_of(cu)
    })
    comp_dirs = sorted({
        cu.get("comp_dir") or "" for cu in candidates
    })
    crate = unit["crate"]

    def root_ok(root):
        return bool(
            root
            and os.path.basename(root) == "lib.rs"
            and os.path.basename(os.path.dirname(os.path.dirname(root))) == crate
        )

    preferred = [cu for cu in candidates if root_ok(crate_root_of(cu))]
    cu = preferred[0] if preferred else (candidates[0] if candidates else None)
    raw_name = cu.get("name") if cu else None
    absolute_name = absolute_cu_name(cu) if cu else None
    crate_root = crate_root_of(cu) if cu else None
    comp_dir = cu.get("comp_dir") if cu else None
    producer = cu.get("producer") if cu else None
    recorded_source = None
    if crate_root:
        recorded_source = os.path.join(
            os.path.dirname(crate_root), os.path.basename(unit["source_rel"])
        )
    crate_dir = (
        os.path.basename(os.path.dirname(os.path.dirname(crate_root)))
        if crate_root else None
    )
    # Multiple CGUs of the same crate are expected and acceptable; distinct
    # crate roots are not (that would mix donor/recipient source in one unit).
    same_root = len(roots) == 1
    dwarfdump_exit_zero = type(dump_rc) is int and dump_rc == 0
    belongs = bool(
        candidates
        and crate_root
        and root_ok(crate_root)
        and same_root
        and "rustc" in (producer or "").lower()
        and dwarfdump_exit_zero
    )
    payload = {
        "phase": phase,
        "dwarfdump": ctx.get("dwarfdump_path"),
        "dump_path": dump_path,
        "dump_rc": dump_rc,
        "dwarfdump_exit_zero": dwarfdump_exit_zero,
        "dwarfdump_status": (
            "ok" if dwarfdump_exit_zero else "dwarfdump_failed"
        ),
        "parse_ok": bool(candidates),
        "cu_count_in_dump": len(cus),
        "matching_cu_dies": len(candidates),
        "distinct_crate_roots": roots,
        "distinct_comp_dirs": comp_dirs,
        "distinct_name_comp_dir_pairs": [
            {"name": (cu.get("name") or ""), "comp_dir": (cu.get("comp_dir") or "")}
            for cu in candidates
        ],
        "cu_name": raw_name,
        "cu_name_absolute": absolute_name,
        "cu_crate_root": crate_root,
        "cu_crate_dir": (
            os.path.dirname(os.path.dirname(crate_root)) if crate_root else None
        ),
        "cu_crate_dir_basename": crate_dir,
        "cu_basename_is_crate_root": bool(
            crate_root and os.path.basename(crate_root) == "lib.rs"
        ),
        "comp_dir": comp_dir,
        "comp_dir_scope": scope_of(comp_dir, ctx["wt1"], ctx["donor"]),
        "cu_scope": scope_of(crate_root, ctx["wt1"], ctx["donor"]),
        "producer": producer,
        "producer_contains_rustc": "rustc" in (producer or "").lower(),
        "recorded_source_for_selected_file": recorded_source,
        "recorded_source_exists": bool(
            recorded_source and os.path.exists(recorded_source)
        ),
        "selected_actual_json_unit": unit["label"],
        "belongs_to_selected_actual_json_unit": belongs,
        "multiple_cgus_same_crate_root": len(roots) == 1 and len(candidates) > 1,
        "notes": [
            "CU identity is matched by the crate root in the actual DWARF CU "
            "name (`<crate root>/@/<crate>.<hash>-cgu.N`), never by the "
            "executable name, directory listing or a path-prefix guess.",
            "The selected rlib was passed to dwarfdump as the exact filename from the "
            "actual wt-1 compiler-artifact JSON.",
            "Several CGUs from the same crate root are accepted; mixed crate "
            "roots are an explicit assertion failure.",
        ],
    }
    if not belongs:
        payload["assertion_error"] = (
            f"no coherent rustc CU crate root for {crate!r} in the selected "
            f"actual rlib; matches={len(candidates)}, roots={roots!r}, "
            f"comp_dirs={comp_dirs!r}, dwarfdump_rc={dump_rc!r}, "
            f"dwarfdump_exit_zero={dwarfdump_exit_zero!r}"
        )
    return payload


def run_dwarfdump(ctx, unit, exe, phase):
    unit_dir = os.path.join(ctx["prov_dir"], "unit-" + unit["label"])
    log_path = os.path.join(unit_dir, f"dwarfdump-{phase}.log")
    if not ctx.get("dwarfdump_path"):
        return {
            "phase": phase,
            "status": "not_run",
            "reason": "dwarfdump is unavailable",
            "dump_path": None,
        }
    candidates = [unit["rlib"], exe]
    dsym = os.path.join(
        exe + ".dSYM", "Contents", "Resources", "DWARF", os.path.basename(exe)
    )
    if os.path.isfile(dsym):
        candidates.append(dsym)
    attempts = []
    failed_raw = []
    for candidate in candidates:
        if not os.path.exists(candidate):
            attempts.append({"path": candidate, "exists": False})
            continue
        try:
            proc = subprocess.run(
                [ctx["dwarfdump_path"], "--debug-info", candidate],
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            attempts.append({"path": candidate, "error": str(err)})
            continue
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        has_cu = "Compile Unit:" in text
        if has_cu:
            with open(log_path, "w", encoding="utf-8") as log:
                log.write(text)
            payload = inspect_cu(ctx, unit, text, log_path, proc.returncode, phase)
            payload["attempts"] = attempts + [
                {"path": candidate, "rc": proc.returncode, "selected": True}
            ]
            return payload
        attempts.append(
            {"path": candidate, "rc": proc.returncode, "has_cu": has_cu}
        )
        if text.strip():
            failed_raw.append({
                "path": candidate,
                "rc": proc.returncode,
                "text_tail": text[-20000:],
            })
    with open(log_path, "w", encoding="utf-8") as log:
        log.write(json.dumps({
            "attempts": attempts,
            "failed_raw": failed_raw,
        }, indent=2) + "\n")
    return {
        "phase": phase,
        "status": "cu_missing",
        "reason": "dwarfdump produced no identifiable Compile Unit",
        "attempts": attempts,
        "failed_raw": failed_raw,
        "dump_path": log_path,
        "belongs_to_selected_actual_json_unit": False,
    }


# ---------------------------------------------------------------------------
# lldb: absolute file:line, real stop required; resolve-only is not a stop
# ---------------------------------------------------------------------------


def lldb_command_file(path, source, line):
    # Plain CLI LLDB: only the absolute source:line breakpoint, run and the
    # frame/source observation.  No settings override, no target.source-map,
    # and no debugger-side path rewriting; the diagnostic observes the actual
    # path the A/Ferun build produced.
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(f'breakpoint set --file "{source}" --line {line}\n')
        stream.write("run\n")
        stream.write("frame info\n")
        stream.write(
            "script import lldb; f=lldb.frame; le=(f.GetLineEntry() if f else None); "
            'print("PROVENANCE_DISPLAYED=%s:%s" % '
            "(le.GetFileSpec().fullpath if le else \"none\", "
            "le.GetLine() if le else 0))\n"
        )
        # Actual LLDB source rendering for the stopped frame, explicitly bound
        # to the frame's own file:line.  The marker strings are printed only as
        # command output; the parser discards `(lldb)` command echoes.
        stream.write(
            "script import lldb; f=lldb.frame; le=(f.GetLineEntry() if f else None); "
            "p=(le.GetFileSpec().fullpath if le else \"\"); "
            "n=(le.GetLine() if le else 0); "
            "ci=lldb.debugger.GetCommandInterpreter(); "
            "ro=lldb.SBCommandReturnObject(); "
            "ci.HandleCommand('source list -f \"%s\" -l %d -c 5' % (p, max(1, n - 2)), ro); "
            'print("PROVENANCE_SOURCE_BEGIN"); print(ro.GetOutput()); '
            'print("PROVENANCE_SOURCE_END"); '
            'print("PROVENANCE_SOURCE_ERR_BEGIN"); print(ro.GetError() or ""); '
            'print("PROVENANCE_SOURCE_ERR_END")\n'
        )
        stream.write("continue\n")
        stream.write("quit\n")


def lldb_output_text(text):
    """Discard command echoes; markers are meaningful only as output."""
    return "\n".join(
        line for line in text.splitlines() if not line.startswith("(lldb)")
    )


def parse_lldb(text, expected_line_text):
    visible = lldb_output_text(text)
    stopped = bool(re.search(r"stop reason\s*=\s*breakpoint", visible, re.IGNORECASE))
    no_locations = bool(
        re.search(r"Breakpoint\s+1:\s+no locations", visible)
        or re.search(r"Unable to resolve breakpoint", visible)
    )
    where = bool(re.search(r"Breakpoint\s+1:\s+where\s*=", visible))
    location_added = bool(
        re.search(r"\b\d+ locations? added to breakpoint 1", visible)
        or re.search(r"Breakpoint 1: \d+ location", visible)
    )
    resolved = stopped or (where and not (no_locations and not location_added))

    marker = re.search(
        r"^PROVENANCE_DISPLAYED=(.+?):(\d+)\s*$", visible, re.MULTILINE
    )
    displayed_path = None
    displayed_line = None
    if marker and marker.group(1).strip() != "none":
        displayed_path = marker.group(1).strip()
        displayed_line = int(marker.group(2))

    source_begin = visible.find("PROVENANCE_SOURCE_BEGIN")
    source_end = (
        visible.find("PROVENANCE_SOURCE_END", source_begin + 1)
        if source_begin != -1 else -1
    )
    source_markers_present = bool(
        source_begin != -1 and source_end != -1 and source_end > source_begin
    )
    source_excerpt = (
        visible[source_begin + len("PROVENANCE_SOURCE_BEGIN"):source_end]
        .strip("\n") if source_markers_present else ""
    )
    err_begin = visible.find("PROVENANCE_SOURCE_ERR_BEGIN")
    err_end = (
        visible.find("PROVENANCE_SOURCE_ERR_END", err_begin + 1)
        if err_begin != -1 else -1
    )
    source_error_markers_present = bool(
        err_begin != -1 and err_end != -1 and err_end > err_begin
    )
    source_render_error = (
        visible[err_begin + len("PROVENANCE_SOURCE_ERR_BEGIN"):err_end]
        .strip("\n") if source_error_markers_present else ""
    )
    source_rendered = bool(source_excerpt.strip())
    source_render_completed = bool(
        source_markers_present and source_error_markers_present
    )
    source_empty_render = bool(
        stopped and source_render_completed and not source_rendered
    )
    frame_info_present = bool(
        re.search(r"^\s*frame #\d+:", visible, re.MULTILINE)
    )

    launch_failed = bool(re.search(
        r"(process launch failed|failed to launch|unable to launch|"
        r"could not launch|launching .* failed|no such file or directory)",
        visible, re.IGNORECASE,
    ))
    crashed = bool(re.search(
        r"(stop reason = signal|program received signal|exc_bad_access|"
        r"exc_crash|segmentation fault)",
        visible, re.IGNORECASE,
    ))
    exited_zero = bool(re.search(
        r"Process\s+\d+\s+exited with status\s*=\s*0\b", visible
    ))
    exited_nonzero = bool(re.search(
        r"Process\s+\d+\s+exited with status\s*=\s*[1-9]\d*", visible
    ))
    launched = bool(re.search(r"Process\s+\d+\s+launched", visible))
    caller = re.search(r"^PROVENANCE_CALLED\s+.*$", visible, re.MULTILINE)
    caller_completed = bool(caller)

    return {
        "resolved": resolved,
        "no_locations": no_locations,
        "pending": bool(re.search(r"pending", visible, re.IGNORECASE)),
        "stopped": stopped,
        "hit_count": 1 if stopped else 0,
        "displayed_path": displayed_path,
        "displayed_line": displayed_line,
        "displayed_path_marker": marker is not None,
        "source_markers_present": source_markers_present,
        "source_error_markers_present": source_error_markers_present,
        "source_render_completed": source_render_completed,
        "source_rendered": source_rendered,
        "source_empty_render": source_empty_render,
        "source_excerpt": source_excerpt[:4000],
        "source_render_error": source_render_error[:2000],
        "frame_info_present": frame_info_present,
        "launch_failed": launch_failed,
        "crashed": crashed,
        "exited_zero": exited_zero,
        "exited_nonzero": exited_nonzero,
        "launched": launched,
        "caller_completed": caller_completed,
        "program_marker": caller.group(0).strip() if caller else None,
        "program_ran": caller_completed,
        "no_source": bool(stopped and not source_render_completed),
        "lldb_error": bool(re.search(r"^\s*error:", visible, re.MULTILINE)),
    }


def run_lldb(ctx, unit, exe, source, line, expected_line_text, tag):
    unit_dir = os.path.join(ctx["prov_dir"], "unit-" + unit["label"])
    command_path = os.path.join(unit_dir, f"lldb-{tag}.commands")
    raw_path = os.path.join(unit_dir, f"lldb-{tag}.log")
    lldb_command_file(command_path, source, line)
    if not ctx.get("lldb_path"):
        return {
            "status": "not_run",
            "reason": "lldb is unavailable",
            "breakpoint_file": source,
            "breakpoint_line": line,
            "tool_failure": True,
            "no_hit": False,
            "stopped": False,
            "source_rendered": False,
            "no_source": False,
        }
    env = clean_env(ctx["prov_dir"])
    rc = None
    timed_out = False
    spawn_error = None
    # Launch from the exact receiver worktree so LLDB resolves its working
    # directory the way the actual build did.  No debugger-side override or
    # target.source-map is supplied; the probe is the plain CLI invocation.
    lldb_cwd = ctx["wt1"]
    try:
        with open(raw_path, "w", encoding="utf-8") as log:
            proc = subprocess.run(
                [ctx["lldb_path"], "--batch", "--source", command_path, exe],
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
                cwd=lldb_cwd,
                timeout=600,
                check=False,
            )
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        with open(raw_path, "a", encoding="utf-8") as log:
            log.write("\n<lldb timeout>\n")
    except OSError as err:
        spawn_error = str(err)
        with open(raw_path, "a", encoding="utf-8") as log:
            log.write(f"\n<lldb spawn error: {err}>\n")

    text = tail_text(raw_path, limit=2_000_000)
    parsed = parse_lldb(text, expected_line_text)
    stopped = bool(parsed.get("stopped"))
    resolved = bool(parsed.get("resolved"))
    marker_present = bool(parsed.get("displayed_path_marker"))
    ran_and_exited = bool(
        parsed.get("launched")
        and parsed.get("exited_zero")
        and not parsed.get("crashed")
        and not parsed.get("launch_failed")
    )
    caller_completed = bool(parsed.get("caller_completed"))
    source_render_completed = bool(parsed.get("source_render_completed"))
    frame_info_present = bool(parsed.get("frame_info_present"))
    no_hit = bool(
        ran_and_exited
        and not stopped
        and caller_completed
    )
    tool_failure = bool(
        timed_out
        or spawn_error
        or (rc is not None and rc != 0 and not stopped and not ran_and_exited)
        or parsed.get("launch_failed")
        or (parsed.get("crashed") and not stopped)
        or (parsed.get("exited_nonzero") and not stopped)
        or (not stopped and not ran_and_exited)
        or (ran_and_exited and not stopped and not caller_completed)
        or (stopped and not marker_present)
        or (stopped and not frame_info_present)
        or (stopped and not source_render_completed)
    )
    if stopped and not tool_failure:
        status = "stopped"
    elif no_hit and not tool_failure:
        status = "ran_no_hit"
    else:
        status = "tool_failure"
    if stopped:
        actual_stop_line = parsed.get("displayed_line")
        actual_stop_path = parsed.get("displayed_path")
        no_source = not bool(parsed.get("source_rendered"))
    else:
        actual_stop_line = None
        actual_stop_path = None
        no_source = False
    parsed.update(
        {
            "status": status,
            "rc": rc,
            "timed_out": timed_out,
            "spawn_error": spawn_error,
            "tool_failure": tool_failure,
            "ran_and_exited": ran_and_exited,
            "caller_completed": caller_completed,
            "no_hit": no_hit,
            "resolved_only": bool(resolved and not stopped and no_hit),
            "source_markers_present": bool(
                parsed.get("source_markers_present")
            ),
            "source_error_markers_present": bool(
                parsed.get("source_error_markers_present")
            ),
            "source_render_completed": source_render_completed,
            "source_empty_render": bool(
                stopped
                and source_render_completed
                and not bool(parsed.get("source_rendered"))
            ),
            "source_available": (
                bool(parsed.get("source_rendered")) if stopped else None
            ),
            "frame_info_present": frame_info_present,
            "no_source": no_source,
            "actual_stop_line": actual_stop_line,
            "actual_stop_path": actual_stop_path,
            "requested_line": line,
            "requested_file": source,
            "bp_moved": bool(
                stopped and actual_stop_line is not None
                and int(actual_stop_line) != int(line)
            ),
            "stopped_at_requested_line": bool(
                stopped
                and actual_stop_path
                and actual_stop_line is not None
                and int(actual_stop_line) == int(line)
                and os.path.realpath(actual_stop_path) == os.path.realpath(source)
            ),
            "expected_line_in_rendered_excerpt": bool(
                stopped
                and expected_line_text
                and expected_line_text.strip()
                in (parsed.get("source_excerpt") or "")
            ),
            "breakpoint_file": source,
            "breakpoint_line": line,
            "absolute_breakpoint": os.path.isabs(source),
            "cwd": lldb_cwd,
            "cwd_is_recipient_worktree": bool(
                os.path.realpath(lldb_cwd) == os.path.realpath(ctx["wt1"])
            ),
            "debugger_settings_overrides": None,
            "target_source_map": None,
            "commands": command_path,
            "raw_log": raw_path,
            "raw_log_tail": tail_text(raw_path, limit=6000),
        }
    )
    if parsed.get("displayed_path"):
        parsed["displayed_path_scope"] = scope_of(
            parsed["displayed_path"], ctx["wt1"], ctx["donor"]
        )
        parsed["displayed_is_recipient_file"] = bool(
            os.path.basename(parsed["displayed_path"]) == os.path.basename(source)
            and under(parsed["displayed_path"], ctx["wt1"])
        )
    return parsed


# ---------------------------------------------------------------------------
# Donor removal: exact registered wt-0 only, no generic tree delete/prune
# ---------------------------------------------------------------------------


def git_worktree_list(ctx):
    try:
        proc = subprocess.run(
            ["git", "--git-dir=" + ctx["git_dir"], "worktree", "list",
             "--porcelain"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        return None, str(err)
    return proc, None


def donor_registered(proc, donor):
    if proc is None or proc.returncode != 0:
        return None
    canonical = os.path.realpath(donor)
    entries = [
        line[len("worktree "):].strip()
        for line in (proc.stdout or "").splitlines()
        if line.startswith("worktree ")
    ]
    return [entry for entry in entries if os.path.realpath(entry) == canonical]


def remove_donor(ctx):
    donor = ctx["donor"]
    mount = ctx.get("mount") or os.path.dirname(os.path.dirname(donor))
    base = ctx.get("base") or os.path.dirname(mount)
    canonical = os.path.realpath(donor)
    info = {
        "attempted": True,
        "donor": donor,
        "canonical_donor": canonical,
        "mount": mount,
        "base": base,
        "method": "git-worktree-remove-only",
        "git_remove_rc": None,
        "before_list_rc": None,
        "after_list_rc": None,
        "before_registered": None,
        "after_registered": None,
        "removed": False,
        "donor_gone": False,
        "donor_exists_after": None,
        "errors": [],
        "log": os.path.join(ctx["prov_dir"], "donor-removal.log"),
        "note": (
            "Only `git worktree remove --force --force` on the exact registered "
            "disposable wt-0 under the script-owned APFS mount.  No generic tree "
            "delete and no `git worktree prune` fallback."
        ),
    }
    ownership = {
        "absolute": os.path.isabs(donor),
        "canonical_no_symlink": bool(
            canonical == os.path.normpath(donor) and not os.path.islink(donor)
        ),
        "exact_basename_wt_0": os.path.basename(canonical) == "wt-0",
        "under_mount": under(canonical, mount),
        "not_mount_root": canonical != os.path.realpath(mount),
        "under_base": under(canonical, base),
        "mount_is_mountpoint": os.path.ismount(mount),
        "not_git_dir": canonical != os.path.realpath(ctx["git_dir"]),
        "not_recipient": canonical != os.path.realpath(ctx["wt1"]),
        "not_report_dir": not under(canonical, ctx["prov_dir"]),
    }
    info["ownership"] = ownership
    info["ownership_ok"] = all(ownership.values())

    before, before_err = git_worktree_list(ctx)
    info["before_list_rc"] = before.returncode if before else None
    info["before_list_stdout"] = before.stdout[-4000:] if before else None
    info["before_list_stderr"] = (
        before.stderr[-2000:] if before else before_err
    )
    info["before_registered"] = donor_registered(before, donor)
    before_ok = bool(
        info["ownership_ok"]
        and before is not None
        and before.returncode == 0
        and info["before_registered"] is not None
        and len(info["before_registered"]) == 1
    )
    if not before_ok:
        info["errors"].append(
            "before `git worktree list --porcelain`/ownership check failed; "
            "donor removal was not attempted"
        )
        return info

    if not os.path.lexists(donor):
        after, after_err = git_worktree_list(ctx)
        info["after_list_rc"] = after.returncode if after else None
        info["after_list_stdout"] = after.stdout[-4000:] if after else None
        info["after_list_stderr"] = (
            after.stderr[-2000:] if after else after_err
        )
        info["after_registered"] = donor_registered(after, donor)
        info["still_registered_in_git_worktrees"] = bool(
            info["after_registered"]
        )
        info["method"] = "already-absent-registered"
        info["donor_exists_after"] = os.path.lexists(donor)
        info["donor_gone"] = bool(
            after is not None
            and after.returncode == 0
            and info["after_registered"] is not None
            and len(info["after_registered"]) == 0
            and not os.path.lexists(donor)
        )
        if not info["donor_gone"]:
            info["errors"].append(
                "registered-but-absent donor was not cleanly absent in the "
                "after list; no fallback deletion/prune was attempted"
            )
        return info

    remove_rc = None
    try:
        proc = subprocess.run(
            ["git", "--git-dir=" + ctx["git_dir"], "worktree", "remove",
             "--force", "--force", donor],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        remove_rc = proc.returncode
        with open(info["log"], "w", encoding="utf-8") as log:
            log.write(proc.stdout or "")
            log.write(proc.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as err:
        info["errors"].append(f"git worktree remove: {err}")
        with open(info["log"], "w", encoding="utf-8") as log:
            log.write(f"git worktree remove error: {err}\n")
    info["git_remove_rc"] = remove_rc

    after, after_err = git_worktree_list(ctx)
    info["after_list_rc"] = after.returncode if after else None
    info["after_list_stdout"] = after.stdout[-4000:] if after else None
    info["after_list_stderr"] = (
        after.stderr[-2000:] if after else after_err
    )
    info["after_registered"] = donor_registered(after, donor)
    info["still_registered_in_git_worktrees"] = bool(
        info["after_registered"]
    )
    after_ok = bool(
        after is not None
        and after.returncode == 0
        and info["after_registered"] is not None
        and len(info["after_registered"]) == 0
    )
    info["removed"] = bool(remove_rc == 0)
    info["donor_exists_after"] = os.path.lexists(donor)
    info["donor_gone"] = bool(
        remove_rc == 0
        and after_ok
        and not os.path.lexists(donor)
    )
    if not info["donor_gone"]:
        info["errors"].append(
            "`git worktree remove` and the after list did not prove the exact "
            "wt-0 gone; no fallback deletion or prune was attempted"
        )
    return info


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    args = sys.argv[1:]
    (
        arm,
        wt1,
        donor,
        git_dir,
        stock_rustc,
        prov_dir,
        out_json,
        build_json,
        build_jsonl,
        package_index,
        dwarfdump_path,
        lldb_path,
        mount,
        base,
        final_df_kib,
        leptos_commit,
        incremental_mode,
    ) = args
    # The fork arm is the observational before/after control: the same actual
    # build selection, external caller compile, LLDB probe and verified donor
    # removal run, but a genuine no-hit (or an unavailable factory unit) is
    # reported as explicit observational output instead of being converted
    # into a pass or a fake hit.  The ferun-members cell keeps its strict
    # evidence gates.
    control = arm == "fork"
    a_mapping_mode = os.environ.get("FERUN_SCENARIO_A_MAPPING", "off") or "off"
    install_reuse_flag = (
        os.environ.get("FERUN_SCENARIO_INSTALL_REUSE_FLAG", "") or ""
    )
    os.makedirs(prov_dir, exist_ok=True)
    os.makedirs(os.path.join(prov_dir, "tmp"), exist_ok=True)
    os.makedirs(os.path.join(prov_dir, "home"), exist_ok=True)

    ctx = {
        "arm": arm,
        "wt1": wt1,
        "donor": donor,
        "git_dir": git_dir,
        "stock_rustc": stock_rustc,
        "prov_dir": prov_dir,
        "out_json": out_json,
        "build_json": build_json,
        "build_jsonl": build_jsonl,
        "package_index": package_index,
        "dwarfdump_path": dwarfdump_path or None,
        "lldb_path": lldb_path or None,
        "mount": mount,
        "base": base,
        "leptos_commit": leptos_commit,
        "incremental_mode": incremental_mode,
        "control": control,
        "a_mapping_mode": a_mapping_mode,
        "final_df_kib": int(final_df_kib) if final_df_kib.isdigit() else None,
        "started_ms": now_ms(),
    }

    result = {
        "schema": SCHEMA,
        "status": "running",
        "reason": None,
        "arm": arm,
        "applies_to_arm": "fork (observational control)" if control else "ferun-members",
        "observational_control": control,
        "a_mapping_mode": a_mapping_mode,
        "experimental_treatment": {
            "id": "A6",
            "arm": "ferun-members",
            "enabled": False,
            "default": (
                "cold: local member reuse requires the explicit "
                "--reuse-members flag"
            ),
            "install_option": (
                "--reuse-members explicitly opts the measured member arm in; "
                "without it every local unit is cold and --no-local-reuse "
                "names that default"
            ),
            "a_mapping_mode": a_mapping_mode,
            "install_reuse_flag": install_reuse_flag or None,
            "positive_hit_required": bool(
                a_mapping_mode == "on" and not control
            ),
            "verified": None,
            "note": (
                "A6 is reported from the actual validated install/hook flag "
                "and actual probe evidence.  The production install is cold; "
                "only the measured ferun-members arm opts in.  Mapping-off "
                "evidence is retained but never reported as a verified "
                "debugger positive."
            ),
        },
        "incremental_mode": incremental_mode,
        "phase": "after-final-df-and-all-measurement",
        "final_df_recorded_before_diagnostics": True,
        "final_df_used_kib": ctx["final_df_kib"],
        "measured_context": {
            "measured_mount": os.path.dirname(os.path.dirname(wt1)),
            "recipient_worktree": wt1,
            "donor_worktree": donor,
            "diagnostics_dir": prov_dir,
            "diagnostics_outside_recipient_worktree": not under(prov_dir, wt1),
            "cargo_invocations": 0,
            "selected_artifacts_rebuilt_or_rewritten": False,
            "original_manifests_config_source_rewritten": False,
        },
        "leptos": {
            "repo": LEPTOS_REPO,
            "tag": LEPTOS_TAG,
            "commit": leptos_commit,
        },
        "tools": {
            "rustc": stock_rustc,
            "dwarfdump": dwarfdump_path or None,
            "lldb": lldb_path or None,
        },
        "selection": None,
        "units": [],
        "donor_removal": None,
        "recipient_measurement": {},
        "integrity_errors": [],
        "no_guess_notes": [
            "Every selected unit, fresh flag and rlib path comes from the actual "
            "wt-1 build-1.json and raw build-1.jsonl compiler-artifact messages; "
            "no artifact is inferred from a directory listing or a stale report.",
            "A resolved breakpoint without an actual stop is recorded as "
            "resolved_only, never as a hit.",
            "A stop without displayable source is recorded as no_source; a "
            "breakpoint that does not resolve or does not stop is recorded as "
            "no_hit. Neither is turned into a pass.",
            "A genuine no-hit (the probe ran and exited without stopping) is "
            "valid output; an incomplete or missing probe result is not and "
            "fails the diagnostic.",
            "An lldb/dwarfdump launch, crash, timeout or missing-metadata "
            "failure is recorded as tool_failure and is never silently "
            "counted as a breakpoint miss.",
            "The donor removal happens only after the benchmark final df was "
            "recorded, inside the script's disposable hosted APFS.",
        ],
        "summary_path": os.path.join(prov_dir, "summary.md"),
    }

    def status_for(value):
        # The fork control never claims the ferun-members status literal.
        return ("observational_" + value) if control else value

    try:
        if arm not in ("ferun-members", "fork") or incremental_mode != "on":
            result["status"] = "not_applicable"
            result["reason"] = (
                "recipient debug provenance is scoped to the real "
                "ferun-members 'on' cell and the matching fork observational "
                f"control; arm={arm} mode={incremental_mode}"
            )
            finish_result(ctx, result)
            return 0

        if not ctx["dwarfdump_path"] or not ctx["lldb_path"]:
            result["status"] = status_for("not_run")
            result["reason"] = (
                "dwarfdump and lldb are both required for the recipient debug "
                "provenance diagnostic; one or both are unavailable on this runner"
            )
            finish_result(ctx, result)
            return 0 if control else 7

        if not os.path.isdir(wt1):
            result["status"] = status_for("not_run")
            result["reason"] = f"recipient worktree is absent: {wt1}"
            finish_result(ctx, result)
            return 0 if control else 7

        for label, path in (
            ("build record", build_json),
            ("raw compiler-artifact JSONL", build_jsonl),
            ("locked package index", package_index),
        ):
            if not os.path.isfile(path):
                result["status"] = status_for("not_run")
                result["reason"] = f"{label} is absent: {path}"
                finish_result(ctx, result)
                return 0 if control else 7

        try:
            selection = select_units(ctx)
        except InsufficientSplit as err:
            result["status"] = status_for("no_fresh_rebuilt_split")
            result["reason"] = str(err)
            result["observed_unit_kinds"] = err.kinds
            finish_result(ctx, result)
            return 0 if control else 7
        except SelectionError as err:
            result["status"] = status_for("selection_failed")
            result["reason"] = str(err)
            result["integrity_errors"].append(f"selection: {err}")
            finish_result(ctx, result)
            print(f"recipient debug provenance selection failed: {err}",
                  file=sys.stderr)
            return 0 if control else 3

        public_selection = dict(selection)
        public_selection["selected_units"] = [
            {key: value for key, value in unit.items() if key != "main_rs"}
            for unit in selection["selected_units"]
        ]
        write_json(os.path.join(prov_dir, "selection.json"), public_selection)
        with open(os.path.join(prov_dir, "search-dirs.txt"), "w",
                  encoding="utf-8") as stream:
            stream.write("\n".join(ctx["search_dirs"]) + "\n")
        result["selection"] = public_selection
        observed_kinds = [
            unit.get("kind") for unit in public_selection.get("selected_units") or []
        ]
        result["case_tracking"] = {
            "expected": ["fresh", "rebuilt"],
            "expected_labels": {
                "fresh": "fresh-hydration_context",
                "rebuilt": "rebuilt-reactive_stores",
            },
            "observed": observed_kinds,
            "both_cases_present": (
                "fresh" in observed_kinds and "rebuilt" in observed_kinds
            ),
            "debug_probe_failure_is_not_a_miss": True,
            "miss_requires_a_completed_probe_that_does_not_stop": True,
        }
        result["tools"]["rustc_selected_units"] = stock_rustc
        result["tools"]["dwarfdump_version"] = tool_version(
            dwarfdump_path, ["--version"]
        )
        result["tools"]["lldb_version"] = tool_version(lldb_path, ["--version"])

        result["recipient_measurement"]["du_before_kib"] = du_kib(
            os.path.join(wt1, "target")
        )

        # 1) Compile both external callers, then phase 1 with the donor present.
        for unit in ctx["units"]:
            compiled = compile_unit(ctx, unit)
            unit.pop("main_rs", None)
            result["units"].append(unit)
            if not compiled:
                continue
            exe = unit["compile"]["exe"]
            cu = run_dwarfdump(ctx, unit, exe, "phase1")
            unit["dwarfdump_phase1"] = cu
            if not cu.get("belongs_to_selected_actual_json_unit"):
                result["integrity_errors"].append(
                    f"{unit['label']}: linked CU does not belong to the selected "
                    f"actual JSON unit: {cu.get('assertion_error') or cu.get('reason')}"
                )
            if not cu.get("comp_dir"):
                result["integrity_errors"].append(
                    f"{unit['label']}: phase-1 CU has no DW_AT_comp_dir; the "
                    "required before-donor-removal comp_dir evidence is missing"
                )
            selected_source = unit["source_abs_recipient"]
            unit["phase1"] = {
                "donor_present": os.path.isdir(donor),
                "recipient_breakpoint": run_lldb(
                    ctx,
                    unit,
                    exe,
                    selected_source,
                    unit["line"],
                    unit["expected_line_text"],
                    "phase1-recipient",
                ),
            }
            recorded_source = cu.get("recorded_source_for_selected_file")
            if recorded_source and real(recorded_source) != real(selected_source):
                unit["phase1"]["recorded_path_breakpoint"] = run_lldb(
                    ctx,
                    unit,
                    exe,
                    recorded_source,
                    unit["line"],
                    unit["expected_line_text"],
                    "phase1-recorded",
                )
            else:
                unit["phase1"]["recorded_path_breakpoint"] = {
                    "status": "skipped",
                    "reason": (
                        "DWARF-recorded path equals the absolute recipient "
                        "file:line; the recipient breakpoint is the same probe"
                    ),
                    "breakpoint_file": recorded_source,
                    "breakpoint_line": unit["line"],
                }

        compile_failed = [
            unit for unit in result["units"]
            if unit.get("compile", {}).get("status") != "compiled"
        ]
        if compile_failed:
            result["status"] = status_for("compile_failed")
            result["reason"] = (
                "one or more selected C caller probes did not compile; donor "
                "removal and phase 2 are skipped because an incomplete probe "
                "result is not valid provenance output"
            )
            result["donor_removal"] = {
                "attempted": False,
                "reason": (
                    "skipped because a selected C caller probe did not compile"
                ),
            }
            finish_result(ctx, result)
            return 0 if control else 7

        phase1_tool_failure = any(
            (unit.get("phase1", {}).get(key) or {}).get("status") == "tool_failure"
            for unit in result["units"]
            if unit.get("compile", {}).get("status") == "compiled"
            for key in ("recipient_breakpoint", "recorded_path_breakpoint")
        )
        if phase1_tool_failure:
            result["status"] = status_for("tool_failure")
            result["reason"] = (
                "a phase-1 lldb probe failed to launch, crashed, timed out, or "
                "produced no run/exit evidence; donor removal and phase 2 are "
                "skipped rather than guessed"
            )
            result["donor_removal"] = {
                "attempted": False,
                "reason": "skipped because a phase-1 lldb probe was a tool failure",
            }
            finish_result(ctx, result)
            return 0 if control else 6

        if result["integrity_errors"]:
            result["status"] = status_for("cu_assertion_failed")
            result["reason"] = result["integrity_errors"][0]
            result["donor_removal"] = {
                "attempted": False,
                "reason": "skipped because the actual-JSON CU assertion failed",
            }
            finish_result(ctx, result)
            return 0 if control else 3

        # 2) Remove the donor only after phase 1 and after the final df.
        result["donor_removal"] = remove_donor(ctx)
        if not result["donor_removal"].get("donor_gone"):
            result["status"] = status_for("donor_removal_failed")
            result["reason"] = (
                "the exact registered disposable wt-0 was not verifiably removed "
                "by `git worktree remove` with clean before/after lists; phase 2 "
                "is skipped and no fallback deletion/prune is used"
            )
            finish_result(ctx, result)
            return 0 if control else 6

        # 3) Repeat the exact same diagnostics with the donor gone.
        for unit in result["units"]:
            if unit.get("compile", {}).get("status") != "compiled":
                continue
            exe = unit["compile"]["exe"]
            unit["dwarfdump_phase2"] = run_dwarfdump(ctx, unit, exe, "phase2")
            unit["phase2"] = {
                "donor_present": os.path.isdir(donor),
                "recipient_breakpoint": run_lldb(
                    ctx,
                    unit,
                    exe,
                    unit["source_abs_recipient"],
                    unit["line"],
                    unit["expected_line_text"],
                    "phase2-recipient",
                ),
            }
            recorded_source = (
                unit.get("dwarfdump_phase1", {}).get(
                    "recorded_source_for_selected_file"
                )
            )
            if recorded_source and real(recorded_source) != real(
                unit["source_abs_recipient"]
            ):
                unit["phase2"]["recorded_path_breakpoint"] = run_lldb(
                    ctx,
                    unit,
                    exe,
                    recorded_source,
                    unit["line"],
                    unit["expected_line_text"],
                    "phase2-recorded",
                )
            else:
                unit["phase2"]["recorded_path_breakpoint"] = {
                    "status": "skipped",
                    "reason": (
                        "DWARF-recorded path equals the absolute recipient "
                        "file:line; the recipient breakpoint is the same probe"
                    ),
                    "breakpoint_file": recorded_source,
                    "breakpoint_line": unit["line"],
                }

        phase2_cu_errors = []
        for unit in result["units"]:
            if unit.get("compile", {}).get("status") != "compiled":
                continue
            cu2 = unit.get("dwarfdump_phase2") or {}
            if not cu2.get("belongs_to_selected_actual_json_unit"):
                phase2_cu_errors.append(
                    f"{unit['label']}: phase-2 linked CU does not belong to the "
                    f"selected actual JSON unit: "
                    f"{cu2.get('assertion_error') or cu2.get('reason')}"
                )
            if not cu2.get("comp_dir"):
                phase2_cu_errors.append(
                    f"{unit['label']}: phase-2 CU has no DW_AT_comp_dir; the "
                    "required after-donor-removal comp_dir evidence is missing"
                )

        # 4) Prove the selected recipient artifacts were not mutated.
        unchanged = True
        for unit in result["units"]:
            if not os.path.isfile(unit["rlib"]):
                unit["rlib_sha256_after_donor_removal"] = None
                unit["rlib_unchanged"] = False
                unchanged = False
                continue
            after = sha256_file(unit["rlib"])
            unit["rlib_sha256_after_donor_removal"] = after
            unit["rlib_unchanged"] = after == unit["rlib_sha256_at_selection"]
            unchanged = unchanged and unit["rlib_unchanged"]
        result["recipient_measurement"].update(
            {
                "du_after_kib": du_kib(os.path.join(wt1, "target")),
                "selected_rlib_hashes_unchanged": unchanged,
                "selected_rlib_hashes": {
                    unit["label"]: {
                        "before": unit["rlib_sha256_at_selection"],
                        "after": unit.get("rlib_sha256_after_donor_removal"),
                        "unchanged": unit.get("rlib_unchanged"),
                    }
                    for unit in result["units"]
                },
                "cargo_invocations": 0,
                "recipient_artifact_rewritten": False,
                "recipient_measurement_mutated": not unchanged,
            }
        )
        if not unchanged:
            result["integrity_errors"].append(
                "selected recipient rlib changed during the diagnostic; the "
                "diagnostic must not rewrite measured artifacts"
            )

        compiled = [
            unit for unit in result["units"]
            if unit.get("compile", {}).get("status") == "compiled"
        ]
        phase2_tool_failure = any(
            (unit.get("phase2", {}).get(key) or {}).get("status") == "tool_failure"
            for unit in result["units"]
            if unit.get("compile", {}).get("status") == "compiled"
            for key in ("recipient_breakpoint", "recorded_path_breakpoint")
        )
        if phase2_cu_errors:
            result["integrity_errors"].extend(phase2_cu_errors)
            result["status"] = status_for("cu_assertion_failed")
            result["reason"] = phase2_cu_errors[0]
            finish_result(ctx, result)
            return 0 if control else 3
        if not unchanged:
            # A mutated selected artifact is a real integrity failure in either
            # arm; the diagnostic must never edit measurement output.
            result["status"] = "failed"
            result["reason"] = result["integrity_errors"][0]
            finish_result(ctx, result)
            return 4
        if phase2_tool_failure:
            result["status"] = status_for("tool_failure")
            result["reason"] = (
                "a phase-2 lldb probe failed to launch, crashed, timed out, or "
                "produced no run/exit evidence; no provenance proof is claimed"
            )
            finish_result(ctx, result)
            return 0 if control else 6
        if len(compiled) != len(result["units"]):
            result["status"] = status_for(
                "partial" if compiled else "compile_failed"
            )
            result["reason"] = (
                "one or more selected C caller probes did not compile; an "
                "incomplete or missing probe result is not valid provenance output"
            )
            finish_result(ctx, result)
            return 0 if control else 7

        observed_probes = selected_probes(result["units"])
        observed = summarize_probes(observed_probes)
        result["observed_probes"] = observed
        result["no_hit_valid"] = bool(
            observed["all_genuine_caller_completed_misses"]
        )

        positive_hit = {
            unit["label"]: {
                "phase1_donor_present": exact_hit(unit, "phase1"),
                "phase2_donor_removed": exact_hit(unit, "phase2"),
            }
            for unit in result["units"]
            if unit.get("compile", {}).get("status") == "compiled"
        }
        gate = before_after_gate(positive_hit)
        result["positive_hit"] = {
            "gate": gate,
            "any_phase1_exact_hit_with_source": gate[
                "any_phase1_exact_hit_with_source"
            ],
            "any_phase2_exact_hit_with_source": gate[
                "any_phase2_exact_hit_with_source"
            ],
            "observed": observed,
            "by_unit": positive_hit,
            "a_mapping_mode": a_mapping_mode,
            "positive_hit_required": bool(a_mapping_mode == "on" and not control),
            "note": (
                "An exact hit requires the recipient breakpoint to stop at the "
                "requested file:line with rendered source and the expected "
                "line text.  A6 requires that exact evidence for the same "
                "selected probes both before and after donor removal; observed "
                "hits are retained even when the mapping switch is off.  "
                "Caller completion is reported separately."
            ),
        }
        treatment = treatment_verification(
            arm,
            install_reuse_flag,
            a_mapping_mode,
            control,
            gate["all_selected_probes_hit_both_phases"],
        )
        result["experimental_treatment"].update(treatment)
        result["experimental_treatment"]["actual_evidence"] = {
            "phase1_exact_hits": gate["phase1_exact_hits"],
            "phase2_exact_hits": gate["phase2_exact_hits"],
            "unit_count": gate["unit_count"],
            "all_selected_probes_hit_both_phases": gate[
                "all_selected_probes_hit_both_phases"
            ],
            "observed": observed,
            "arm": arm,
            "install_reuse_flag": install_reuse_flag or None,
            "a_mapping_mode": a_mapping_mode,
        }
        result["debugger_source_claim"] = {
            "claimed": bool(
                a_mapping_mode == "on"
                and not control
                and result["experimental_treatment"]["verified"]
            ),
            "a_mapping_mode": a_mapping_mode,
            "reason": (
                "the fork arm is observational and never claims a Ferun or "
                "debugger success"
                if control else
                "A mapping is off (production default): observed probes are "
                "retained but no debugger source-resolution success is claimed"
                if a_mapping_mode != "on" else
                "A mapping is on: success is claimed only for the explicit "
                "--reuse-members measured ferun-members arm with the full "
                "before/after exact recipient stop gate"
            ),
        }
        if a_mapping_mode == "on" and not control and not gate[
            "all_selected_probes_hit_both_phases"
        ]:
            result["status"] = "a_mapping_expected_positive_missing"
            result["reason"] = (
                "FERUN_SCENARIO_A_MAPPING=on requires an exact recipient "
                "file:line stop with rendered source for the same selected "
                "probes both before and after donor removal; phase1 exact hits "
                f"{gate['phase1_exact_hits']}/{gate['unit_count']}, phase2 "
                f"exact hits {gate['phase2_exact_hits']}/{gate['unit_count']}, "
                "so no A6 positive is claimed"
            )
            finish_result(ctx, result)
            return 6
        if control:
            result["status"] = classify_fork_status(observed_probes)
        else:
            result["status"] = "ok"
        finish_result(ctx, result)
        return 0
    except Exception:
        result["status"] = "error"
        result["reason"] = "unexpected diagnostic error"
        result["traceback"] = traceback.format_exc()
        try:
            finish_result(ctx, result)
        except Exception:
            write_json(out_json, result)
        print(traceback.format_exc(), file=sys.stderr)
        return 5


def tool_version(path, argv):
    if not path:
        return None
    try:
        proc = subprocess.run(
            [path] + argv, capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (proc.stdout or proc.stderr or "").splitlines()[0] if (
        proc.stdout or proc.stderr
    ) else None


def finish_result(ctx, result):
    result["finished_ms"] = now_ms()
    result["elapsed_ms"] = result["finished_ms"] - ctx["started_ms"]
    write_summary(ctx, result)
    write_json(ctx["out_json"], result)


def breakpoint_cell(probe):
    if not probe or probe.get("status") == "skipped":
        return "skipped"
    if probe.get("status") == "not_run":
        return "not-run"
    if probe.get("status") == "tool_failure" or probe.get("tool_failure"):
        return "tool-failure"
    if probe.get("stopped"):
        return "stopped"
    if probe.get("resolved_only"):
        return "resolved-only"
    if probe.get("resolved"):
        return "resolved-no-stop"
    return "no-hit"


def write_summary(ctx, result):
    path = result["summary_path"]
    units = result.get("units") or []
    donor = result.get("donor_removal") or {}
    measurement = result.get("recipient_measurement") or {}
    positive = result.get("positive_hit") or {}
    gate = positive.get("gate") or {}
    observed = positive.get("observed") or result.get("observed_probes") or {}
    treatment = result.get("experimental_treatment") or {}
    claim = result.get("debugger_source_claim") or {}
    lines = [
        f"# Recipient debug provenance: scenario-one {result.get('arm')} (wt-1)",
        "",
        f"- Status: **{result.get('status')}**; phase `{result.get('phase')}`; "
        f"final df recorded before diagnostics "
        f"`{result.get('final_df_recorded_before_diagnostics')}`; "
        f"observational control `{result.get('observational_control')}`",
        f"- Plain CLI LLDB from the exact receiver worktree cwd, no debugger "
        f"settings override and no target.source-map; A mapping mode "
        f"`{result.get('a_mapping_mode')}`; A6 default cold with measured "
        f"member install flag `{treatment.get('install_reuse_flag')}` "
        f"(measured member arm opted in "
        f"`{treatment.get('measured_member_arm_opted_in')}`); A6 "
        f"enabled `{treatment.get('enabled')}` verified "
        f"`{treatment.get('verified')}` (positive required "
        f"`{positive.get('positive_hit_required')}`)",
        f"- Exact recipient file:line with rendered source and expected line "
        f"text for the same selected probes: phase1 (donor present) "
        f"`{gate.get('phase1_exact_hits')}/{gate.get('unit_count')}`, phase2 "
        f"(donor removed) `{gate.get('phase2_exact_hits')}/"
        f"{gate.get('unit_count')}`; both `"
        f"{gate.get('all_selected_probes_hit_both_phases')}`",
        f"- Observed hits retained regardless of the mapping switch: phase1 "
        f"`{positive.get('any_phase1_exact_hit_with_source')}`, phase2 "
        f"`{positive.get('any_phase2_exact_hit_with_source')}`; genuine "
        f"caller-completed misses `{observed.get('genuine_caller_completed_no_hits')}`, "
        f"real stops `{observed.get('real_stops')}`",
        f"- Debugger source claim `{claim.get('claimed')}`: {claim.get('reason')}",
        f"- Leptos `{LEPTOS_REPO}` tag `{LEPTOS_TAG}` commit "
        f"`{result.get('leptos', {}).get('commit')}`",
        f"- Tools: rustc `{result.get('tools', {}).get('rustc')}`; dwarfdump "
        f"`{result.get('tools', {}).get('dwarfdump')}`; lldb "
        f"`{result.get('tools', {}).get('lldb')}`",
        "- Source of units: actual wt-1 `builds/build-1.json`, "
        "`raw/logs/build-1.jsonl`, `builds/package-index-1.json` only.",
        "- The diagnostic links external callers against the exact JSON-named "
        "`.rlib`s with the pinned absolute rustc and actual artifact "
        "directories; it never runs cargo and never rewrites a selected "
        "artifact, manifest, config or source.",
        "- A genuine caller-completed no-hit is valid A6 output; a shifted stop, "
        "an empty/unavailable source render or a tool failure is reported "
        "separately and is never called a no-hit.",
        "",
    ]
    if units:
        lines.extend([
            "| unit | kind | function | absolute recipient file:line | rlib | "
            "phase | CU comp_dir | comp_dir scope | recipient bp | "
            "recorded-path bp | recipient stop | recorded stop | no source |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---:|",
        ])
        for unit in units:
            for phase_key, phase_label in (
                ("phase1", "phase1 (donor present)"),
                ("phase2", "phase2 (donor removed)"),
            ):
                data = unit.get(phase_key) or {}
                if not data:
                    continue
                cu = unit.get(f"dwarfdump_{phase_key}") or {}
                rb = data.get("recipient_breakpoint") or {}
                rec = data.get("recorded_path_breakpoint") or {}
                lines.append(
                    f"| {unit.get('label')} | {unit.get('kind')} | "
                    f"`{unit.get('function')}` | "
                    f"`{unit.get('source_abs_recipient')}:{unit.get('line')}` | "
                    f"`{os.path.basename(unit.get('rlib') or '')}` | "
                    f"{phase_label} | "
                    f"`{cu.get('comp_dir')}` | {cu.get('comp_dir_scope')} | "
                    f"{breakpoint_cell(rb)} | {breakpoint_cell(rec)} | "
                    f"recipient: `{rb.get('displayed_path') or 'none'}:{rb.get('displayed_line') or '?'}` "
                    f"bp_moved={rb.get('bp_moved')} | "
                    f"recorded: `{rec.get('displayed_path') or 'none'}:{rec.get('displayed_line') or '?'}` "
                    f"bp_moved={rec.get('bp_moved')} | "
                    f"no source: `{bool(rb.get('no_source') or rec.get('no_source'))}` |"
                )
        lines.append("")
        for unit in units:
            cu1 = unit.get("dwarfdump_phase1") or {}
            cu2 = unit.get("dwarfdump_phase2") or {}
            p1 = unit.get("phase1") or {}
            p2 = unit.get("phase2") or {}
            r1 = p1.get("recipient_breakpoint") or {}
            r2 = p2.get("recipient_breakpoint") or {}
            c1 = p1.get("recorded_path_breakpoint") or {}
            c2 = p2.get("recorded_path_breakpoint") or {}
            lines.extend([
                f"### {unit.get('label')} ({unit.get('kind')})",
                f"- Actual JSON fresh `{unit.get('json_fresh')}` (expected "
                f"`{unit.get('expect_fresh')}`, matches "
                f"`{unit.get('kind_matches_expected')}`); exact rlib "
                f"`{unit.get('rlib')}` sha256 `{unit.get('rlib_sha256_at_selection')}`; "
                f"unchanged after donor removal `{unit.get('rlib_unchanged')}`",
                f"- Absolute recipient file:line "
                f"`{unit.get('source_abs_recipient')}:{unit.get('line')}`; "
                f"selected `{unit.get('function')}` "
                f"(`{unit.get('expected_line_text')}`)",
                f"- dwarfdump CU phase1 (donor present) `{cu1.get('cu_name')}`; "
                f"comp_dir `{cu1.get('comp_dir')}` "
                f"(scope `{cu1.get('comp_dir_scope')}`); producer "
                f"`{cu1.get('producer')}`; CU matches `{cu1.get('matching_cu_dies')}`; "
                f"belongs to selected actual JSON unit "
                f"`{cu1.get('belongs_to_selected_actual_json_unit')}`",
                f"- dwarfdump CU phase2 (donor removed) `{cu2.get('cu_name')}`; "
                f"comp_dir `{cu2.get('comp_dir')}` "
                f"(scope `{cu2.get('comp_dir_scope')}`); producer "
                f"`{cu2.get('producer')}`; CU matches `{cu2.get('matching_cu_dies')}`; "
                f"belongs to selected actual JSON unit "
                f"`{cu2.get('belongs_to_selected_actual_json_unit')}`",
                f"- Recorded source phase1 `{cu1.get('recorded_source_for_selected_file')}` "
                f"(exists `{cu1.get('recorded_source_exists')}`); phase2 "
                f"`{cu2.get('recorded_source_for_selected_file')}` "
                f"(exists `{cu2.get('recorded_source_exists')}`)",
                f"- Recipient absolute breakpoint phase1: resolved `{r1.get('resolved')}` "
                f"stopped `{r1.get('stopped')}` resolve-only `{r1.get('resolved_only')}` "
                f"no-hit `{r1.get('no_hit')}` actual stop `{r1.get('actual_stop_path')}:{r1.get('actual_stop_line')}` "
                f"requested `{r1.get('requested_file')}:{r1.get('requested_line')}` "
                f"bp moved `{r1.get('bp_moved')}` exact requested line `{r1.get('stopped_at_requested_line')}` "
                f"frame info `{r1.get('frame_info_present')}` "
                f"source markers `{r1.get('source_markers_present')}` "
                f"render completed `{r1.get('source_render_completed')}` "
                f"source empty `{r1.get('source_empty_render')}` "
                f"source rendered `{r1.get('source_available')}` "
                f"expected line in excerpt `{r1.get('expected_line_in_rendered_excerpt')}` "
                f"caller completed `{r1.get('caller_completed')}` "
                f"caller marker `{r1.get('program_marker')}` "
                f"no-source `{r1.get('no_source')}`",
                f"- Recipient absolute breakpoint phase2: resolved `{r2.get('resolved')}` "
                f"stopped `{r2.get('stopped')}` resolve-only `{r2.get('resolved_only')}` "
                f"no-hit `{r2.get('no_hit')}` actual stop `{r2.get('actual_stop_path')}:{r2.get('actual_stop_line')}` "
                f"requested `{r2.get('requested_file')}:{r2.get('requested_line')}` "
                f"bp moved `{r2.get('bp_moved')}` exact requested line `{r2.get('stopped_at_requested_line')}` "
                f"frame info `{r2.get('frame_info_present')}` "
                f"source markers `{r2.get('source_markers_present')}` "
                f"render completed `{r2.get('source_render_completed')}` "
                f"source empty `{r2.get('source_empty_render')}` "
                f"source rendered `{r2.get('source_available')}` "
                f"expected line in excerpt `{r2.get('expected_line_in_rendered_excerpt')}` "
                f"caller completed `{r2.get('caller_completed')}` "
                f"caller marker `{r2.get('program_marker')}` "
                f"no-source `{r2.get('no_source')}`",
                f"- Recorded-path breakpoint phase1: file `{c1.get('breakpoint_file')}` "
                f"requested line `{c1.get('breakpoint_line')}` resolved `{c1.get('resolved')}` "
                f"stopped `{c1.get('stopped')}` displayed `{c1.get('displayed_path')}:{c1.get('displayed_line')}` "
                f"actual stop `{c1.get('actual_stop_path')}:{c1.get('actual_stop_line')}` "
                f"bp moved `{c1.get('bp_moved')}` exact requested line `{c1.get('stopped_at_requested_line')}` "
                f"frame info `{c1.get('frame_info_present')}` "
                f"source markers `{c1.get('source_markers_present')}` "
                f"render completed `{c1.get('source_render_completed')}` "
                f"source empty `{c1.get('source_empty_render')}` "
                f"source rendered `{c1.get('source_available')}` "
                f"expected line in excerpt `{c1.get('expected_line_in_rendered_excerpt')}` "
                f"no-source `{c1.get('no_source')}`",
                f"- Recorded-path breakpoint phase2: file `{c2.get('breakpoint_file')}` "
                f"requested line `{c2.get('breakpoint_line')}` resolved `{c2.get('resolved')}` "
                f"stopped `{c2.get('stopped')}` displayed `{c2.get('displayed_path')}:{c2.get('displayed_line')}` "
                f"actual stop `{c2.get('actual_stop_path')}:{c2.get('actual_stop_line')}` "
                f"bp moved `{c2.get('bp_moved')}` exact requested line `{c2.get('stopped_at_requested_line')}` "
                f"frame info `{c2.get('frame_info_present')}` "
                f"source markers `{c2.get('source_markers_present')}` "
                f"render completed `{c2.get('source_render_completed')}` "
                f"source empty `{c2.get('source_empty_render')}` "
                f"source rendered `{c2.get('source_available')}` "
                f"expected line in excerpt `{c2.get('expected_line_in_rendered_excerpt')}` "
                f"no-source `{c2.get('no_source')}`",
                f"- Compile `{(unit.get('compile') or {}).get('status')}` rc "
                f"`{(unit.get('compile') or {}).get('rc')}`; log "
                f"`{(unit.get('compile') or {}).get('log')}`",
                "",
            ])
    lines.extend([
        "## Donor removal and recipient integrity",
        "",
        f"- Donor `{ctx['donor']}`: attempted `{donor.get('attempted')}`, method "
        f"`{donor.get('method')}`, removed `{donor.get('removed')}`, donor gone "
        f"`{donor.get('donor_gone')}`, still registered in git worktrees "
        f"`{donor.get('still_registered_in_git_worktrees')}`",
        f"- Selected rlib hashes unchanged "
        f"`{measurement.get('selected_rlib_hashes_unchanged')}`; Cargo invocations "
        f"`0`; selected artifacts rebuilt/rewritten `False`; recipient measurement "
        f"mutated `{measurement.get('recipient_measurement_mutated')}`",
        "",
    ])
    if result.get("integrity_errors"):
        lines.append("## Integrity errors")
        lines.extend(f"- {item}" for item in result["integrity_errors"])
        lines.append("")
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
PY
  local provenance_status="unknown"
  if [ -f "$out_json" ]; then
    provenance_status="$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status","unknown"))' "$out_json" 2>/dev/null || echo unknown)"
  fi
  emit provenance "status=$provenance_status" "path=$out_json"
  if [ "$provenance_status" = "donor_removal_failed" ]; then
    note "recipient debug provenance: the exact registered disposable wt-0 was not verifiably removed by git worktree remove with clean before/after lists; no fallback deletion/prune is used (status=donor_removal_failed)."
  fi
  # The benchmark measurement itself is already recorded.  A genuine no-hit is
  # valid C output, but a CU/selection assertion failure, a tool failure, a
  # selected-artifact mutation, or an incomplete/missing probe result means the
  # required provenance evidence was not produced; fail the cell explicitly
  # without rewriting the measurement.
  case "$rc" in
    0) ;;
    3)
      fail_arm "recipient debug provenance recorded an explicit CU/selection assertion failure (status=$provenance_status); benchmark measurement is unchanged and no provenance proof is claimed"
      ;;
    4)
      fail_arm "recipient debug provenance found selected rlib mutation (exit $rc); evidence retained under $prov_dir"
      ;;
    5)
      fail_arm "recipient debug provenance crashed unexpectedly (exit $rc); evidence retained under $prov_dir"
      ;;
    6)
      fail_arm "recipient debug provenance hit a tool failure (launch/crash/timeout/git failure or missing LLDB metadata) (exit $rc, status=$provenance_status); evidence retained under $prov_dir"
      ;;
    7)
      fail_arm "recipient debug provenance produced an incomplete or missing probe result (exit $rc, status=$provenance_status); genuine no-hit is valid but absent/incomplete evidence is not; retained under $prov_dir"
      ;;
    *)
      fail_arm "recipient debug provenance exited $rc unexpectedly (status=$provenance_status); evidence retained under $prov_dir"
      ;;
  esac
}

run_recipient_debug_provenance

STATUS="ok"
REASON=""
log "scenario-one arm $ARM completed"
exit 0
