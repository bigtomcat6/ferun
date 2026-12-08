# shellcheck shell=bash
# Hosted-only launchd evidence helpers.
#
# Sourced by scenario-one-apfs.sh (ordinary install failure) and by
# launchd-diagnostic.sh (the focused 2x2 bootstrap diagnostic).  Raw captures
# are staged in a private 0700 directory; only an explicit allowlist of
# sanitized facts is atomically published into the caller's upload directory.
# The exact plist bytes and launchctl environment are never copied.
#
# Safety rules enforced by callers, not here:
#   * never sudo, never `ferun maintain`, never kickstart a ferun job;
#   * the product's FERUN_LAUNCHD_DIAGNOSTICS_DIR is a private, pre-created,
#     owner-only directory outside the measured HOME image;
#   * uploaded artifacts are filtered/bounded and never include the ambient
#     environment or an unrestricted system log.

# Shared by the formal receipt/recovery checks and the focused rollback check.
LAUNCHD_TRUST_PY="$(cat <<'PY'
import contextlib
import os
import stat
import sys


def check_launchd_acl(fd):
    if sys.platform != "darwin":
        return
    import ctypes as c
    import errno

    # Match product path trust: ACL_EXTENDED_DENY, never an access grant.
    libc = c.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.restype = c.c_void_p
    libc.acl_get_entry.argtypes = (c.c_void_p, c.c_int, c.POINTER(c.c_void_p))
    libc.acl_get_tag_type.argtypes = (c.c_void_p, c.POINTER(c.c_uint))
    libc.acl_free.argtypes = (c.c_void_p,)
    acl = libc.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        if c.get_errno() != errno.ENOENT:
            raise OSError(c.get_errno(), "cannot inspect path ACL")
        return
    try:
        entry, tag, index = c.c_void_p(), c.c_uint(), 0
        while libc.acl_get_entry(acl, index, c.byref(entry)) == 0:
            if libc.acl_get_tag_type(entry, c.byref(tag)) != 0 or tag.value != 2:
                raise ValueError("path ACL may grant access")
            index = -1  # ACL_NEXT_ENTRY
        if c.get_errno() != errno.EINVAL:
            raise OSError(c.get_errno(), "cannot inspect path ACL entry")
    finally:
        libc.acl_free(acl)


@contextlib.contextmanager
def launchd_trusted_dir(path):
    if not path.startswith("/") or path.startswith("//") or os.path.normpath(path) != path:
        raise ValueError(f"not an absolute, normalized directory: {path}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open("/", flags)
    try:
        for name in [*filter(None, path.split("/")), None]:
            meta = os.fstat(fd)
            root_sticky = meta.st_uid == 0 and meta.st_mode & stat.S_ISVTX
            if meta.st_uid not in (0, os.geteuid()) or (meta.st_mode & 0o022 and not root_sticky):
                raise ValueError(f"untrusted ancestor of {path}")
            check_launchd_acl(fd)
            if name is None:
                break
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_launchd_private_file(path):
    directory, name = os.path.split(path)
    if name in ("", ".", ".."):
        raise ValueError(f"not a normalized file path: {path}")
    with launchd_trusted_dir(directory) as parent:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_nlink != 1
                    or meta.st_mode & 0o077 or not 0 < meta.st_size <= 1048576):
                raise ValueError(f"not a private, singly linked regular file: {path}")
            check_launchd_acl(fd)
            data = stream.read(meta.st_size + 1)
            live = os.stat(name, dir_fd=parent, follow_symlinks=False)
            fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
                      "st_mtime_ns", "st_ctime_ns")
            if len(data) != meta.st_size or any(getattr(meta, k) != getattr(live, k) for k in fields):
                raise ValueError(f"file changed while reading: {path}")
            return data
PY
)"

launchd_evidence_sha256() {
    shasum -a 256 "$1" | awk '{print $1}'
}

# Shared, read-only owner+permission predicate for private directories that
# must be exactly owner-rwx 0700.  MODE is the permission field from Darwin
# `stat -f '%Mp%Lp'` (four digits, e.g. 0700) or `stat -f '%Lp'` (three
# digits, e.g. 700); both spellings describe the same numeric permission set.
# Malformed/non-octal text, special mode bits (setuid/setgid/sticky) and every
# mode other than exactly 0700 are rejected.  It only compares its arguments.
private_dir_owner_mode_ok() {
    local owner="$1" mode="$2" expected_owner="$3"
    [ "$owner" = "$expected_owner" ] || return 1
    case "$mode" in
        700|0700) return 0 ;;
        *) return 1 ;;
    esac
}

# Inert self-test helper: assert the predicate result against a literal case.
# It only compares arguments and writes to stdout/stderr, never the filesystem.
_private_dir_owner_mode_expect() {
    local want="$1" owner="$2" mode="$3" expected_owner="$4" label="$5" got
    if private_dir_owner_mode_ok "$owner" "$mode" "$expected_owner"; then
        got=0
    else
        got=1
    fi
    if [ "$got" -ne "$want" ]; then
        printf 'FAIL %s: owner=%s mode=%s rc=%s want=%s\n' \
            "$label" "$owner" "$mode" "$got" "$want" >&2
        return 1
    fi
    printf 'ok %s\n' "$label"
    return 0
}

# Dedicated inert self-test.  It makes no files/temp files and runs no
# launchctl/ferun command; it only compares literal stat values plus, when the
# script exists, one read-only stat of this file itself.
private_dir_owner_mode_self_test() {
    local uid failures=0 path owner mode want
    uid="$(id -u)"
    _private_dir_owner_mode_expect 0 "$uid" 0700 "$uid" \
        '0700 same owner accepted' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 0 "$uid" 700 "$uid" \
        '700 same owner accepted' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 1 "$uid" 0755 "$uid" \
        '0755 rejected' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 1 "$((uid + 1))" 0700 "$uid" \
        'wrong owner rejected' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 1 "$uid" 1700 "$uid" \
        'special bits rejected' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 1 "$uid" 07x0 "$uid" \
        'malformed octal rejected' || failures=$((failures + 1))
    _private_dir_owner_mode_expect 1 "$uid" 07000 "$uid" \
        'overlong mode rejected' || failures=$((failures + 1))
    path="${BASH_SOURCE[0]:-}"
    if [ -e "$path" ]; then
        owner="$(/usr/bin/stat -f '%u' "$path" 2>/dev/null || true)"
        mode="$(/usr/bin/stat -f '%Mp%Lp' "$path" 2>/dev/null || true)"
        if [ -n "$owner" ] && [ -n "$mode" ]; then
            want=1
            [ "$owner" = "$uid" ] || want=1
            if [ "$owner" = "$uid" ] && { [ "$mode" = 0700 ] || [ "$mode" = 700 ]; }; then
                want=0
            fi
            _private_dir_owner_mode_expect "$want" "$owner" "$mode" "$uid" \
                'read-only stat of this file' || failures=$((failures + 1))
        fi
    fi
    if [ "$failures" -ne 0 ]; then
        printf 'self-test: %s case(s) failed\n' "$failures" >&2
        return 1
    fi
    printf 'self-test: all cases passed\n'
    return 0
}

# Guarded entrypoint: sourcing this file has no side effects; the self-test
# runs only when this file is executed directly with --self-test.
if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
    case "${1:-}" in
        --self-test) private_dir_owner_mode_self_test; exit $? ;;
        *)
            printf 'usage: %s --self-test\n' "$0" >&2
            exit 2
            ;;
    esac
fi

# A caller may pin one private staging directory; otherwise a private temp
# directory is created per call.  Raw files are mode 0600 and never uploaded.
launchd_evidence_raw_dir() {
    local raw
    if [ -n "${LAUNCHD_EVIDENCE_RAW_DIR:-}" ]; then
        mkdir -p "$LAUNCHD_EVIDENCE_RAW_DIR" 2>/dev/null ||
            return 1
        chmod 0700 "$LAUNCHD_EVIDENCE_RAW_DIR" 2>/dev/null || return 1
        printf '%s\n' "$LAUNCHD_EVIDENCE_RAW_DIR"
        return 0
    fi
    raw="$(mktemp -d "${TMPDIR:-/tmp}/ferun-launchd-raw.XXXXXX")" || return 1
    chmod 0700 "$raw"
    printf '%s\n' "$raw"
}

# Atomically move a completed private artifact into the upload directory.
launchd_evidence_publish() {
    local source="$1" destination="$2"
    [ -f "$source" ] || return 1
    chmod 0600 "$source" 2>/dev/null || true
    mv -f "$source" "$destination"
}

# Replace only the two diagnostic roots and unrelated local usernames.  The
# job label/nonce, rc values, mount paths and Owners facts are preserved for
# the report; unrelated log lines are dropped by the caller before this runs.
LAUNCHD_REDACT_PY="$(cat <<'PY'
import re
import sys

home = sys.argv[1] if len(sys.argv) > 1 else ""
mount = sys.argv[2] if len(sys.argv) > 2 else ""
for line in sys.stdin:
    if home:
        line = line.replace(home, "<HOME>")
    if mount:
        line = line.replace(mount, "<MOUNT>")
    line = re.sub(r"/Users/[^/\s:]+", "/Users/<redacted>", line)
    if len(line) > 2000:
        line = line[:2000] + "<truncated>\n"
    sys.stdout.write(line)
PY
)"

launchd_evidence_redact() {
    python3 -c "$LAUNCHD_REDACT_PY" "$1" "${2:-}"
}

# Emit one JSON record for a file (or a missing/refused source).
#   launchd_evidence_record_file SOURCE OUT [NAME] [REASON]
# SOURCE may be empty for a refused/missing input; OUT is the evidence copy.
launchd_evidence_record_file() {
    local source="$1" evidence="$2" name="${3:-}" reason="${4:-unknown}"
    python3 - "$evidence" "$source" "$name" "$reason" <<'PY'
import hashlib
import grp
import json
import os
import pwd
import sys
import time

evidence, source, name, reason = sys.argv[1:5]
row = {
    "name": name,
    "source": source,
    "present": bool(source) and os.path.lexists(source),
    "copied": reason == "copied",
    "reason": reason,
}
if source and os.path.lexists(source):
    st = os.lstat(source)
    row.update({
        "size": st.st_size,
        "mode": oct(st.st_mode & 0o7777),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": pwd.getpwuid(st.st_uid).pw_name,
        "group": grp.getgrgid(st.st_gid).gr_name,
        "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
        "symlink": os.path.islink(source),
        "regular": os.path.isfile(source) and not os.path.islink(source),
    })
if evidence and os.path.isfile(evidence) and not os.path.islink(evidence):
    with open(evidence, "rb") as stream:
        row["sha256"] = hashlib.sha256(stream.read()).hexdigest()
print(json.dumps(row, sort_keys=True))
PY
}

# Resolve exactly one fresh attempt child inside the pre-created diagnostics
# directory (or accept the attempt directory itself).  Multiple/stale children
# are refused rather than guessed at.
launchd_evidence_attempt_dir() {
    local root="$1" child="" candidate entries
    [ -d "$root" ] || return 1
    case "$(basename "$root")" in
        attempt-*)
            [ -d "$root" ] && [ ! -L "$root" ] || return 1
            printf '%s\n' "$root"
            return 0
            ;;
    esac
    for candidate in "$root"/attempt-*; do
        [ -d "$candidate" ] || continue
        [ -L "$candidate" ] && return 1
        if [ -n "$child" ]; then
            return 1
        fi
        child="$candidate"
    done
    [ -n "$child" ] || return 1
    entries="$(find "$root" -mindepth 1 -maxdepth 1 -print | wc -l | tr -d ' ')"
    [ "$entries" = "1" ] || return 1
    printf '%s\n' "$child"
}

# Sanitize the product's bootstrap-before.txt.  Only named facts are
# published; arbitrary value blocks are reduced to byte counts/digests, and
# every stderr body is redacted and bounded.
LAUNCHD_BEFORE_PY="$(cat <<'PY'
import hashlib
import json
import re
import sys

path, out = sys.argv[1:3]
home = sys.argv[3] if len(sys.argv) > 3 else ""
mount = sys.argv[4] if len(sys.argv) > 4 else ""
ALLOW_SCALAR = {
    "schema", "domain", "service_target", "definition_path",
    "definition_sha256", "definition_artifact", "plist_lint_written",
    "label_identity_matches_receipt",
    "definition.path", "definition.kind", "definition.uid", "definition.gid",
    "definition.mode", "definition.nlink", "definition.len",
    "definition.error", "definition_parent.path", "definition_parent.kind",
    "definition_parent.uid", "definition_parent.gid", "definition_parent.mode",
    "definition_parent.nlink", "definition_parent.len", "definition_parent.error",
    "stdout_log.path", "stdout_log.kind", "stdout_log.uid", "stdout_log.gid",
    "stdout_log.mode", "stdout_log.nlink", "stdout_log.len", "stdout_log.error",
    "stderr_log.path", "stderr_log.kind", "stderr_log.uid", "stderr_log.gid",
    "stderr_log.mode", "stderr_log.nlink", "stderr_log.len", "stderr_log.error",
}
COMMAND_STEMS = ("plist_lint", "domain_print", "label_print")
COMMAND_KEYS = ("program", "status", "success", "stdout_bytes", "stdout_sha256")

def redact(text):
    if home:
        text = text.replace(home, "<HOME>")
    if mount:
        text = text.replace(mount, "<MOUNT>")
    text = re.sub(r"/Users/[^/\s:]+", "/Users/<redacted>", text)
    return text[:2000]

try:
    text = open(path, encoding="utf-8", errors="replace").read()
except OSError as error:
    payload = {"schema": "ferun.launchd.bootstrap-before-sanitized/v1",
               "read_error": str(error), "fields": {}, "commands": {}}
    with open(out, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    sys.exit(0)

lines = text.splitlines()
fields = {}
commands = {}
i = 0
while i < len(lines):
    line = lines[i]
    block = re.match(r"^([A-Za-z0-9_.]+)<<$", line)
    if block:
        key = block.group(1)
        body = []
        i += 1
        while i < len(lines) and lines[i] != ">>":
            body.append(lines[i])
            i += 1
        data = "\n".join(body).encode("utf-8")
        stem, _, leaf = key.rpartition(".")
        if stem in COMMAND_STEMS and leaf in COMMAND_KEYS:
            commands.setdefault(stem, {})[leaf] = (
                len(data) if leaf == "stdout_bytes" else
                hashlib.sha256(data).hexdigest() if leaf == "stdout_sha256" else
                redact(data.decode("utf-8", "replace")) if leaf == "stderr" else
                data.decode("utf-8", "replace")
            )
        i += 1
        continue
    if "=" in line:
        key, value = line.split("=", 1)
        key = key.strip()
        if key in ALLOW_SCALAR:
            fields[key] = redact(value)
        elif key.startswith(tuple(f"{stem}." for stem in COMMAND_STEMS)):
            stem, _, leaf = key.rpartition(".")
            if leaf in COMMAND_KEYS:
                commands.setdefault(stem, {})[leaf] = (
                    redact(value) if leaf == "stderr" else value
                )
    i += 1

payload = {
    "schema": "ferun.launchd.bootstrap-before-sanitized/v1",
    "source_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    "fields": fields,
    "commands": commands,
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
)"

# Sanitize bootstrap-result.json: keep only the named status/digest fields and
# redacted stderr; never publish stdout bodies, arguments or environment.
LAUNCHD_RESULT_PY="$(cat <<'PY'
import hashlib
import json
import re
import sys

path, out = sys.argv[1:3]
home = sys.argv[3] if len(sys.argv) > 3 else ""
mount = sys.argv[4] if len(sys.argv) > 4 else ""

def redact(value):
    text = value if isinstance(value, str) else str(value)
    if home:
        text = text.replace(home, "<HOME>")
    if mount:
        text = text.replace(mount, "<MOUNT>")
    text = re.sub(r"/Users/[^/\s:]+", "/Users/<redacted>", text)
    return text[:2000]

def command(value):
    if not isinstance(value, dict):
        return None
    return {
        "program": redact(value.get("program") or ""),
        "status": value.get("status"),
        "success": value.get("success"),
        "stdout_bytes": value.get("stdout_bytes"),
        "stdout_sha256": value.get("stdout_sha256"),
        "stderr": redact(value.get("stderr") or ""),
        "error": redact(value.get("error") or ""),
    }

def metadata(value):
    if not isinstance(value, dict):
        return None
    keys = ("path", "kind", "uid", "gid", "mode", "nlink", "len", "error")
    payload = {key: value.get(key) for key in keys if key in value}
    for key in ("path", "error"):
        if key in payload:
            payload[key] = redact(payload[key])
    return payload

try:
    document = json.load(open(path, encoding="utf-8"))
except Exception as error:  # noqa: BLE001 - report the literal failure
    payload = {"schema": "ferun.launchd.bootstrap-result-sanitized/v1",
               "read_error": redact(str(error))}
else:
    payload = {
        "schema": "ferun.launchd.bootstrap-result-sanitized/v1",
        "outcome": document.get("outcome"),
        "classification": document.get("classification"),
        "classification_source": document.get("classification_source"),
        "domain": document.get("domain"),
        "service_target": document.get("service_target"),
        "definition_path": redact(document.get("definition_path") or ""),
        "definition_sha256": document.get("definition_sha256"),
        "definition_artifact": redact(document.get("definition_artifact") or ""),
        "before_artifact": redact(document.get("before_artifact") or ""),
        "label_identity_matches_receipt": document.get("label_identity_matches_receipt"),
        "plist_lint": command(document.get("plist_lint")),
        "domain_print": command(document.get("domain_print")),
        "label_print": command(document.get("label_print")),
        "definition": metadata(document.get("definition")),
        "definition_parent": metadata(document.get("definition_parent")),
        "stdout_log": metadata(document.get("stdout_log")),
        "stderr_log": metadata(document.get("stderr_log")),
        "bootstrap": command(document.get("bootstrap")),
    }
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
)"

# Copy only sanitized allowlist facts from the single fresh attempt child.
# The exact private bytes (definition.plist.bytes, or legacy definition.plist)
# are recorded by digest/metadata and never copied to an upload path.
launchd_evidence_copy_inputs() {
    local src="$1" out="$2" name source size reason row attempt raw
    mkdir -p "$out"
    attempt="$(launchd_evidence_attempt_dir "$src" || true)"
    [ -n "$attempt" ] || return 1
    raw="$(launchd_evidence_raw_dir)" || return 1
    : >"$out/files.jsonl"
    for name in definition.plist.bytes definition.plist bootstrap-before.txt bootstrap-result.json; do
        source="$attempt/$name"
        reason=""
        if [ ! -e "$source" ] && [ ! -L "$source" ]; then
            reason="missing"
        elif [ -L "$source" ]; then
            reason="symlink-refused"
        elif [ ! -f "$source" ]; then
            reason="not-a-regular-file"
        else
            size="$(stat -f '%z' "$source" 2>/dev/null || echo 0)"
            if [ "$size" -gt 1048576 ]; then
                reason="oversized"
            fi
        fi
        if [ "$name" = "definition.plist.bytes" ] || [ "$name" = "definition.plist" ]; then
            if [ -z "$reason" ]; then
                row="$(launchd_evidence_record_file "" "$source" "$name" "private-not-uploaded")"
            else
                row="$(launchd_evidence_record_file "" "$source" "$name" "$reason")"
            fi
            printf '%s\n' "$row" >>"$out/files.jsonl"
            continue
        fi
        if [ -z "$reason" ] && [ "$name" = "bootstrap-before.txt" ]; then
            python3 -c "$LAUNCHD_BEFORE_PY" "$source" "$raw/before.json" "$HOME" "${LAUNCHD_EVIDENCE_MOUNT:-}" || reason="sanitize-failed"
            if [ -z "$reason" ]; then
                launchd_evidence_publish "$raw/before.json" "$out/bootstrap-before.json"
                row="$(launchd_evidence_record_file "$out/bootstrap-before.json" "$out/bootstrap-before.json" bootstrap-before.json sanitized)" || return 1
                printf '%s\n' "$row" >>"$out/files.jsonl"
            fi
        elif [ -z "$reason" ] && [ "$name" = "bootstrap-result.json" ]; then
            python3 -c "$LAUNCHD_RESULT_PY" "$source" "$raw/result.json" "$HOME" "${LAUNCHD_EVIDENCE_MOUNT:-}" || reason="sanitize-failed"
            if [ -z "$reason" ]; then
                launchd_evidence_publish "$raw/result.json" "$out/bootstrap-result.json"
                row="$(launchd_evidence_record_file "$out/bootstrap-result.json" "$out/bootstrap-result.json" bootstrap-result.json sanitized)" || return 1
                printf '%s\n' "$row" >>"$out/files.jsonl"
            fi
        fi
        if [ -z "$reason" ]; then
            continue
        fi
        row="$(launchd_evidence_record_file "" "$source" "$name" "$reason")"
        printf '%s\n' "$row" >>"$out/files.jsonl"
    done
    python3 - "$out/files.jsonl" "$out/input-files.json" <<'PY'
import json
import sys

src, out = sys.argv[1:3]
rows = []
with open(src, encoding="utf-8") as stream:
    for line in stream:
        line = line.strip()
        if line:
            rows.append(json.loads(line))
with open(out, "w", encoding="utf-8") as stream:
    json.dump({
        "schema": "ferun.launchd-diagnostics-inputs/v1",
        "files": rows,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    rm -f "$out/files.jsonl"
}

# Every existing ancestor of PATH, leaf to root.  Ownership/mode of each
# ancestor is the launchd owner/auth evidence the hosted runner can capture
# without sudo.
launchd_evidence_stat_chain() {
    local path="$1" out="$2"
    python3 - "$path" "$out" <<'PY'
import grp
import json
import os
import pwd
import sys

path, out = sys.argv[1:3]
path = os.path.abspath(path)
parts = []
current = path
while True:
    parts.append(current)
    parent = os.path.dirname(current)
    if parent == current:
        break
    current = parent
rows = []
for item in reversed(parts):
    try:
        st = os.lstat(item)
    except OSError as error:
        rows.append({"path": item, "missing": True, "error": str(error)})
        continue
    rows.append({
        "path": item,
        "missing": False,
        "type": (
            "symlink" if os.path.islink(item)
            else "directory" if os.path.isdir(item)
            else "file" if os.path.isfile(item)
            else "other"
        ),
        "mode": oct(st.st_mode & 0o7777),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": pwd.getpwuid(st.st_uid).pw_name,
        "group": grp.getgrgid(st.st_gid).gr_name,
        "nlink": st.st_nlink,
    })
with open(out, "w", encoding="utf-8") as stream:
    json.dump({
        "schema": "ferun.launchd-ancestors/v1",
        "path": path,
        "ancestors": rows,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

# Publish only the target volume's allowlisted filesystem/ownership facts.
launchd_evidence_diskutil() {
    local mount="$1" out="$2" raw rc=0
    mkdir -p "$out" || return 1
    raw="$(launchd_evidence_raw_dir)" || return 1
    /usr/sbin/diskutil info "$mount" >"$raw/diskutil-info.txt" 2>"$raw/diskutil-info.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/diskutil-info.rc"
    grep -E '^[[:space:]]*Owners:[[:space:]]+(Enabled|Disabled)[[:space:]]*$' \
        "$raw/diskutil-info.txt" >"$out/owners.txt" || true
    grep -E '^[[:space:]]*Type \(Bundle\):[[:space:]]+apfs[[:space:]]*$' \
        "$raw/diskutil-info.txt" >"$out/filesystem.txt" || true
}

# Pre/post bootstrap probes.  Raw launchctl output is private and discarded;
# only the numeric exit status is published.  No launchctl print state/text is
# parsed or retained.  A label is reported as ``not-probed`` when no exact
# intended label was supplied.
LAUNCHD_PROBES_PY="$(cat <<'PY'
import json
import os
import sys

raw, out, label = sys.argv[1:4]


def exit_code(name):
    try:
        return int(open(os.path.join(raw, name + ".rc"), encoding="utf-8").read().strip())
    except (OSError, ValueError):
        return None


def target_status(domain_rc, value):
    if domain_rc != 0:
        # A failed domain probe is unknown, never absent.
        return "unknown"
    if value == 0:
        return "present"
    if value == 113:
        return "absent"
    return "unknown"


domain_rc = exit_code("domain-print")
label_rc = exit_code("label-print") if label else None
payload = {
    "schema": "ferun.launchd-probes-sanitized/v1",
    "status_only": True,
    "domain": {
        "exit_code": domain_rc,
        "status": "present" if domain_rc == 0 else "unknown",
    },
    "disabled": {
        "exit_code": exit_code("disabled-print"),
    },
    "label": (
        {
            "probed": True,
            "label": label,
            "exit_code": label_rc,
            "status": target_status(domain_rc, label_rc),
        }
        if label
        else {"probed": False, "status": "not-probed", "exit_code": None}
    ),
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
)"

launchd_evidence_probes() {
    local domain="$1" label="$2" out="$3" raw prefix
    mkdir -p "$out"
    raw="$(launchd_evidence_raw_dir)" || return 1
    prefix="$raw/probes.$$.$RANDOM"
    mkdir -m 0700 "$prefix" 2>/dev/null || return 1
    set +e
    /bin/launchctl print "$domain" >/dev/null 2>&1
    echo "$?" >"$prefix/domain-print.rc"
    /bin/launchctl print-disabled "$domain" >/dev/null 2>&1
    echo "$?" >"$prefix/disabled-print.rc"
    if [ -n "$label" ]; then
        /bin/launchctl print "$domain/$label" >/dev/null 2>&1
        echo "$?" >"$prefix/label-print.rc"
    fi
    set -e
    python3 -c "$LAUNCHD_PROBES_PY" "$prefix" "$raw/probes.json" "$label" || return 1
    launchd_evidence_publish "$raw/probes.json" "$out/probes.json"
    rm -rf "$prefix"
}

# A five-minute window around the failure. Publish timestamps and fixed
# event classes only, not arbitrary messages/paths from the unified log.
launchd_evidence_log_show() {
    local label="$1" out="$2" start end rc=0 pattern raw filtered rawlog
    mkdir -p "$out"
    raw="$(launchd_evidence_raw_dir)" || return 1
    filtered="$raw/log.$$.$RANDOM"
    rawlog="$raw/launchd-log.$$.$RANDOM.raw"
    start="$(date -u -v-5M '+%Y-%m-%d %H:%M:%S')"
    end="$(date -u '+%Y-%m-%d %H:%M:%S')"
    printf '%s .. %s UTC (log show --last 5m)\n' "$start" "$end" >"$out/launchd-log-window.txt"
    pattern='(process == "launchd" OR process == "launchctl")'
    if [[ "$label" =~ ^[A-Za-z0-9._-]{1,255}$ ]]; then
        pattern="$pattern AND (eventMessage CONTAINS \"$label\" OR eventMessage CONTAINS[c] \"bootstrap\")"
    else
        label=""
        pattern="$pattern AND eventMessage CONTAINS[c] \"bootstrap\""
    fi
    /usr/bin/log show --last 5m --style syslog \
        --predicate "$pattern" >"$rawlog" 2>"$raw/launchd-log.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/launchd-log.rc"
    python3 - "$rawlog" "$label" <<'PY' >"$filtered" || return 1
import re, sys

path, label = sys.argv[1:3]
events = ("bootstrap", "bootout", "could not find service", "operation not permitted",
          "permission denied", "not owned", "owned by", "bad ownership", "input/output error")
with open(path, encoding="utf-8", errors="replace") as stream:
    count = 0
    for line in stream:
        stamp = re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?[+-]\d{4}", line)
        exact = bool(label and re.search(r"(?<![\w.-])" + re.escape(label) + r"(?![\w.-])", line))
        classes = [event for event in events if event in line.casefold()]
        if stamp and (exact or "bootstrap" in classes):
            print(stamp.group(), "exact-label" if exact else "bootstrap-context", "; ".join(classes))
            count += 1
            if count == 800:
                break
PY
    launchd_evidence_publish "$filtered" "$out/launchd-log.txt" || return 1
    rm -f "$rawlog" "$raw/launchd-log.stderr"
}

# Publish only sanitized plist facts: key names, trigger facts, lint status,
# digest and metadata.  No arbitrary values or environment bodies are copied.
LAUNCHD_PLIST_PY="$(cat <<'PY'
import hashlib
import json
import os
import plistlib
import re
import sys

path, out = sys.argv[1:3]
home = sys.argv[3] if len(sys.argv) > 3 else ""
mount = sys.argv[4] if len(sys.argv) > 4 else ""
FORBIDDEN = (
    "RunAtLoad", "KeepAlive", "WatchPaths", "QueueDirectories",
    "StartOnMount", "MachServices", "Sockets", "LaunchEvents",
)

def redact(text):
    if home:
        text = text.replace(home, "<HOME>")
    if mount:
        text = text.replace(mount, "<MOUNT>")
    return re.sub(r"/Users/[^/\s:]+", "/Users/<redacted>", text)[:2000]

try:
    with open(path, "rb") as stream:
        document = plistlib.load(stream)
    parse_error = None
except Exception as error:  # noqa: BLE001
    document = {}
    parse_error = redact(str(error))
try:
    st = os.lstat(path)
    metadata = {
        "size": st.st_size,
        "mode": oct(st.st_mode & 0o7777),
        "uid": st.st_uid,
        "gid": st.st_gid,
    }
except OSError as error:
    metadata = {"error": redact(str(error))}
interval = document.get("StartInterval") if isinstance(document, dict) else None
payload = {
    "schema": "ferun.launchd.plist-facts/v1",
    "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
    "keys": sorted(document) if isinstance(document, dict) else [],
    "label": document.get("Label") if isinstance(document, dict) else None,
    "program_arguments_count": len(document.get("ProgramArguments") or [])
        if isinstance(document, dict) else 0,
    "start_interval": interval if isinstance(interval, int) else None,
    "timer_only": (
        isinstance(interval, int) and interval == 3600 and
        not any(key in document for key in FORBIDDEN)
    ) if isinstance(document, dict) else False,
    "forbidden_keys": [key for key in FORBIDDEN if key in document]
        if isinstance(document, dict) else [],
    "environment_keys": sorted(document.get("EnvironmentVariables") or {})
        if isinstance(document, dict) and isinstance(document.get("EnvironmentVariables"), dict)
        else [],
    "parse_error": parse_error,
    "metadata": metadata,
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
)"

launchd_evidence_plist() {
    local plist="$1" out="$2" raw
    mkdir -p "$out"
    raw="$(launchd_evidence_raw_dir)" || return 1
    set +e
    /usr/bin/plutil -lint "$plist" >"$raw/plist-lint.txt" 2>&1
    local lint_rc=$?
    set -e
    python3 -c "$LAUNCHD_PLIST_PY" "$plist" "$raw/plist-facts.json" "$HOME" "${LAUNCHD_EVIDENCE_MOUNT:-}" || return 1
    launchd_evidence_publish "$raw/plist-facts.json" "$out/plist-facts.json"
    printf '%s\n' "$lint_rc" >"$out/plist-lint.rc"
    if [ "$lint_rc" -ne 0 ]; then
        launchd_evidence_redact "$HOME" "${LAUNCHD_EVIDENCE_MOUNT:-}" \
            <"$raw/plist-lint.txt" >"$out/plist-lint.txt" 2>/dev/null || true
    fi
    rm -f "$raw/plist-lint.txt"
}
