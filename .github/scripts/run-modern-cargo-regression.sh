#!/usr/bin/env bash
# Reusable hosted verification for one modern Cargo Cargo/rustc pair.
#
# The production supported list in src/cargo_version.rs is exact and
# stable-only. A currently unreleased beta can be measured without shipping a
# bypass: when ADMIT_TOKEN is non-empty this script patches that one token into
# an ephemeral copy of the list for the duration of this process, runs the same
# clippy/full-suite/hosted regressions, and restores the file on exit. The
# workflow verifies the file is byte-identical afterwards. Stable releases use
# an empty ADMIT_TOKEN after the product list is updated.
#
# Usage:
#   run-modern-cargo-regression.sh LABEL CARGO RUSTC EXPECTED_VERSION [ADMIT_TOKEN]
#
# CARGO and RUSTC must be absolute executables. EXPECTED_VERSION is the exact
# `cargo --version` / `rustc -vV` version token (for example 1.100.1 or
# 1.101.0-beta.5). ADMIT_TOKEN, when set, must equal EXPECTED_VERSION.
set -euo pipefail

label="${1:?usage: run-modern-cargo-regression.sh LABEL CARGO RUSTC EXPECTED_VERSION [ADMIT_TOKEN]}"
cargo="${2:?absolute Cargo path}"
rustc="${3:?absolute rustc path}"
expected="${4:?exact Cargo/rustc version token}"
admit="${5:-}"
harness_cargo="${HARNESS_CARGO:-cargo}"

[[ "$label" =~ ^[a-z0-9._-]+$ ]] || {
  printf 'error: invalid label %s\n' "$label" >&2
  exit 2
}
[[ "$cargo" = /* && -x "$cargo" ]] || {
  printf 'error: Cargo must be an absolute executable: %s\n' "$cargo" >&2
  exit 2
}
[[ "$rustc" = /* && -x "$rustc" ]] || {
  printf 'error: rustc must be an absolute executable: %s\n' "$rustc" >&2
  exit 2
}
if [[ -n "$admit" && "$admit" != "$expected" ]]; then
  printf 'error: ADMIT_TOKEN=%s must equal EXPECTED_VERSION=%s\n' "$admit" "$expected" >&2
  exit 2
fi

cargo_identity="$("$cargo" --version)"
rustc_identity="$("$rustc" -vV)"
case "$cargo_identity" in
  "cargo $expected "*) ;;
  *)
    printf 'error: expected cargo %s, got %s\n' "$expected" "$cargo_identity" >&2
    exit 1
    ;;
esac
case "$rustc_identity" in
  "rustc $expected "*) ;;
  *)
    printf 'error: expected rustc %s, got %s\n' "$expected" "$rustc_identity" >&2
    exit 1
    ;;
esac
host="$("$rustc" -vV | awk -F': ' '/^host: / {print $2}')"
[[ "$host" = "x86_64-apple-darwin" ]] || {
  printf 'error: rustc host is %s, expected x86_64-apple-darwin\n' "$host" >&2
  exit 1
}

printf 'modern_cargo_label=%s\n' "$label"
printf 'modern_cargo_cargo=%s\n' "$cargo"
printf 'modern_cargo_rustc=%s\n' "$rustc"
printf 'modern_cargo_identity=%s\n' "$cargo_identity"
printf 'modern_cargo_rustc_identity=%s\n' "$rustc_identity"
printf 'modern_cargo_admit_token=%s\n' "${admit:-<none>}"

backup="$(mktemp "${TMPDIR:-/tmp}/ferun-cargo-version.XXXXXXXX")"
cp src/cargo_version.rs "$backup"
restore_list() {
  cp "$backup" src/cargo_version.rs
  rm -f "$backup"
}
trap restore_list EXIT

if [[ -n "$admit" ]]; then
  python3 - "$admit" <<'PY'
from pathlib import Path
import re
import sys

token = sys.argv[1]
path = Path("src/cargo_version.rs")
text = path.read_text()
match = re.search(
    r'pub const SUPPORTED_STABLE_CARGO_VERSIONS: &\[&str\] = &\[(.*?)\];', text, re.S
)
if match is None:
    raise SystemExit("supported list is not one parseable array")
entries = re.findall(r'"([^"]+)"', match.group(1))
if token in entries:
    raise SystemExit(f"{token} is already in the product list; refusing a redundant CI patch")
entries = [token] + entries
replacement = 'pub const SUPPORTED_STABLE_CARGO_VERSIONS: &[&str] = &[' + ", ".join(
    f'"{entry}"' for entry in entries
) + "];"
path.write_text(text[:match.start()] + replacement + text[match.end():])
PY
fi

# The supported list must now parse as Rust and contain the exact token
# exactly once; a malformed injection fails here instead of at fmt.
python3 - "$expected" <<'PY'
from pathlib import Path
import re
import sys

token = sys.argv[1]
text = Path("src/cargo_version.rs").read_text()
match = re.search(
    r'pub const SUPPORTED_STABLE_CARGO_VERSIONS: &\[&str\] = &\[(.*?)\];', text, re.S
)
if match is None:
    raise SystemExit("supported list is not one parseable array")
entries = re.findall(r'"([^"]+)"', match.group(1))
if entries.count(token) != 1:
    raise SystemExit(f"exact token {token} is not in the ephemeral supported list: {entries}")
PY

# Direct binaries only: no rustup selector survives into product proofs, and no
# inherited target/wrapper/config override reaches the fixtures.
unset RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_TARGET_DIR CARGO_BUILD_BUILD_DIR
unset CARGO_BUILD_TARGET_DIR CARGO_BUILD_TARGET RUSTC_WRAPPER
unset RUSTC_WORKSPACE_WRAPPER RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_TERM_COLOR=never
export NO_COLOR=1
export FERUN_TEST_CARGO="$cargo"
export FERUN_FIXTURE_MODERN_CARGO="$cargo"
export FERUN_HOSTED_TEST_VOLUME="${FERUN_FIXTURE_ROOT:?run after provisioning the APFS fixture}"
export FERUN_FIXTURE_LEGACY_CARGO="${FERUN_FIXTURE_LEGACY_CARGO:?run after the pinned 1.91.1 setup step}"
export FERUN_FIXTURE_TRANSITIONAL_CARGO="${FERUN_FIXTURE_TRANSITIONAL_CARGO:?run after the pinned 1.99.0 setup step}"
fixture_root="${FERUN_HOSTED_TEST_VOLUME}"

printf '%s\n' '== cargo fmt --check'
"$harness_cargo" fmt --check

printf '%s\n' '== cargo clippy --all-targets -- -D warnings'
"$harness_cargo" clippy --all-targets -- -D warnings

printf '%s\n' '== cargo test --locked --no-fail-fast'
"$harness_cargo" test --locked --no-fail-fast

# Prove the modern build-space fixture measured the exact explicit producer,
# not the ambient runner. The test prints the identity; a missing or different
# line is a hard failure, so a beta lane cannot silently fall back to 1.100.1.
printf '%s\n' '== assert modern build-space fixture used the explicit producer'
identity_log="$RUNNER_TEMP/modern-build-space-identity.txt"
"$harness_cargo" test --locked --test build_space_manager \
  macos_modern_complete_lock_profile_keeps_debug_info_and_refuses_mutation \
  -- --nocapture 2>&1 | tee "$identity_log"
grep -F "modern complete-lock fixture Cargo: $cargo (" "$identity_log"
grep -F "explicit=true" "$identity_log"
grep -F "MODERN_CARGO_IDENTITY=cargo $expected " "$identity_log"

printf '%s\n' '== explicit hosted seed fixture'
"$harness_cargo" test --locked --test hosted_seed_env -- --ignored --nocapture

printf '%s\n' '== explicit hosted seed-platform fixture'
FERUN_HOSTED_SEED_PLATFORMS=1 "$harness_cargo" test --locked --test hosted_seed_platforms -- --nocapture

printf '%s\n' '== explicit hosted modern GC fixture'
"$harness_cargo" test --locked --test hosted_gc_modern -- --ignored --nocapture

printf '%s\n' '== explicit hosted loose-object GC fixture'
"$harness_cargo" test --locked --test hosted_gc_loose -- --ignored --nocapture

printf '%s\n' '== explicit hosted maintenance and dedupe-refusal fixture'
"$harness_cargo" test --locked --test hosted_maintenance -- --ignored --nocapture

printf '%s\n' '== ignored lock-first GC trusted scope regressions'
# Invoke the measured Cargo binary directly, not a rustup proxy: the in-process
# trusted-scope proof observes the test process environment, and a rustup proxy
# re-adds RUSTUP_TOOLCHAIN, which the scope proof correctly refuses. Point
# RUSTC/RUSTDOC at the same toolchain so Cargo never re-enters rustup.
toolchain_bin="$(dirname "$cargo")"
env -u RUSTUP_TOOLCHAIN -u RUSTUP_HOME \
  RUSTC="$toolchain_bin/rustc" RUSTDOC="$toolchain_bin/rustdoc" \
  FERUN_FIXTURE_MODERN_CARGO="$cargo" \
  "$cargo" test --locked --lib -- --ignored --nocapture

# Restore the production list before the byte comparison. The EXIT trap is a
# second line of defense for every failure path above.
restore_list
trap - EXIT
git diff --exit-code -- src/cargo_version.rs
printf 'modern_cargo_verification=passed label=%s expected=%s admitted=%s\n' \
  "$label" "$expected" "${admit:-<none>}"
