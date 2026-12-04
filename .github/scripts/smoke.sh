#!/usr/bin/env bash
# Smoke test for a BUILT treevault binary (used by the release workflow and runnable locally).
#
#   .github/scripts/smoke.sh <path-to-treevault> <expected-version>
#
# Checks: version string, a scan, a full vault -> snapshot -> deep verify -> restore round
# trip with byte-for-byte comparison, that no plaintext reaches the vault, that existing
# files are never replaced, and that the removed --overwrite flag stays removed.
# Works with bash 3.2 (macOS), Linux and Git Bash on Windows. Uses only disposable data.
set -euo pipefail

# The script changes directory, so resolve the binary to an absolute path first.
BIN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[ -x "$BIN" ] || { echo "SMOKE FAILED: $BIN is not an executable file" >&2; exit 1; }
EXPECT_VERSION="$2"

# Native Windows programs need Windows-style paths; elsewhere this is a no-op.
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
W="$(native "$work")"

export GIT_CEILING_DIRECTORIES="$(native "$(dirname "$work")")"
export GIT_CONFIG_GLOBAL="$W/gitconfig"
export GIT_CONFIG_NOSYSTEM=1
: > "$work/gitconfig"
unset TREEVAULT_PASSPHRASE TREEVAULT_HOME || true

fail() { echo "SMOKE FAILED: $*" >&2; exit 1; }
git_() { git -c user.name=smoke -c user.email=smoke@example.invalid -c commit.gpgsign=false "$@"; }

# 1. version
out="$("$BIN" --version)"
[ "$out" = "treevault $EXPECT_VERSION" ] || fail "unexpected version output: $out"
echo "version: $out"

# 2. a disposable repository with an ignored secret and untracked files
mkdir "$work/repo"; cd "$work/repo"
git_ init -q
printf '.env\n' > .gitignore
echo 'fn main() {}' > main.rs
git_ add -A && git_ commit -q -m init
MARKER="smoke-secret-marker-$$-value"
printf 'API_KEY=%s\n' "$MARKER" > .env
mkdir -p docs/plans && printf '# plan\n' > docs/plans/p.md
echo 'pub fn extra() {}' > extra.rs

# 3. scan
scan_json="$("$BIN" scan --json)"
echo "$scan_json" | grep -q '"complete": true' || fail "scan was not complete"
echo "$scan_json" | grep -q '".env"' || fail "scan did not report .env"
echo "scan: ok"

# 4. vault + snapshot + verification
printf 'smoke-test-passphrase-123\n' > "$work/pass.txt"
PASS="$W/pass.txt"; VAULT="$W/vault"
"$BIN" vault init --vault "$VAULT" --passphrase-file "$PASS" >/dev/null
"$BIN" snapshot create --vault "$VAULT" >/dev/null || fail "snapshot create failed"
"$BIN" snapshot verify latest --vault "$VAULT" >/dev/null || fail "shallow verify failed"
"$BIN" snapshot verify latest --deep --vault "$VAULT" --passphrase-file "$PASS" >/dev/null || fail "deep verify failed"
if grep -rq -- "$MARKER" "$work/vault"; then fail "plaintext secret found in the vault"; fi
echo "snapshot + verify: ok (no plaintext in the vault)"

# 5. restore after deleting the originals: byte-for-byte
cp .env "$work/env.orig"
rm -f .env extra.rs; rm -rf docs
"$BIN" restore latest --vault "$VAULT" --passphrase-file "$PASS" >/dev/null || fail "restore failed"
cmp -s .env "$work/env.orig" || fail "restored .env differs from the original"
[ -f extra.rs ] && [ -f docs/plans/p.md ] || fail "restore did not recreate all files"
echo "restore: ok (byte-identical)"

# 6. existing files are never replaced; no overwrite flag
echo 'API_KEY=changed' > .env
set +e
"$BIN" restore latest --vault "$VAULT" --passphrase-file "$PASS" >/dev/null 2>&1; code=$?
set -e
[ "$code" -eq 3 ] || fail "expected exit 3 for a conflict, got $code"
[ "$(cat .env)" = "API_KEY=changed" ] || fail "an existing file was modified"
set +e
"$BIN" restore latest --overwrite --vault "$VAULT" --passphrase-file "$PASS" >/dev/null 2>&1; code=$?
set -e
[ "$code" -eq 2 ] || fail "--overwrite must be rejected as a usage error, got exit $code"
echo "no-overwrite: ok"

echo "SMOKE OK"
