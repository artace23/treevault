# TreeVault: project instructions

**Tagline:** Protect what Git doesn't track.
Open-source (MIT), local-first Git-aware backup/recovery utility. Rust stable, Cargo, Clap, Serde, native Git CLI.
Platforms: Windows (initial dev env), macOS, Linux. Avoid platform-specific architecture.

## Philosophy
Minimal, fast, reliable. Local and offline. No telemetry, accounts, cloud, or unnecessary AI features.
Safety over convenience. Evaluate every dependency before adding it (current: cap-std, clap, ctrlc, serde, serde_json, age, sha2, getrandom, rpassword; dev: tempfile).
Do not claim features are unique without evidence. Never fabricate benchmarks, stars, or adoption numbers.
Docs must separate implemented features from planned ones.

## Current scope
- v0.1.0 (released, tag `v0.1.0`): read-only scanner: `scan`, `scan --all`, `scan --json`, `worktrees`.
- v0.3.0 (EXPERIMENTAL PUBLIC ALPHA; prepared on `main`, tag only after release blockers are resolved): includes the
  v0.2.0 snapshot engine (`vault init`, `snapshot create|list|show|verify`, `src/vault/`) and `restore`
  (`src/vault/restore.rs`). Cargo version is 0.3.0.
- v0.4.0 (IN DESIGN, unreleased, version not bumped): only the NON-DESTRUCTIVE `clean` planner/preview exists
  (`src/clean/`). Do NOT implement deletion until the user approves `docs/design/v0.4-protected-cleanup.md`;
  v0.5+ (integrations) not without being asked. TreeVault never deletes user data. The planner reads file contents
  only to SHA-256 them (never printed/stored); it must stay fail-closed (unverifiable Git index => nothing planned).

Roadmap (planned, not implemented): v0.4 safe cleanup (deletion), v0.5 developer integrations.

## Mandatory safety rules (v0.1.0)
- All repository operations are read-only. Never delete, move, modify or stash user files.
- Only run read-only Git commands (`rev-parse`, `worktree list`, `status`, `ls-files`), always via `git::run_command`, which sets
  `--no-optional-locks`, `core.fsmonitor=false`, `GIT_OPTIONAL_LOCKS=0`, and strips `GIT_DIR`-style env vars.
- `scan`/`worktrees` never read file contents (names/locations only). Only `snapshot create` reads contents, and only of
  the files it stores: streamed, encrypted immediately, never printed, never written in plaintext anywhere.
- Crypto: NEVER write cryptographic code. Use the `age` crate (and `sha2` for integrity only). Snapshots are encrypted to
  the vault's public key; the private key lives only in `identity.age`, encrypted by the passphrase. Never log or print
  passphrases, keys or file contents. Never overwrite vault files (`write_new` uses create_new). A snapshot is built in
  `.tmp-<id>`, verified by re-reading every object, then renamed; never report success before that passes.
- Restore treats the decrypted manifest as UNTRUSTED (snapshots have no sender authentication). Keep every layer: path
  validation (`safe_components`, no `.git`, no `..`), link-free parents, capability-relative writes, in-place restore only
  into the current repository's worktrees, NO overwrite option exists (existing files are never replaced), hash-check before placing. Never relax
  one layer because another exists.
- **Restore writes are capability-relative.** All destination I/O (walk, mkdir, temp file, no-clobber placement, cleanup)
  goes through `vault::anchor::Anchor` (a `cap-std` directory handle opened once for the destination root), one path
  component at a time. NEVER add an absolute-path operation to the restore write path or a fallback to one; the
  `PathBased` backend is `cfg(test)` only and exists to prove the adversarial tests detect the old weakness. Keep
  `cap-std >= 4.0.3` (RUSTSEC-2026-0482) and run `cargo audit` before every release. Do not claim restore is race-free;
  keep SECURITY.md's list of assumptions accurate.
- The vault must stay outside every scanned worktree. Skipped items must be listed and mark the snapshot INCOMPLETE.
- Never follow symlinks or Windows junctions (`symlink_metadata` only; reparse-point attribute checked on Windows).
- Never silently ignore errors: record an `Issue`, set `complete = false`, exit code 3.
- Use NUL-delimited Git output. Handle non-UTF-8 paths (`path_lossy`), Unicode, spaces.
- Sanitize control characters in terminal output. JSON mode prints only JSON on stdout (errors go to stderr).
- Don't invoke hooks or run repository scripts. `git status` can run repo-configured clean/smudge/process filters,
  so `git::filter_overrides` blanks every configured filter driver; never remove that. Submodules are not descended into.
- Every Git subprocess goes through `git::run_command` (killable on Ctrl+C/timeout, output-capped). Git stderr warnings
  on a successful run still mark the scan incomplete.
- Home directories and filesystem roots are refused unless `--allow-broad-root`. Limits live in `context.rs`.

Future-release rules: no custom crypto; no plaintext secrets in manifests; prevent path traversal on restore;
never replace an existing file (there is no overwrite option); no "success" before integrity verification passes;
local snapshots protect against cleanup, not disk failure; document encryption limits.

## Architecture (src/)
`cli` (clap) → `commands` → `scan` (orchestration) with `context` (cancel/deadline/limits/progress) → `git` (CLI wrapper/parsers), `discover` (fs walk, findings),
`classify` (heuristics), `vault` (vault, crypto wrappers, snapshots), `model` (serde types), `output::{terminal,json}`, `error`, `pathutil`.
Keep it simple; no unnecessary abstractions; no `unsafe`.

## Exit codes
0 ok · 1 error · 2 usage error (clap) · 3 scan/snapshot incomplete (errors, Git warnings, limits, --timeout, skipped items) · 4 integrity problems (`snapshot verify`/`list`) · 130 Ctrl+C.

## Testing
Integration tests (`tests/scan.rs`) use disposable temp repos and isolate Git config/env, and set
`GIT_CEILING_DIRECTORIES` so a repository above the temp dir (e.g. a Git-tracked home directory) is never scanned.
Never run destructive tests against real repositories.

## Local-environment gotcha
The developer's home directory may itself be a Git repository. Tests must keep `GIT_CEILING_DIRECTORIES` set, and never
run `treevault scan` under the home directory without `--timeout`.

## Quality gate (all must pass)
```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```
Never publish packages or push to remotes without explicit approval.
