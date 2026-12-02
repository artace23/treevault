# TreeVault: project instructions

**Tagline:** Protect what Git doesn't track.
Open-source (MIT), local-first Git-aware backup/recovery utility. Rust stable, Cargo, Clap, Serde, native Git CLI.
Platforms: Windows (initial dev env), macOS, Linux. Avoid platform-specific architecture.

## Philosophy
Minimal, fast, reliable. Local and offline. No telemetry, accounts, cloud, or unnecessary AI features.
Safety over convenience. Evaluate every dependency before adding it (current: clap, serde, serde_json; dev: tempfile).
Do not claim features are unique without evidence. Never fabricate benchmarks, stars, or adoption numbers.
Docs must separate implemented features from planned ones.

## Current scope: v0.1.0 read-only scanner ONLY
Commands: `scan`, `scan --all`, `scan --json`, `worktrees`, `--help`, `--version`.
Do NOT implement v0.2+ (snapshots, encryption, restore, cleanup, integrations) without being asked.

Roadmap (planned, not implemented): v0.2 snapshot engine, v0.3 recovery engine, v0.4 safe cleanup, v0.5 developer integrations.

## Mandatory safety rules (v0.1.0)
- All repository operations are read-only. Never delete, move, modify or stash user files.
- Only run read-only Git commands (`rev-parse`, `worktree list`, `status`, `ls-files`), always via `git::run`, which sets
  `--no-optional-locks`, `core.fsmonitor=false`, `GIT_OPTIONAL_LOCKS=0`, and strips `GIT_DIR`-style env vars.
- Never read or display file contents. Classification uses names/locations only.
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
never overwrite without explicit approval; no "success" before integrity verification passes;
local snapshots protect against cleanup, not disk failure; document encryption limits.

## Architecture (src/)
`cli` (clap) → `commands` → `scan` (orchestration) with `context` (cancel/deadline/limits/progress) → `git` (CLI wrapper/parsers), `discover` (fs walk, findings),
`classify` (heuristics), `model` (serde types), `output::{terminal,json}`, `error`, `pathutil`.
Keep it simple; no unnecessary abstractions; no `unsafe`.

## Exit codes
0 ok · 1 error · 2 usage error (clap) · 3 scan incomplete (errors, Git warnings, limits, --timeout) · 130 Ctrl+C.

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
