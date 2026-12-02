# Changelog

All notable changes are documented here. Format based on [Keep a Changelog](https://keepachangelog.com/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

### Fixed
- Release packaging: the Windows `.zip` is now built with 7-Zip so entry names use forward slashes (v0.1.0's zip
  used backslashes, which made `unzip` on Linux/macOS print a warning; extraction still worked). The release
  workflow now fails if any zip entry contains a backslash, and has a manual dry-run trigger that never publishes.

## [0.1.0]: read-only scanner (pre-release, 2026-12-02)

> A read-only scanner. It does **not** back up, copy, encrypt or restore files yet.

### Added
- `treevault scan`, `scan --all`, `scan --json`, `worktrees` (+ `--json`), `--help`, `--version`.
- Repository detection and worktree enumeration via the native Git CLI.
- Separate reporting of staged/modified tracked files, untracked files and ignored files.
- Name/location heuristics classifying secrets, keys, databases, local config, coding-agent files,
  untracked source, docs, nested repositories and common generated directories.
- Safeguards for large repositories: refusal to scan a home directory or filesystem root without
  `--allow-broad-root`; `--timeout` (default 120 s); Ctrl+C support with partial results; caps on Git output
  and entry counts; supervised, killable Git subprocesses; interactive progress line on stderr.
- Incomplete-scan reporting (`complete: false`, `interrupted`, exit codes 3 and 130).
- Integration tests using disposable repositories (Node/Next.js, Python, Rust, monorepo, worktrees, SQLite and
  env files, large generated directories, unusual names, nested repositories, submodules).
- GitHub Actions CI workflow (format, Clippy, tests, release build) for Windows, macOS and Linux; passing on
  `windows-latest`, `ubuntu-latest` and `macos-latest`.

- Release workflow: builds binaries for Linux x86_64, macOS arm64 and Windows x86_64 from a `v*` tag and
  publishes a GitHub pre-release with a `SHA256SUMS` file. Not published to crates.io.

### Fixed
- Clippy `needless_bool` error in the link/junction check on non-Windows targets.
- Unix-only permission test failed to compile (missing `PathBuf` import).

### Security
- Repository-configured Git filter commands are disabled for `git status`; submodules are not descended into.
- Git stderr warnings (unreadable or over-long paths) now mark the scan incomplete instead of being discarded.
- Terminal output escapes control characters, including in error messages.
