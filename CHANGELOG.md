# Changelog

All notable changes are documented here. Format based on [Keep a Changelog](https://keepachangelog.com/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

### Added (v0.4.0 in development: design and non-destructive planner only)
- `treevault clean` (preview only): builds a cleanup plan of the untracked/ignored regular files a *future*
  protected cleanup could remove, with size, SHA-256 and file identity, plus every excluded entry and its reason.
  **It cannot delete, move or modify anything**; there is no `--apply`, `--force`, `--yes`, `--no-backup` or
  `--skip-verify`. Tracked, staged, `.git`, linked, hard-linked, nested-repository, generated, oversize and vault
  files are never planned; if Git's tracked-file list cannot be read completely, nothing is planned. The preview
  reads file contents only to hash them.
- Design and threat model for protected cleanup: `docs/design/v0.4-protected-cleanup.md`. Deletion is not
  implemented and awaits approval; on Windows it is proposed to stay disabled (no stable file identity or
  delete-by-handle).

## [0.3.0]: experimental public alpha (2026-12-04)

> **Experimental public alpha.** Adds encrypted snapshots and a conflict-aware restore. Not independently audited;
> it depends on the pre-1.0 `age` crate. The vault is local: it protects against destructive cleanup, not disk
> failure. TreeVault never deletes your files and never replaces an existing file. Safe cleanup is not implemented.
> (The v0.2.0 snapshot engine was developed alongside this release and is included in it; it was never released
> separately.)

### Added
- **Vault and snapshots.** `treevault vault init` creates an encrypted local vault (an `age` post-quantum hybrid key
  pair; the private key is protected by a passphrase of at least 12 characters). `snapshot create [--all]
  [--min-importance] [--max-file-size] [--dry-run]` encrypts selected ignored and untracked files, names included,
  into the vault; it needs no passphrase. A snapshot is created in a temporary folder, every object is re-read and
  its SHA-256 checked, and only then is it made visible. Skipped items (nested repositories, links, oversized,
  non-UTF-8 names, unreadable files) are listed and mark the snapshot INCOMPLETE (exit 3).
- `snapshot list` (no passphrase), `snapshot show` (passphrase) and `snapshot verify [--deep] [--all]` (exit 4 on
  integrity problems).
- **Restore.** `restore <id|latest> [--file PATH]... [--worktree N] [--to DIR] [--dry-run]`.
  - **Existing files are never replaced** and there is no overwrite option: identical files are skipped, differing
    files are reported as conflicts and left untouched, and directories, symlinks and special files at a destination
    are never touched. `--dry-run` verifies and previews without writing.
  - Every file is decrypted to a temporary file and its length and SHA-256 are checked against the snapshot before it
    is placed with a no-clobber operation. Damaged data is reported as `corrupt` and never written (exit 4).
  - Snapshot contents are treated as untrusted: absolute paths, `..`, drive prefixes, backslashes and `.git` paths
    (including names disguised with invisible characters) are refused; symlinked or junctioned parents are never
    followed; in-place restore only targets worktrees of the current repository.
- Vault location: `--vault`, `$TREEVAULT_HOME`, or a per-user data directory; refused inside any scanned worktree.
- Passphrase from a hidden prompt, `--passphrase-file`, or `$TREEVAULT_PASSPHRASE`. It is never printed or logged and
  is held in wiping types. The interactive prompt was tested on Windows (mismatch, short, empty, wrong, correct and
  Ctrl+C) in a real pseudo-console.
- JSON output states `integrity_checked` and `sender_authenticated: false`; text output says snapshots are not signed.
- New dependencies: `age`, `sha2`, `getrandom`, `rpassword` (the unique crate count grows from 30 to about 155,
  mostly through `age`).
- Release automation: archives for Linux x86_64, macOS arm64, macOS x86_64 and Windows x86_64, each built on a native
  runner and smoke-tested (an encrypt, verify and restore round trip), with a combined `SHA256SUMS`. Actions are pinned
  to commit SHAs and workflow permissions are minimal. Not published to crates.io.

### Security
- **Capability-based restore.** Every step of the restore write path (directory walk and creation, temporary-file
  creation, no-clobber placement and cleanup) now happens relative to a directory handle opened once for the
  destination (`cap-std` 4.0.3), one path component at a time. This closes the window in which a directory replaced by a
  link between the check and the write could redirect a new file outside the destination. It is not race-free; the
  remaining assumptions are documented in SECURITY.md (the destination root, renamed directories, links inside the
  destination, mount points, the library's own resolver, filesystems without hard links).
- The placed file is hashed again after placement, so a substituted temporary file is reported as a failure.
- Windows reserved device names are matched with superscript digits normalised (`COM¹`), and `COM0`, `LPT0`, `CONIN$`
  and `CONOUT$` are refused.
- Deterministic adversarial tests (parent and nested-parent substitution, symlinks and junctions, directory and
  destination-root renames, concurrent file creation, temporary-file substitution, cancellation) with a mutation test
  against a test-only path-based backend that confirms the tests detect the original weakness.
- Private vulnerability reporting is enabled for the repository.
- New dependency `cap-std` 4.0.3 (+11 crates on Windows and macOS, +13 on Linux; permissive licences). `cargo audit`:
  no vulnerabilities in 190 crates; one build-time-only unmaintained warning (`basic-toml`, via `age`).

### Changed
- Help text and documentation describe the snapshot and restore features and the alpha status.

### Fixed
- The Windows release zip uses forward-slash entry names (v0.1.0's zip used backslashes, which made `unzip` on
  Linux/macOS print a warning; extraction still worked). The release workflow fails if any entry has a backslash.

### Known limitations
- Snapshots are not signed: nothing proves who created one, and someone with write access to the vault can add or
  replace snapshots. `verify` detects corruption, not a malicious writer.
- A lost passphrase cannot be recovered. The vault is on the same disk as your repositories.
- Permissions and timestamps are not restored; Windows ACLs are inherited from the destination folder. See
  README.md ("Windows permissions") and SECURITY.md.
- Restore is not race-free (see SECURITY.md). A same-size file substituted during snapshot creation on Windows is not
  detected, and scanning still uses path-based filesystem calls.
- Forged snapshots (snapshots are not signed) can create new files with attacker-chosen content at harmless paths.
- The interactive passphrase prompt was tested on Windows only. Files managed by Git LFS or other filters may be
  reported as modified.

## [0.1.0]: read-only scanner (pre-release, 2026-12-02)

> A read-only scanner. It does **not** back up, copy, encrypt or restore files.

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
