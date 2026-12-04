# TreeVault

[![CI](https://github.com/artace23/treevault/actions/workflows/ci.yml/badge.svg)](https://github.com/artace23/treevault/actions/workflows/ci.yml)

**Protect what Git doesn't track.**

TreeVault is a Git-aware, local-first command-line tool for the files Git does not protect: **ignored and untracked
files** such as `.env` files, local SQLite databases, keys and certificates, untracked source, and AI-generated plans.
It can **scan** for them, **snapshot** them into an encrypted local vault, **verify** snapshots, and **restore** files
without ever replacing one that already exists.

> **v0.3.0 is an experimental public alpha.** It has not been independently audited, it depends on a pre-1.0
> encryption library, and the features are new. Do not rely on it as your only copy of anything important. Read
> [Known limitations](#known-limitations) and [SECURITY.md](SECURITY.md) first.
>
> TreeVault **never deletes your files**. Safe cleanup of worktrees (v0.4.0) is in design: `treevault clean` is a
> **preview only** and cannot delete anything.
> The vault lives on **your local disk**: it protects against destructive cleanup, **not against disk failure, theft,
> or deleting the vault**.

No telemetry, no accounts, no network access. MIT licensed.

## The problem

Git protects what is committed. Deleting a worktree (`git worktree remove`) or running `git clean -fdx` also
deletes everything Git does not track, and there is no undo:

- secrets and local config (`.env`, `.env.local`, certificates)
- local databases (`dev.sqlite3`)
- source files you never committed
- plans, notes and agent files (`docs/plans/*.md`, `.claude/`)

TreeVault lists those files per worktree, ranked by how likely they are to matter, keeps an encrypted copy of the
important ones, and can put them back.

## Install

TreeVault needs [Git](https://git-scm.com) on your `PATH`. It is **not** published to crates.io.

### Option 1: pre-built binary (GitHub pre-release)

Download from the [Releases page](https://github.com/artace23/treevault/releases):

| Platform | Archive |
|---|---|
| Linux x86_64 (glibc) | `treevault-v0.3.0-x86_64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon (arm64) | `treevault-v0.3.0-aarch64-apple-darwin.tar.gz` |
| macOS Intel (x86_64) | `treevault-v0.3.0-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `treevault-v0.3.0-x86_64-pc-windows-msvc.zip` |

Each archive contains the executable, the MIT license, the README, the CHANGELOG and SECURITY.md. There is no
Linux-arm64 or musl build; use Option 2 for those. Every listed binary is built on a native runner and passes a
smoke test (an encrypt, verify and restore round trip) before it is published. The binaries are **not
code-signed**: macOS Gatekeeper or Windows SmartScreen may warn on first run.

**Verify the download** against the `SHA256SUMS` file from the same release. A matching checksum shows the file was
not corrupted in transit; it does not prove who built it (the checksums are published alongside the files, not
signed).

```
# Linux
sha256sum --check --ignore-missing SHA256SUMS
# macOS
shasum -a 256 --check --ignore-missing SHA256SUMS
```

```
# Windows (PowerShell): compare the output with the matching line in SHA256SUMS
Get-FileHash .\treevault-v0.3.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Then extract the archive and put `treevault` (`treevault.exe` on Windows) on your `PATH`. Check it with
`treevault --version`. On macOS, if the binary is blocked: `xattr -d com.apple.quarantine ./treevault`.

### Option 2: build from source

Requires [Rust](https://rustup.rs) (stable). For the strongest assurance, build from the `v0.3.0` tag.

```
git clone https://github.com/artace23/treevault.git
cd treevault
git checkout v0.3.0
cargo build --release --locked
```

The binary is `target/release/treevault` (`treevault.exe` on Windows).

## Quick start: back up before cleanup, restore after

```
treevault scan                            # what is at risk in this worktree?
treevault vault init                      # once: creates the encrypted vault, asks for a passphrase
treevault snapshot create                 # encrypt + store the important files (needs no passphrase)
treevault snapshot verify latest --deep   # prove it decrypts to the recorded hashes (asks for the passphrase)

# ... later, the worktree was deleted and recreated at the same path ...
treevault restore latest --dry-run        # preview exactly what would happen; writes nothing
treevault restore latest                  # put the files back; never replaces an existing file
```

### What it looks like (real output from a disposable demo repository)

```
$ treevault scan
TreeVault v0.3.0 · read-only scan (current worktree)
worktree shop-feature [current]
  branch feature @ ba3ec4b

  Untracked & ignored files (4) — not in Git history
    HIGH    .env  secrets · ignored · 33 B
    HIGH    dev.sqlite3  database · ignored · 2.0 KB
    HIGH    docs/plans/checkout.md  agent files · untracked · 25 B
    HIGH    src/draft.ts  source · untracked · 23 B

  Generated directories — usually reproducible, but not guaranteed safe to delete
    LOW     node_modules/  generated · ignored

Summary 4 high · 0 medium · 1 low · 0 tracked change(s) · 1 worktree(s)

$ treevault snapshot create
TreeVault v0.3.0 · snapshot created
snapshot   20261202T102528Z-16d5158e

  Stored 4 file(s) from 1 worktree(s): 2.1 KB → 12.4 KB encrypted
  Integrity check passed: every written object was re-read and its SHA-256 matched the index.

SNAPSHOT COMPLETE

$ treevault restore latest --dry-run
TreeVault v0.3.0 · restore preview (integrity-checked; nothing written)
destination in place

  would restore    .env
  would restore    dev.sqlite3
  would restore    docs/plans/checkout.md
  would restore    src/draft.ts

Summary 4 would restore · 0 identical · 0 conflict(s) · 0 blocked · 0 corrupt · 0 failed

$ treevault restore latest
  restored         .env
  restored         dev.sqlite3
  restored         docs/plans/checkout.md
  restored         src/draft.ts

Summary 4 restored · 0 identical · 0 conflict(s) · 0 blocked · 0 corrupt · 0 failed
RESTORE COMPLETE
```

(Paths shortened and some lines trimmed.) Colors are used only on an interactive terminal and are disabled by
`NO_COLOR` or `TERM=dumb`. A one-line progress indicator is shown on stderr only when stderr is a terminal.

## Commands

```
treevault scan                  # current worktree
treevault scan --all            # every worktree of the repository
treevault scan --json           # JSON only on stdout (for scripts)
treevault scan --timeout 300    # allow up to 300 s (default 120; 0 = no limit)
treevault scan --allow-broad-root   # scan a home directory / filesystem root anyway
treevault worktrees [--json]    # list worktrees

treevault vault init
treevault snapshot create [--all] [--min-importance high|medium|low] [--max-file-size MIB] [--dry-run]
treevault snapshot list
treevault snapshot show <id|latest>
treevault snapshot verify <id|latest> [--deep]    # or --all
treevault restore <id|latest> [--file PATH]... [--worktree N] [--to DIR] [--dry-run]

treevault --help | --version
```

All commands accept `--json` (JSON and nothing else on stdout) and the vault commands accept `--vault <DIR>`.

### Snapshots

`vault init` generates an [age](https://age-encryption.org) key pair; snapshots are encrypted to the public key, so
**creating a snapshot never needs the passphrase** and is safe to run right before a cleanup. The private key is stored
encrypted with your passphrase and is needed to read snapshots back. TreeVault implements no cryptography itself; it
uses the `age` library (a pre-1.0 release; see [SECURITY.md](SECURITY.md)).

- **What is stored.** Files (not directories) rated at least `--min-importance` (default `medium`), streamed and
  encrypted one by one into `<vault>/snapshots/<id>/`. Generated directories (`node_modules`, `target`, ...) are never
  stored, and tracked changes are not stored (commit them with Git). Anything selected but **not** stored (nested
  repositories, symlinks, files over `--max-file-size`, non-UTF-8 names, unreadable files) is listed, and the snapshot is
  marked **INCOMPLETE** (exit code 3).
- **Vault location.** `--vault <DIR>`, else `$TREEVAULT_HOME`, else a per-user data directory (Windows
  `%LOCALAPPDATA%\TreeVault`, macOS `~/Library/Application Support/TreeVault`, Linux `~/.local/share/treevault`). The
  vault must be outside every repository being snapshotted; TreeVault refuses otherwise.
- **Passphrase.** Hidden prompt, or `--passphrase-file <FILE>`, or `$TREEVAULT_PASSPHRASE` (environment variables are
  visible to other processes of your user). Minimum 12 characters. The passphrase is never printed or logged.
  **If you lose it, snapshots cannot be recovered.**
- **Integrity, not authenticity.** A snapshot is reported as created only after every written object was re-read and its
  SHA-256 matched the index. `verify` detects corruption; `--deep` also proves the data decrypts to the recorded file
  hashes. **Snapshots are not signed:** neither check proves who created a snapshot, and neither detects someone with
  write access to the vault who adds or replaces one.

### Restore

`restore` puts files from a snapshot back on disk. It needs the passphrase.

- **Destination.** By default files go back into the matching worktrees of the repository you are standing in. A deleted
  worktree is never recreated for you: recreate it at the same path (`git worktree add`) and restore again. With
  `--to <DIR>` files go into `<DIR>` (created if needed), directly if the snapshot has one worktree or `--worktree N`
  is given, otherwise into `<DIR>/worktree-N/`. `--to` works outside any repository.
- **Existing files are never replaced.** There is no overwrite option. An identical file is skipped; a *different* file
  is reported as a **conflict** and left untouched. To compare a conflicting file, restore into a separate directory
  with `--to`. Directories, symlinks and special files at a destination are never touched either.
- **Preview.** `--dry-run` verifies the snapshot and shows the exact outcome for every file, writing nothing.
- **Integrity.** Each file is decrypted to a temporary file next to its destination, and its length and SHA-256 are
  checked against the snapshot **before** it is placed; damaged or tampered data is reported as `corrupt` and never
  written. Other files are still restored. If the index or manifest itself does not check out, nothing is restored.
- **Path safety.** Snapshot contents are treated as untrusted: absolute paths, `..`, drive prefixes, backslashes and
  anything inside a `.git` directory are refused, and parent directories that are symlinks or junctions are never
  followed. All writes go through a directory handle opened once for the destination (the `cap-std` library), one path
  component at a time, so replacing a directory with a link while a restore runs cannot redirect a write outside the
  destination. This is **not race-free**; see [SECURITY.md](SECURITY.md) for what it does and does not guarantee.
- **Not restored:** permissions and timestamps (the snapshot does not record them). See
  [Windows permissions](#windows-permissions). A crash can leave a `.treevault-restore-*.tmp` file next to the
  destination; it is safe to delete.

### Windows permissions

TreeVault does not set Windows ACLs: the vault, its files, and restored files **inherit the permissions of the folder
they are created in**. What that means (measured on a default Windows 11 profile):

- A vault in the default location (`%LOCALAPPDATA%\TreeVault`) and files restored into a worktree under your user
  profile are accessible to **you, SYSTEM and Administrators** only. Other standard users cannot read them, but
  administrators can.
- Folders created **directly under a drive root** (for example `C:\dev`) inherit `BUILTIN\Users` read access and
  `Authenticated Users` modify access from `C:\`. **A restored `.env` there is readable by every local user.** The same
  applies to a vault you place in such a folder with `--vault`.
- On Linux and macOS, TreeVault creates the key, manifest, blobs and restored files owner-only (`0600`).

Check with `icacls`, and tighten the sensitive files or folders if needed (both commands were tested):

```
icacls .env                                                          # inspect
icacls .env /inheritance:r /grant:r "$env:USERNAME:F"                # a restored secret: you only
icacls "C:\path\to\vault" /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"   # a vault folder: you only
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed (scan complete, snapshot complete, everything restored or already identical, verification passed) |
| 1 | Error (not a Git repo, Git missing, broad root refused, wrong passphrase, bad snapshot id, …). Nothing is printed to stdout |
| 2 | Invalid usage (including unknown options) |
| 3 | **Incomplete**: unreadable paths, Git warnings, limits or `--timeout` (scan); skipped items (snapshot); a conflict, blocked or failed file (restore). Partial results are still printed |
| 4 | **Integrity failure**: damaged or tampered data found by `snapshot verify`/`list`, or by `restore` (which never writes such data) |
| 130 | Cancelled with Ctrl+C. Partial results are printed and clearly marked |

A scan or snapshot is never reported as complete when anything was skipped.

## Risk classification

Ratings use **file names and locations only**; `scan` never reads file contents.

| Rating | What it covers |
|---|---|
| **HIGH** | Likely secrets (`.env`, `.env.*`, `.npmrc`, `*.tfvars`, `.aws/`, `.ssh/`, …), private keys/keystores (`*.pem`, `*.key`, `*.p12`, `id_rsa`, …), local databases (`*.sqlite3`, `*.db`, …), untracked source files, implementation plans (`PLAN.md`, `docs/plans/`) and nested Git repositories |
| **MEDIUM** | Local config (`*.local.*`, `docker-compose.override.yml`, …), coding-agent files (`CLAUDE.md`, `.claude/`, `.cursor/`), documentation and notes, certificates (`*.crt`), database sidecars (`-wal`, `-journal`), ignored source files |
| **LOW** | Common generated directories (`node_modules`, `target`, `dist`, `.next`, `.venv`, `__pycache__`, …), editor settings, links, everything else |

Generated directories are shown as a single entry and are not looked inside. They are usually reproducible, but
**TreeVault does not guarantee they are safe to delete.** The rules live in
[`src/classify.rs`](src/classify.rs); they are heuristics and can be wrong in both directions.

## Safety guarantees

- **Never deletes your files.** Nothing in TreeVault removes user data. It only ever creates files: vault objects and
  restored files, the latter never replacing an existing file.
- **Read-only scanning.** `scan` and `worktrees` never write to your repositories or the Git index and never read file
  contents. Only read-only Git commands are run (`rev-parse`, `config` (read), `worktree list`, `status`, `ls-files`),
  with optional locks and the fsmonitor hook disabled; no hooks or repository scripts run.
- **Repository-configured filter commands are never run.** `git status` would execute `filter.*.clean/smudge/process`
  commands defined in a repository's config; TreeVault disables them (so files using such filters, e.g. Git LFS, may
  appear modified).
- **Encrypted at rest.** `snapshot create` reads only the files it stores, streams them straight into `age`
  encryption, and never prints them. File names are also encrypted.
- **Symlinks and Windows junctions are never followed**, when scanning, snapshotting or restoring. Restore writes
  are capability-relative (a directory handle, not absolute paths), with the limits listed under Known limitations.
- **Bounded:** Git subprocesses are time-limited and output-capped; entries per worktree are capped.
- **Broad roots refused:** scanning a home directory or filesystem root requires `--allow-broad-root`.
- **No silent failures:** unreadable paths, Git warnings, limits, timeouts and Ctrl+C all mark the result incomplete.
- **Terminal-safe:** control characters in file names are escaped, so names cannot inject escape sequences.

See [SECURITY.md](SECURITY.md) for the threat model and residual risks.

## Known limitations

- **Experimental alpha.** Not independently audited. It uses the `age` crate, which states that releases before 1.0 are
  betas. Treat TreeVault as an extra safety net, not your only backup.
- **Not a backup system.** The vault is on the same disk as your repositories. Copy the vault folder elsewhere if you
  need protection from disk failure, theft or malware.
- **No sender authentication.** Snapshots are not signed (see above).
- **Lost passphrase = lost snapshots.** There is no recovery mechanism.
- **Permissions and timestamps are not restored** and Windows ACLs are inherited (see
  [Windows permissions](#windows-permissions)).
- Heuristics can miss sensitive files or flag harmless ones. Review the output yourself.
- **Submodules are not scanned**, and uncommitted changes *inside* a submodule are not reported.
- Contents of recognized generated directories are not inspected; other ignored directories are expanded up to
  10,000 entries, then reported incomplete.
- Enumerating huge untracked trees is limited by Git's own speed. In one real-world test (a Git repository at a
  user's home directory) Git needed more than 60 s just to list untracked files, which is why broad roots are refused
  by default and `--timeout` exists.
- TreeVault trusts the repository's own `.git` directory like any Git command does (Git's `safe.directory` check stays
  active). Do not run it on repositories you do not trust.
- **Restore is not race-free.** Writes are confined to the destination with a directory handle (`cap-std`), but the
  destination root itself is trusted, a directory renamed while open is followed to its new location, links *inside* the
  destination can still redirect writes within it, mount points are not tested, and the library's own path resolver
  (used on Windows, macOS and older Linux kernels) has had two sandbox-escape advisories, both fixed in the version we
  require. Details: [SECURITY.md](SECURITY.md).
- **Forged snapshots.** Because snapshots are not signed, someone who can write to your vault could craft a snapshot
  that restores *new* files with content they chose, at harmless paths. Review restored files, especially scripts and
  configuration.
- **Snapshot creation has a Windows race:** a file replaced by another *same-size* regular file while a snapshot is
  being created is not detected (Unix compares device and inode). Scanning also uses path-based filesystem calls.
- **Git LFS and filter-managed files** may be reported as modified, because TreeVault never runs a repository's
  clean/smudge filters; the ratings are name-based, so LFS pointer files and large media are not treated specially.
- File names in output may themselves be sensitive.
- **Platform verification:** CI (format, Clippy, the full test suite, and a release build) passes on `ubuntu-latest`,
  `macos-latest` and `windows-latest`, and each release binary passes a smoke test on its own platform. That covers
  those runner images only, not every OS version, filesystem or Git version. The interactive passphrase prompt was
  tested manually on **Windows only**; on Linux and macOS it relies on the same `rpassword` library but has not been
  exercised by hand.

## Roadmap

| Milestone | Status |
|---|---|
| v0.1.0: read-only scanner (`scan`, `worktrees`, JSON) | Released |
| v0.2.0: snapshot engine (selective backups, encrypted local vault, manifests, integrity verification) | In v0.3.0 |
| v0.3.0: recovery engine (restore previews, conflict detection, never replaces an existing file) | **Experimental public alpha** |
| v0.4.0: safe cleanup. **Preview (`treevault clean`) is implemented on `main`; deletion is not** (design: `docs/design/v0.4-protected-cleanup.md`) | In design |
| v0.5.0: developer integrations (Claude Code and other agents, optional hooks) | Planned |

## Development

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
