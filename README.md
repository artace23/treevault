# TreeVault

[![CI](https://github.com/artace23/treevault/actions/workflows/ci.yml/badge.svg)](https://github.com/artace23/treevault/actions/workflows/ci.yml)

**Protect what Git doesn't track.**

TreeVault is a Git-aware, local-first command-line tool that shows which **ignored and untracked files** you
would permanently lose if you deleted a worktree or cleaned a repository: `.env` files, local SQLite databases,
keys and certificates, untracked source, AI-generated plans.

> **Released: v0.1.0, a read-only scanner.** It tells you what is at risk; it does **not** back up, encrypt or
> restore anything, and it never modifies your files.
>
> **In development on `main` (unreleased): v0.2.0 snapshot engine and v0.3.0 restore engine.** Encrypted local
> snapshots, integrity verification and a conflict-aware restore are implemented on `main` but not yet released.
> Cleanup of worktrees (v0.4.0) is not implemented: TreeVault never deletes anything.

No telemetry, no accounts, no network access. MIT licensed.

## The problem

Git protects what is committed. Deleting a worktree (`git worktree remove`) or running `git clean -fdx` also
deletes everything Git does not track, and there is no undo:

- secrets and local config (`.env`, `.env.local`, certificates)
- local databases (`dev.sqlite3`)
- source files you never committed
- plans, notes and agent files (`docs/plans/*.md`, `.claude/`)

TreeVault lists those files per worktree, ranked by how likely they are to matter, so you can decide what to
save *before* a destructive cleanup.

## Install

TreeVault needs [Git](https://git-scm.com) on your `PATH`. It is **not** published to crates.io.

### Option 1: pre-built binary (GitHub pre-release)

Download from the [Releases page](https://github.com/artace23/treevault/releases):

| Platform | Archive |
|---|---|
| Linux x86_64 | `treevault-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon (arm64) | `treevault-v0.1.0-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `treevault-v0.1.0-x86_64-pc-windows-msvc.zip` |

There is no Intel-Mac or Linux-arm64 build. Use Option 2 for those. The binaries are **not code-signed**:
macOS Gatekeeper or Windows SmartScreen may warn on first run.

**Verify the download** against the `SHA256SUMS` file from the same release. A matching checksum shows the file was
not corrupted in transit; it does not prove who built it.

```
# Linux
sha256sum --check --ignore-missing SHA256SUMS
# macOS
shasum -a 256 --check --ignore-missing SHA256SUMS
```

```
# Windows (PowerShell): compare the output with the matching line in SHA256SUMS
Get-FileHash .\treevault-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Then extract the archive and put `treevault` (`treevault.exe` on Windows) on your `PATH`. Check it with
`treevault --version`. On macOS, if the binary is blocked: `xattr -d com.apple.quarantine ./treevault`.

### Option 2: build from source

Requires [Rust](https://rustup.rs) (stable).

```
git clone https://github.com/artace23/treevault.git
cd treevault
cargo build --release
```

The binary is `target/release/treevault` (`treevault.exe` on Windows).

## Usage

```
treevault scan                  # current worktree
treevault scan --all            # every worktree of the repository
treevault scan --json           # JSON only on stdout (for scripts)
treevault scan --timeout 300    # allow up to 300 s (default 120; 0 = no limit)
treevault scan --allow-broad-root   # scan a home directory / filesystem root anyway
treevault worktrees [--json]    # list worktrees
treevault --help | --version
```

### Snapshots and restore (unreleased, on `main`)

```
treevault vault init                      # once: create the encrypted vault (asks for a passphrase)
treevault snapshot create --dry-run       # preview what would be stored; reads nothing, writes nothing
treevault snapshot create                 # encrypt + store HIGH/MEDIUM files, then verify what was written
treevault snapshot create --all           # every worktree
treevault snapshot list                   # no passphrase needed
treevault snapshot show latest            # decrypt and list contents (passphrase)
treevault snapshot verify latest          # re-hash stored objects (no passphrase)
treevault snapshot verify latest --deep   # decrypt everything and compare file hashes (passphrase)

treevault restore latest --dry-run        # verify the snapshot and preview what would happen; writes nothing
treevault restore latest                  # put files back into the repository's worktrees; never overwrites
treevault restore latest --to ../recovered     # restore into a directory instead (works outside a repository)
treevault restore latest --file .env --file docs/    # only some files (trailing / = a whole directory)
treevault restore latest --overwrite      # replace differing files (preview with --dry-run first)
```

**How it works.** `vault init` generates an [age](https://age-encryption.org) key pair; snapshots are encrypted to the
public key, so **creating a snapshot never needs the passphrase** and is safe to run right before a cleanup. The
private key is stored encrypted with your passphrase and is needed to read snapshots back. TreeVault implements no
cryptography itself; it uses the `age` library (see [SECURITY.md](SECURITY.md) for its beta status).

**What is stored.** Files (not directories) rated at least `--min-importance` (default `medium`), streamed and encrypted
one by one into `<vault>/snapshots/<id>/`. Generated directories (`node_modules`, `target`, ...) are never stored, and
tracked changes are not stored (commit them with Git). Anything selected but **not** stored (nested repositories,
symlinks, files over `--max-file-size`, non-UTF-8 names, unreadable files) is listed, and the snapshot is marked
**INCOMPLETE** (exit code 3).

**Vault location.** `--vault <DIR>`, else `$TREEVAULT_HOME`, else a per-user data directory (Windows
`%LOCALAPPDATA%\TreeVault`, macOS `~/Library/Application Support/TreeVault`, Linux `~/.local/share/treevault`). The
vault must be outside every repository being snapshotted; TreeVault refuses otherwise.

**Passphrase input.** Hidden prompt, or `--passphrase-file <FILE>`, or `$TREEVAULT_PASSPHRASE` (environment variables are
visible to other processes of your user). Minimum 12 characters. **If you lose the passphrase, snapshots cannot be
recovered.**

**Verification.** A snapshot is reported as created only after every written object was re-read and its SHA-256 matched
the index. `verify` detects corruption; `--deep` also proves the data decrypts to the recorded file hashes. Neither can
detect someone with write access to the vault (see [SECURITY.md](SECURITY.md)).

**What it does not protect against.** The vault lives on the same disk: snapshots protect against destructive
cleanup, **not against disk failure, theft or deletion of the vault**. Copy the vault folder elsewhere if that matters.

### Restore

`restore` puts files from a snapshot back on disk. It needs the passphrase.

- **Destination.** By default files go back into the matching worktrees of the repository you are standing in. A deleted
  worktree is never recreated for you: recreate it at the same path (`git worktree add`) and restore again. With
  `--to <DIR>` files go into `<DIR>` (created if needed), directly if the snapshot has one worktree or `--worktree N`
  is given, otherwise into `<DIR>/worktree-N/`. `--to` works outside any repository.
- **No overwriting by default.** An identical file is skipped; a *different* file is reported as a **conflict** and
  left untouched. `--overwrite` replaces differing regular files; directories, symlinks and special files at the
  destination are never replaced. `--dry-run` shows the exact outcome for every file first.
- **Integrity.** Each file is decrypted to a temporary file next to its destination, and its length and SHA-256 are
  checked against the snapshot **before** it is placed; damaged or tampered data is reported as `corrupt` and never
  written. Other files are still restored. If the index or manifest itself does not check out, nothing is restored.
- **Path safety.** Snapshot contents are treated as untrusted: absolute paths, `..`, drive prefixes, backslashes and
  anything inside a `.git` directory are refused, parent directories that are symlinks or junctions are never
  followed, and the destination must resolve inside the target directory.
- **Not restored:** permissions and timestamps (the snapshot does not record them). Restored files are owner-only on
  Unix and inherit the directory's permissions on Windows. A crash can leave a `.treevault-restore-*.tmp` file next to
  the destination; it is safe to delete.

Extra exit codes: `4` = integrity problems (`snapshot verify`/`list`, or damaged data found by `restore`).

### Example

```
$ treevault scan
TreeVault v0.1.0 · read-only scan (current worktree)
repository /home/dev/demo

worktree /home/dev/demo [current, main]
  branch main @ fa804ca

  Tracked changes (1) — safe in Git only once committed
    modified             src/app.ts

  Untracked & ignored files (5) — not in Git history
    HIGH    .env  secrets · ignored · 4 B
    HIGH    dev.sqlite3  database · ignored · 4.0 KB
    HIGH    docs/plans/auth.md  agent files · untracked · 7 B
    HIGH    src/draft.ts  source · untracked · 10 B
    MEDIUM  todo.txt  docs · untracked · 6 B

  Generated directories — usually reproducible, but not guaranteed safe to delete
    LOW     .next/  generated · ignored
    LOW     node_modules/  generated · ignored

Summary 4 high · 1 medium · 2 low · 1 tracked change(s) · 1 worktree(s)
HIGH: secrets, keys, databases, untracked source, plans · MEDIUM: local config, docs, agent files, ignored source · LOW: everything else
Ratings are heuristic (names and locations only); file contents are never read. Nothing was modified.
```

(This is real output from a disposable demo repository; paths shortened.)

Colors are used only on an interactive terminal and are disabled by `NO_COLOR` or `TERM=dumb`. A one-line
progress indicator is shown on stderr only when stderr is a terminal.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed |
| 1 | Error (not a Git repo, Git missing, broad root refused, …). Nothing is printed to stdout |
| 2 | Invalid usage |
| 3 | Scan **incomplete** (unreadable paths, Git warnings, size/entry limits, or `--timeout`). Partial results are still printed, with `"complete": false` in JSON |
| 130 | Cancelled with Ctrl+C. Partial results are printed and clearly marked |

A scan is never reported as complete when anything was skipped.

## Risk classification

Ratings use **file names and locations only**. File contents are never read.

| Rating | What it covers |
|---|---|
| **HIGH** | Likely secrets (`.env`, `.env.*`, `.npmrc`, `*.tfvars`, `.aws/`, `.ssh/`, …), private keys/keystores (`*.pem`, `*.key`, `*.p12`, `id_rsa`, …), local databases (`*.sqlite3`, `*.db`, …), untracked source files, implementation plans (`PLAN.md`, `docs/plans/`) and nested Git repositories |
| **MEDIUM** | Local config (`*.local.*`, `docker-compose.override.yml`, …), coding-agent files (`CLAUDE.md`, `.claude/`, `.cursor/`), documentation and notes, certificates (`*.crt`), database sidecars (`-wal`, `-journal`), ignored source files |
| **LOW** | Common generated directories (`node_modules`, `target`, `dist`, `.next`, `.venv`, `__pycache__`, …), editor settings, links, everything else |

Generated directories are shown as a single entry and are not looked inside. They are usually reproducible, but
**TreeVault does not guarantee they are safe to delete.** The rules live in
[`src/classify.rs`](src/classify.rs); they are heuristics and can be wrong in both directions.

## Safety guarantees (v0.1.0)

- **Read-only.** Never deletes, moves, modifies or stashes files; never writes the Git index.
- **Only read-only Git commands** (`rev-parse`, `config` (read), `worktree list`, `status`, `ls-files`), with optional
  locks and the fsmonitor hook disabled. No hooks or repository scripts run.
- **Repository-configured filter commands are never run.** `git status` would execute `filter.*.clean/smudge/process`
  commands defined in a repository's config; TreeVault disables them (so files using such filters, e.g. Git LFS,
  may appear modified).
- **`scan` and `worktrees` never read file contents.** Only names, sizes and locations are used. (`snapshot create` reads the
  contents of the files it stores, streams them straight into encryption, and never prints them.)
- **Symlinks and Windows junctions are never followed.**
- **Bounded:** Git subprocesses are time-limited and output-capped; entries per worktree are capped.
- **Broad roots refused:** scanning a home directory or filesystem root requires `--allow-broad-root`.
- **No silent failures:** unreadable paths, Git warnings, limits, timeouts and Ctrl+C all mark the scan incomplete.
- **Terminal-safe:** control characters in file names are escaped, so names cannot inject escape sequences.

See [SECURITY.md](SECURITY.md) for the threat model.

## Known limitations

- Heuristics can miss sensitive files or flag harmless ones. Review the output yourself.
- **Submodules are not scanned**, and uncommitted changes *inside* a submodule are not reported.
- Contents of recognized generated directories are not inspected; other ignored directories are expanded up to
  10,000 entries, then reported incomplete.
- Enumerating huge untracked trees is limited by Git's own speed. In one real-world test (a Git repository at a
  user's home directory) Git needed more than 60 s just to list untracked files, which is why broad roots are refused
  by default and `--timeout` exists.
- TreeVault trusts the repository's own `.git` directory like any Git command does (Git's `safe.directory` check stays
  active). Do not run it on repositories you do not trust.
- A directory could be swapped for a link between TreeVault's check and its read by someone with write access to the
  repository; the effect is limited to listing names.
- File names in output may themselves be sensitive.
- Colors/progress on legacy Windows consoles are disabled unless a VT-capable terminal is detected.
- **Platform verification:** developed on Windows. The CI workflow (`.github/workflows/ci.yml`) runs formatting,
  Clippy, the full test suite and a release build on `ubuntu-latest`, `macos-latest` and `windows-latest`, and all
  three pass. That covers those runner images only; it is not a guarantee for every OS version, filesystem, shell or
  Git version. Ctrl+C handling is covered by unit/integration tests of the cancellation path, not by an automated
  end-to-end keypress test, and interactive terminal behavior (colors, progress line) has been checked manually
  on Windows only.

## Roadmap

| Milestone | Status |
|---|---|
| v0.1.0: read-only scanner (`scan`, `worktrees`, JSON) | **Implemented** |
| v0.2.0: snapshot engine (selective backups, encrypted local vault, manifests, integrity verification) | **Implemented on `main`, unreleased** (no restore yet) |
| v0.3.0: recovery engine (restore previews, conflict detection, no overwrite by default) | **Implemented on `main`, unreleased** |
| v0.4.0: safe cleanup (removal preview, confirmation, verified backup first) | Planned |
| v0.5.0: developer integrations (Claude Code and other agents, optional hooks) | Planned |

## Development

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
