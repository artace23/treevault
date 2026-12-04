# Security Policy

## Status and scope
**TreeVault v0.3.0 is an experimental public alpha.** It has not had an independent security review, and its
encryption comes from a pre-1.0 library (see below). Do not use it as your only copy of anything important.

- `scan` and `worktrees` are read-only and never read file contents.
- `vault` and `snapshot` read the contents of selected files and store them **encrypted** in a local vault.
- `restore` writes decrypted files back to disk, and **never replaces an existing file**.
- TreeVault makes no network connections, and nothing in it deletes user files (safe cleanup is not implemented).

## Threat model
TreeVault is run by a developer on their own repositories. It must not damage those repositories, leak secrets
from them, or be turned into a code-execution vector by a hostile repository, snapshot, or file name.

| Concern | Mitigation |
|---|---|
| Modifying the repository | Only `rev-parse`, `config` (read), `worktree list`, `status`, `ls-files` are run, with `--no-optional-locks` (no index writes). Filesystem access in the scanner uses `symlink_metadata`/`read_dir` only; a test asserts files, index and status are unchanged after scans and snapshots. |
| Repository-controlled code execution | `core.fsmonitor` is disabled; hooks are not invoked; **every configured `filter.*.clean/smudge/process` is blanked** for `git status` (verified by a test that fails if a configured filter runs). `git` is resolved via `PATH`, never from the repository directory (tested). Git's `safe.directory` protection is not overridden. |
| Residual trust | Like any Git command, TreeVault trusts the repository's `.git` directory (other repository-defined behavior, e.g. unusual config, is not fully neutralized). Do not scan repositories you do not trust. Submodules are not descended into. |
| Secret exposure | `scan` never reads contents. Output contains file *names* and sizes; treat scan output (especially JSON) as sensitive. |
| Terminal escape injection | Control characters in file names, branch names and Git messages are escaped before printing, including in error messages. |
| Resource exhaustion / hangs | Git subprocesses are killed on Ctrl+C or `--timeout` (default 120 s); Git output is capped (64 MiB); entries per worktree are capped (100,000); ignored-directory expansion is capped (10,000). Home directories and filesystem roots are refused without `--allow-broad-root`. |
| Silent data omission | Unreadable paths, Git stderr warnings, limits, timeouts and cancellation set `complete: false` and exit code 3 (130 for Ctrl+C). |

## Snapshots and encryption

**Cryptography.** TreeVault implements no cryptographic algorithm or protocol. Encryption, key encapsulation and
authentication are provided by the [`age`](https://age-encryption.org) library (`age` crate 0.13: a post-quantum
hybrid ML-KEM-768 + X25519 recipient, ChaCha20-Poly1305 streaming encryption, scrypt for the passphrase). SHA-256
(RustCrypto `sha2`) is used only for integrity checks. **The `age` crate states that versions before 1.0 are beta
releases, and neither it nor TreeVault's use of it has had an independent security audit.**

**Key model.** `vault init` creates a key pair. Snapshots are encrypted to the public key (so creating one needs no
passphrase). The private key is stored in `identity.age`, encrypted with the passphrase (scrypt, tuned to about one
second per attempt). Passphrases must be at least 12 characters. **Losing the passphrase makes snapshots permanently
unrecoverable; there is no recovery mechanism.**

| Concern | Behavior |
|---|---|
| Secrets in the vault | Contents and file names are only in encrypted objects. The plain `snapshot.json` index holds ids, times, counts, object sizes and SHA-256 hashes of ciphertext, never names or paths. Object sizes and counts are visible. Tests assert no plaintext content or file name appears in any vault file. |
| Passphrase handling | Never printed or logged (checked with canary passphrases across the prompt, environment variable, passphrase-file and error paths, and in all vault files). Every copy TreeVault holds, including the confirmation entry and the passphrase-file contents, is in a wiping `secrecy` type. This is best effort: buffers inside libraries (`rpassword`, the OS console) and the process environment are outside TreeVault's control. `$TREEVAULT_PASSPHRASE` is visible to other processes of the same user; prefer the prompt or `--passphrase-file`. |
| Interactive prompt | Input is hidden (no echo). Tested manually on **Windows only**, in a real pseudo-console: mismatched, too-short and empty entries, wrong and correct unlock, and Ctrl+C at each prompt (nothing was created or written). Not exercised by hand on Linux or macOS. |
| Partial or failed snapshots | A snapshot is built in `.tmp-<id>`, every object is re-read and its SHA-256 checked, and only then renamed into place. A failure, Ctrl+C or crash never produces a listed snapshot. Skipped items mark the snapshot INCOMPLETE and are listed. |
| Corruption | `verify` re-hashes stored objects (no passphrase). `verify --deep` decrypts everything and compares plaintext hashes; `age` also authenticates every chunk. |
| **Authenticity (not provided)** | Snapshots are encrypted to a **public** key and are **not signed**. Verification proves integrity, not who created a snapshot. Anyone who can write into the vault can add forged snapshots or replace an index, and a rewritten index can hide tampering from shallow `verify`. Output and JSON say so (`sender_authenticated: false`). Protect the vault directory with filesystem permissions. |
| File access during backup | Files are checked with `symlink_metadata`, opened, and compared with the pre-open metadata (device and inode on Unix; length and not-a-link on Windows) so a swapped link is not followed; reads are streamed with a size cap (bounded memory). Links, junctions and nested repositories are listed, not stored. A file changing while it is read is flagged and makes the snapshot INCOMPLETE. |
| Vault location | Refused inside any scanned worktree. Existing vault files are never overwritten. See "Windows permissions" below for access control. |
| Durability | The vault is on the same disk. Snapshots protect against destructive cleanup, **not against disk failure, theft, malware or deleting the vault.** Copy the vault folder elsewhere if that matters. |

## Restore

`restore` writes data from the vault onto your disk, so it treats the snapshot as **untrusted input**: snapshots are
not authenticated, so someone with write access to the vault could forge a manifest.

| Concern | Behavior |
|---|---|
| Path traversal | Every manifest path is validated: absolute paths, `..`/`.` components, empty components, drive prefixes, backslashes and control characters are refused (plus Windows-reserved names and characters on Windows). Blob names must be `NNNNNN.age` and listed in the index. |
| Writes into `.git` | Any path component equal to `.git` is refused (case-insensitive; also `.git.`, `git~1`, and names disguised with zero-width or bidirectional formatting characters), so a forged snapshot cannot plant `.git/config` or hooks that would later run commands. |
| Symlink / junction escapes | Each parent directory is checked with `symlink_metadata` and must be a real directory; directories are created one level at a time; the final parent must canonicalize inside the destination root. The destination file itself must be absent or a regular file; directories, symlinks and special files are never touched. |
| Arbitrary write targets | In-place restore only targets worktrees of the repository you run it in, matched by path; a forged worktree path cannot redirect writes. `--to` is an explicit user choice. |
| **Overwriting** | **Never.** There is no overwrite option (`--overwrite` is a usage error). A different existing file is a conflict and is left untouched. New files are placed with a no-clobber operation (hard link, falling back to `create_new`), so a file created concurrently is not replaced either. |
| Corrupt or tampered data | The manifest must match the index hash and decrypt (age authenticates). Each file is decrypted to a temporary file and its length and SHA-256 are compared with the manifest before it is placed; mismatches are reported as `corrupt` and never written. |
| Plaintext on disk | A verified-but-not-yet-placed file exists briefly as `.treevault-restore-*.tmp` in the destination directory. A crash can leave one behind; it is safe to delete. |
| Metadata | Permissions and timestamps are not recorded or restored. |

### Windows permissions
TreeVault does not set Windows ACLs. The vault, its files, the temporary file, and restored files **inherit the
permissions of the folder they are created in**. Measured on a default Windows 11 profile:

- Under the user profile (this includes the default vault location `%LOCALAPPDATA%\TreeVault`), the vault, `identity.age`
  and restored files are accessible to the current user, SYSTEM and Administrators only. Other standard users cannot
  read them; **administrators can**.
- A folder created directly under a drive root (e.g. `C:\dev`) inherits `BUILTIN\Users` read/execute and
  `Authenticated Users` **modify** from `C:\`. **A restored `.env` (or a vault) there is readable by every local user,
  and modifiable by Authenticated Users.**
- The private key stays encrypted by the passphrase, so a readable vault does not expose snapshot contents, but it
  does expose the snapshot index and object sizes and lets others delete or replace snapshots.

On Linux and macOS the key file, manifest, blobs and restored files are created owner-only (`0600`).

Inspect with `icacls`; these hardening commands were tested:
```
icacls .env /inheritance:r /grant:r "$env:USERNAME:F"
icacls "C:\path\to\vault" /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"
```

### Residual filesystem races and path handling
No unsafe path handling is known to be unresolved. These races are **not** eliminated; each requires an attacker who
can modify the repository, destination or vault concurrently (no network attacker is involved):

1. **Scan:** a directory could be replaced by a link between the metadata check and `read_dir`. The check is repeated
   immediately before reading. Impact: file names outside the repository may be listed.
2. **Snapshot:** a file could be replaced between the metadata check and `open`. Unix compares device and inode; **on
   Windows only the length and not-a-link are compared**, so replacement by a same-size regular file is not detected.
   Impact: another regular file's contents may be stored encrypted in the snapshot.
3. **Restore:** a parent directory could be replaced by a link after the checks and canonical containment test but
   before the temporary file is created or placed. Mitigations: per-level link checks, canonical containment, and
   no-clobber placement. Impact: a new file could be created outside the destination (never replacing an existing one).
4. **Restore, Windows:** junction detection relies on the reparse-point attribute at check time.
5. **Hostile snapshot content:** a forged snapshot can still create *new files with harmless paths but attacker-chosen
   content*. Review restored files, especially scripts and configuration.

## Dependency review
`cargo audit` (cargo-audit 0.23.0, RustSec advisory database with 1,597 advisories, run on 2026-12-04) scanned all
179 crates in `Cargo.lock`:

- **Vulnerabilities: none found.**
- **Unmaintained: `basic-toml` 0.1.10 (RUSTSEC-2026-0374).** It is pulled in only by `age`'s localization
  proc-macro crates (`i18n-embed-fl`, `i18n-embed-impl` via `i18n-config`), so it runs at build time and is not part of
  the shipped program. No fixed upgrade exists; it can only be removed by a change in `age`. Accepted and tracked.
- **Yanked: `pin-project-lite` 0.2.18** was updated to 0.2.19 in the lockfile.

Limits of this review: `cargo audit` only knows published advisories, it does not review code, and no license check
was run. The `age` crate is pre-1.0 and un-audited as used here (see above). The dependency tree is about 155 unique
crates, mostly through `age`; reducing it would mean replacing `age` and writing more of the file format ourselves.
Run `cargo audit` again before each release.

## Known limitations
- Classification is heuristic and can miss sensitive files or flag harmless ones.
- Files nested inside known generated directories (e.g. `node_modules`) are not inspected.
- Because filter drivers are disabled, files managed by clean/smudge filters (e.g. Git LFS) may be shown as modified.
- Scanning very large untracked trees can be slow because Git must enumerate them.
- No sender authentication; no recovery of a lost passphrase; the vault is local.

## Reporting a vulnerability
Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on the project repository
(<https://github.com/artace23/treevault>). Private reporting must be enabled in the repository settings by the
maintainer; no separate contact address has been established.

## Planned (not implemented)
Safe cleanup (v0.4.0) and developer integrations (v0.5.0). Authenticated (signed) snapshots are not planned yet and
would be needed to resist a malicious vault writer.
