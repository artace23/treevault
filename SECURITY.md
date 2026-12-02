# Security Policy

## Scope
- **v0.1.0 (released):** a read-only scanner. It does not copy, encrypt, restore, modify or delete files, makes no
  network connections, and contains no cryptography.
- **v0.2.0 (in development on `main`, unreleased):** adds `vault` and `snapshot` commands that read the contents of
  selected files and store them **encrypted** in a local vault. Still no network access. `scan` and `worktrees` still never read file contents.
- **v0.3.0 (in development on `main`, unreleased):** adds `restore`, which writes decrypted files back to disk.

## Threat model
TreeVault is run by a developer on their own repositories. It must not damage those repositories, leak secrets
from them, or be turned into a code-execution vector by a hostile repository or file name.

| Concern | Mitigation |
|---|---|
| Modifying the repository | Only `rev-parse`, `config` (read), `worktree list`, `status`, `ls-files` are run, with `--no-optional-locks` (no index writes). Filesystem access uses `symlink_metadata`/`read_dir` only; a test asserts files, index and status are unchanged after scans. |
| Repository-controlled code execution | `core.fsmonitor` is disabled; hooks are not invoked; **every configured `filter.*.clean/smudge/process` is blanked** for `git status` (verified by a test that fails if a configured filter runs). `git` is resolved via `PATH`, never from the repository directory (tested). Git's `safe.directory` protection is not overridden. |
| Residual trust | Like any Git command, TreeVault trusts the repository's `.git` directory (other repository-defined behavior, e.g. unusual config, is not fully neutralized). Do not scan repositories you do not trust. Submodules are not descended into. |
| Secret exposure | File contents are never opened or printed. Output contains file *names* and sizes only; treat scan output (especially JSON) as sensitive. |
| Symlink/junction traversal | Links and Windows reparse points are never followed; a directory is re-checked immediately before it is read. A residual race exists for an attacker who can modify the repository concurrently; the impact is limited to listing names. |
| Terminal escape injection | Control characters in file names, branch names and Git messages are escaped before printing. |
| Resource exhaustion / hangs | Git subprocesses are killed on Ctrl+C or `--timeout` (default 120 s); Git output is capped (64 MiB); entries per worktree are capped (100,000); ignored-directory expansion is capped (10,000). Home directories and filesystem roots are refused without `--allow-broad-root`. |
| Silent data omission | Unreadable paths, Git stderr warnings, limits, timeouts and cancellation set `complete: false` and exit code 3 (130 for Ctrl+C). |

## Snapshots and encryption (v0.2.0, unreleased)

**Cryptography.** TreeVault implements no cryptographic algorithm or protocol. Encryption, key encapsulation and
authentication are provided by the [`age`](https://age-encryption.org) library (`age` crate 0.13: a post-quantum
hybrid ML-KEM-768 + X25519 recipient, ChaCha20-Poly1305 streaming encryption, scrypt for the passphrase). SHA-256
(RustCrypto `sha2`) is used only for integrity checks. **The `age` crate states that versions before 1.0 are beta
releases; this has not had an independent security audit as used here.**

**Key model.** `vault init` creates a key pair. Snapshots are encrypted to the public key (so creating one needs no
passphrase). The private key is stored in `identity.age`, encrypted with the passphrase (scrypt, tuned to about one
second per attempt). Passphrases must be at least 12 characters. **Losing the passphrase makes snapshots permanently
unrecoverable; there is no recovery mechanism.**

| Concern | Behavior |
|---|---|
| Secrets in the vault | Contents and file names are only in encrypted objects. The plain `snapshot.json` index holds ids, times, counts, object sizes and SHA-256 hashes of ciphertext, never names or paths. Object sizes and counts are visible. Tests assert no plaintext content or file name appears in any vault file. |
| Secrets in memory/logs | The passphrase and private key are held in zeroizing `secrecy` types and never printed. `$TREEVAULT_PASSPHRASE` is visible to other processes of the same user; prefer the prompt or `--passphrase-file`. |
| Partial or failed snapshots | A snapshot is built in `.tmp-<id>`, every object is re-read and its SHA-256 checked, and only then renamed into place. A failure, Ctrl+C or crash never produces a listed snapshot. Skipped items mark the snapshot INCOMPLETE and are listed. |
| Corruption | `verify` re-hashes stored objects (no passphrase). `verify --deep` decrypts everything and compares plaintext hashes; `age` also authenticates every chunk. |
| Malicious writers | **Not covered.** Snapshots are encrypted to a public key without sender authentication, so anyone who can write into the vault can add forged snapshots, and a rewritten index can hide tampering from shallow `verify`. Integrity checks detect corruption, not an attacker with write access. Protect the vault directory with filesystem permissions. |
| File access during backup | Files are checked with `symlink_metadata`, opened, and compared with the pre-open metadata (device and inode on Unix) so a swapped link is not followed; reads are streamed with a size cap (bounded memory). Links, junctions and nested repositories are listed, not stored. A file changing while it is read is flagged and makes the snapshot INCOMPLETE. |
| Vault location | Refused inside any scanned worktree. `identity.age`, the manifest and the encrypted blobs are created owner-only on Unix (the plain index is world-readable but holds no names); on Windows they inherit the permissions of the vault directory (a per-user directory by default). Existing vault files are never overwritten. |
| Durability | The vault is on the same disk. Snapshots protect against destructive cleanup, **not against disk failure, theft, malware or deleting the vault.** Copy the vault folder elsewhere if that matters. |

## Restore (v0.3.0, unreleased)

`restore` writes data from the vault onto your disk, so it treats the snapshot as **untrusted input**: snapshots are
encrypted to a public key without sender authentication, so someone with write access to the vault could forge a
manifest.

| Concern | Behavior |
|---|---|
| Path traversal | Every manifest path is validated: absolute paths, `..`/`.` components, empty components, drive prefixes, backslashes and control characters are refused (plus Windows-reserved names and characters on Windows). Blob names must be `NNNNNN.age` and listed in the index. |
| Writes into `.git` | Any path component equal to `.git` (case-insensitive, also `.git.`/`git~1`) is refused, so a forged snapshot cannot plant `.git/config` or hooks that would later run commands. |
| Symlink / junction escapes | Each parent directory is checked with `symlink_metadata` and must be a real directory; directories are created one level at a time; the final parent must canonicalize inside the destination root. The destination file itself must be absent or a regular file; directories, symlinks and special files are never replaced. |
| Arbitrary write targets | In-place restore only targets worktrees of the repository you run it in, matched by path; a forged worktree path cannot redirect writes. `--to` is an explicit user choice. |
| Overwriting | Never by default. Differing files are conflicts and left untouched. `--overwrite` is explicit, previewable with `--dry-run`, and applies only to regular files. New files use a no-clobber placement (hard link, falling back to `create_new`) so a file created concurrently is not replaced. |
| Corrupt or tampered data | The manifest must match the index hash and decrypt (age authenticates). Each file is decrypted to a temporary file and its length and SHA-256 are compared with the manifest before it is placed; mismatches are reported as `corrupt` and never written. |
| Plaintext on disk | A verified-but-not-yet-placed file exists briefly as `.treevault-restore-*.tmp` (owner-only on Unix) in the destination directory. A crash can leave one behind; it is safe to delete. |
| Metadata | Permissions and timestamps are not recorded or restored. |
| Residual risks | A directory could be swapped for a link between the check and the write by someone with write access to the destination (mitigated by the canonical containment check, not eliminated). Restoring a forged snapshot can still create *new, harmless-path* files with attacker-chosen content; review restored files, especially scripts and config. |

## Known limitations
- Classification is heuristic and can miss sensitive files or flag harmless ones.
- Files nested inside known generated directories (e.g. `node_modules`) are not inspected.
- Because filter drivers are disabled, files managed by clean/smudge filters (e.g. Git LFS) may be shown as modified.
- Scanning very large untracked trees can be slow because Git must enumerate them.

## Reporting a vulnerability
Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on the project repository
(<https://github.com/artace23/treevault>). Private reporting must be enabled in the repository settings by the
maintainer; no separate contact address has been established.

## Planned (not implemented)
Safe cleanup (v0.4.0) and developer integrations (v0.5.0). Authenticated snapshots (signing) are not planned yet
and would be needed to resist a malicious vault writer.
