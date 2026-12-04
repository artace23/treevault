# Security Policy

## Status and scope
**TreeVault v0.3.0 is an experimental public alpha.** It has not had an independent security review, and its
encryption comes from a pre-1.0 library (see below). Do not use it as your only copy of anything important.

- `scan` and `worktrees` are read-only and never read file contents.
- `vault` and `snapshot` read the contents of selected files and store them **encrypted** in a local vault.
- `restore` writes decrypted files back to disk, and **never replaces an existing file**.
- TreeVault makes no network connections, and nothing in it deletes user files (`treevault clean` is a preview only; safe cleanup is in design, see
  `docs/design/v0.4-protected-cleanup.md`).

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
| Symlink / junction escapes | **Capability-relative writes.** The destination root is opened once as a directory handle (`cap-std`); walking, directory creation, temporary-file creation, placement and cleanup all happen relative to that handle, one path component at a time, and the handle refuses any path that would leave the tree. Replacing a directory with a link after it was opened cannot redirect a write. The earlier policy check (each parent must be a real directory, never a symlink or junction) is kept as defence in depth. The destination file itself must be absent or a regular file; directories, symlinks and special files are never touched. See "What the capability boundary does and does not guarantee" below: this is not race-free. |
| Arbitrary write targets | In-place restore only targets worktrees of the repository you run it in, matched by path; a forged worktree path cannot redirect writes. `--to` is an explicit user choice. |
| **Overwriting** | **Never.** There is no overwrite option (`--overwrite` is a usage error). A different existing file is a conflict and is left untouched. New files are placed with a no-clobber operation (hard link, falling back to `create_new`), so a file created concurrently is not replaced either. |
| Corrupt or tampered data | The manifest must match the index hash and decrypt (age authenticates). Each file is decrypted to a temporary file and its length and SHA-256 are compared with the manifest before it is placed; mismatches are reported as `corrupt` and never written. |
| Plaintext on disk | A verified-but-not-yet-placed file exists briefly as `.treevault-restore-*.tmp` in the destination directory. A crash can leave one behind; it is safe to delete. After placement the file is hashed again, so a temporary file that was swapped before placement is reported as a failure instead of being accepted. |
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

### What the capability boundary does and does not guarantee
Restore previously followed absolute paths for every step, so a directory replaced by a link between TreeVault's
check and its write could redirect a *new* file outside the destination. That window is closed for the restore write
path: the destination root is opened once as a directory handle and everything beneath it is reached through that
handle (`cap-std` 4.0.3 or later; only single path components are ever passed to it). The adversarial suite
(`src/vault/restore/attack_tests.rs`, run in CI on Windows, Linux and macOS) swaps parents, nested parents and the
destination root, creates files concurrently, substitutes temporary files and cancels mid-run, and checks that nothing
lands outside the destination. As a mutation test, the same attacks are run against a test-only path-based backend that
reproduces the old behaviour: it is tricked into writing outside, which proves the tests would detect the weakness.

**This does not make restore race-free.** Remaining assumptions and limits:

1. **The destination root is the trust root.** Its path is followed once, as given (`--to` as typed, or the worktree
   path Git reports). An attacker who controls a component of that path at the moment it is opened controls the root.
2. **Renamed directories.** A handle keeps referring to the directory *object* that was opened. If a directory (or the
   destination root) is renamed afterwards, files go into the moved directory, wherever it now lives. That is still the
   originally opened tree, but not necessarily at its original path. On Windows the operating system refused to rename
   or replace a directory TreeVault held open in our tests; on Unix it is allowed.
3. **Links inside the destination.** A link swapped in after the policy check that points to another directory *inside*
   the destination can redirect a write to that other directory. Writes cannot leave the destination tree.
4. **Mount points.** The handle confines by path resolution, not by device. A bind mount or Unix mount inside the
   destination can lead to another filesystem (creating one needs privileges). On Windows, junctions were refused in
   our tests; volume mount points use the same reparse mechanism but were **not** tested.
5. **Hard links and existing files.** TreeVault never writes into an existing file, but the check that decides
   "identical or conflict" reads it, and an attacker could have pre-created hard links to other files.
6. **Dependence on the `cap-std` resolver.** On Windows and macOS (and on Linux when `openat2` is unavailable: kernels
   before 5.6 or a seccomp policy that blocks it) paths are resolved by `cap-primitives` in user space. That code has
   had sandbox-escape advisories (RUSTSEC-2024-0445, Windows device names; RUSTSEC-2026-0482, paths ending in a slash),
   both fixed in the version we require. It has not been independently audited as used here, and `cargo audit` must be
   re-run for every release.
7. **No hard links available** (FAT/exFAT, some network shares): placement falls back to `create_new` plus copy. It still
   never replaces a file, but the destination is visible while it is being written, and a crash can leave a partial file.
8. **Re-verification is not a lock.** A file swapped *after* the post-placement hash check is not detected.
9. **A crash leaves staged plaintext** as `.treevault-restore-*.tmp` in the destination directory (safe to delete).
10. **A forged snapshot can still create new files with harmless paths but attacker-chosen content.** Review restored
    files, especially scripts and configuration. This is a consequence of snapshots not being signed.

### Remaining races outside restore
The capability work covers the restore write path only. Scanning and snapshot creation still use path-based
filesystem calls:

- **Scan:** a directory could be replaced by a link between the metadata check and `read_dir` (the check is repeated
  immediately before reading). Impact: file names outside the repository may be listed.
- **Snapshot creation:** a file could be replaced between the metadata check and `open`. Unix compares device and
  inode; **on Windows only the length and not-a-link are compared, so a same-size regular file substituted during
  snapshot creation is not detected.** Impact: another regular file's contents may be stored encrypted in the snapshot.

No unsafe path handling is known to be unresolved in restore: paths are validated before use (relative only, no `..`,
no drive prefixes or backslashes, nothing inside `.git`, Windows reserved device names including superscript-digit
variants), and each component is opened relative to the handle.

## Dependency review
`cargo audit` (cargo-audit 0.23.0, RustSec advisory database with 1,597 advisories) scanned all 190 crates in
`Cargo.lock` after the capability work was added:

- **Vulnerabilities: none found.**
- **Unmaintained: `basic-toml` 0.1.10 (RUSTSEC-2026-0374).** It is pulled in only by `age`'s localization
  proc-macro crates (`i18n-embed-fl`, `i18n-embed-impl` via `i18n-config`), so it runs at build time and is not part of
  the shipped program (a search of all four release binaries found no trace of it). No fixed upgrade exists; it can only
  be removed by a change in `age`. Accepted and tracked.
- **Yanked: `pin-project-lite`** was updated to 0.2.19 in the lockfile.

**`cap-std` 4.0.3** (with `cap-primitives` 4.0.3), added to confine restore writes: released 2026-08-20, upstream
`bytecodealliance/cap-std` active and not archived, licence `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`,
supports Linux, macOS and Windows. Two advisories exist for `cap-primitives`: RUSTSEC-2024-0445 (patched in 3.4.1) and
RUSTSEC-2026-0482 (patched in 3.4.6 and 4.0.3). `Cargo.toml` requires `>= 4.0.3`. It adds 11 unique crates on Windows and
macOS and 13 on Linux (which also gains `rustix`); all new licences are MIT and/or Apache-2.0. The Windows release binary
grew by about 40 KB (+1.8%).

Limits of this review: `cargo audit` only knows published advisories, it does not review code, and no licence-policy
tool was run. The `age` crate is pre-1.0 and un-audited as used here (see above). The tree is about 166 to 171 unique
crates depending on the platform, mostly through `age`. Run `cargo audit` again before each release.

## Known limitations
- Classification is heuristic and can miss sensitive files or flag harmless ones.
- Files nested inside known generated directories (e.g. `node_modules`) are not inspected.
- Because filter drivers are disabled, files managed by clean/smudge filters (e.g. Git LFS) may be shown as modified.
- Scanning very large untracked trees can be slow because Git must enumerate them.
- No sender authentication; no recovery of a lost passphrase; the vault is local.

## Reporting a vulnerability
Please do not open a public issue for security problems. Use GitHub's **private vulnerability reporting**, which is
enabled for this repository: open <https://github.com/artace23/treevault/security>, choose "Report a vulnerability",
and describe the problem. No separate e-mail address has been established. This is an experimental alpha maintained by
individuals; there is no guaranteed response time.

## Planned (not implemented)
Safe cleanup (v0.4.0) and developer integrations (v0.5.0). Authenticated (signed) snapshots are not planned yet and
would be needed to resist a malicious vault writer.
