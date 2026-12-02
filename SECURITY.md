# Security Policy

## Scope of v0.1.0
TreeVault v0.1.0 is a **read-only scanner**. It does not copy, encrypt, restore, modify or delete files, and
it makes no network connections. There is no cryptography in this release.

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
Encrypted snapshots arrive in v0.2.0 and will use established cryptographic libraries only; their threat model
and recovery limitations will be documented here before release.
