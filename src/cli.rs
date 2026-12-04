use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::context::DEFAULT_TIMEOUT_SECS;

/// Protect what Git doesn't track.
///
/// TreeVault shows which ignored and untracked files (secrets, local databases,
/// keys, untracked source, agent plans) you could permanently lose when deleting
/// a worktree or cleaning a repository.
///
/// EXPERIMENTAL ALPHA. `scan` and `worktrees` are read-only and never read file contents.
/// `snapshot create` copies selected files, encrypted, into a local vault; `restore` puts
/// them back and never replaces an existing file. TreeVault never deletes your files.
/// The vault is on this disk: it protects against cleanup, not disk failure.
#[derive(Debug, Parser)]
#[command(
    name = "treevault",
    version,
    about,
    long_about,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Find ignored and untracked files at risk of loss (read-only)
    #[command(long_about = "\
Find ignored and untracked files at risk of loss (read-only).

Reports, per worktree: staged/modified tracked files, untracked and ignored files
rated HIGH / MEDIUM / LOW by file name and location (contents are never read),
and common generated directories (usually reproducible, but not guaranteed safe
to delete).

Exit codes: 0 complete scan, 1 error, 2 usage error, 3 incomplete scan
(unreadable paths, limits, or --timeout), 130 cancelled with Ctrl+C.")]
    Scan {
        /// Scan every worktree of the repository, not just the current one
        #[arg(long)]
        all: bool,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
        /// Scan even if the repository root is your home directory or a filesystem root
        #[arg(long)]
        allow_broad_root: bool,
        /// Stop after this many seconds and report partial results (0 = no limit)
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
    },
    /// List all worktrees of the current repository
    Worktrees {
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
    /// Manage the local encrypted vault that holds snapshots
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Create, list, inspect and verify encrypted snapshots of at-risk files
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommand,
    },
    /// Preview which files a protected cleanup could remove (this version cannot delete)
    #[command(
        long_about = "Preview which files a protected cleanup could remove. THIS VERSION CANNOT DELETE ANYTHING.

`clean` builds a cleanup plan: the exact untracked or ignored regular files that could be
removed after a verified backup, each with its size, SHA-256 and file identity, plus every
entry that would never be removed and why (tracked files, Git metadata, links, nested
repositories, hard-linked files, files too large to back up, vault contents, ...). It reads
file contents only to hash them; nothing is printed, written or changed.

Without --file (or with --all) the plan covers every eligible file in the current worktree;
--all-worktrees extends that to every worktree.
Select files with --file (repeatable, paths relative to the worktree root; never directories).
If Git's list of tracked files cannot be read completely, no file is eligible.

Exit codes: 0 complete plan, 1 error, 3 incomplete plan (see the listed issues), 130 Ctrl+C."
    )]
    Clean {
        /// Plan only this file (repeatable; a path relative to the worktree root)
        #[arg(long = "file", value_name = "PATH", conflicts_with_all = ["all", "all_worktrees"])]
        files: Vec<String>,
        /// Plan every eligible file (the default for a preview)
        #[arg(long)]
        all: bool,
        /// Plan every worktree of the repository, not just the current one
        #[arg(long)]
        all_worktrees: bool,
        /// Preview only (the default, and the only mode in this version)
        #[arg(long)]
        dry_run: bool,
        /// Largest single file that may be planned, in MiB (larger files could not be backed up)
        #[arg(long, value_name = "MIB", default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..))]
        max_file_size: u64,
        /// Plan even if the repository root is your home directory or a filesystem root
        #[arg(long)]
        allow_broad_root: bool,
        /// Stop after this many seconds (0 = no limit)
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
        #[command(flatten)]
        vault: VaultArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
    /// Restore files from a snapshot (never replaces an existing file)
    #[command(long_about = "\
Restore files from a snapshot.

By default files go back into the matching worktrees of the repository you are in (a
worktree that was deleted must be recreated first, e.g. with `git worktree add`), or into
the directory given with --to.

Existing files are never replaced: a different existing file is reported as a conflict and
left untouched; identical files are skipped. To compare a conflicting file, restore into a
separate directory with --to. Use --dry-run first: it verifies the snapshot and shows
exactly what would happen, writing nothing.

Every file is decrypted to a temporary file, its SHA-256 is checked against the snapshot, and
only then is it placed. Snapshot paths are validated: absolute paths, `..`, and anything
under .git are refused. Permissions and timestamps are not restored in this version.

Needs the vault passphrase.

Exit codes: 0 everything restored or already identical, 1 error, 3 some files were not restored
(conflict, blocked, failed), 4 integrity failure (damaged or tampered data), 130 Ctrl+C.")]
    Restore {
        /// Snapshot id, or `latest`
        id: String,
        /// Restore only this path (repeatable); end with `/` to restore a whole directory
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<String>,
        /// Restore only this worktree (index shown by `snapshot show`)
        #[arg(long, value_name = "N")]
        worktree: Option<usize>,
        /// Restore into this directory instead of the repository's worktrees (created if needed)
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
        /// Verify and show what would be restored; write nothing
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        vault: VaultArgs,
        #[command(flatten)]
        pass: PassphraseArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
}

/// Where the vault lives.
#[derive(Debug, Clone, Args)]
pub struct VaultArgs {
    /// Vault directory (default: $TREEVAULT_HOME, else a per-user data directory outside any repository)
    #[arg(long, value_name = "DIR")]
    pub vault: Option<PathBuf>,
}

/// How to obtain the vault passphrase (otherwise: $TREEVAULT_PASSPHRASE, then a hidden prompt).
#[derive(Debug, Clone, Args)]
pub struct PassphraseArgs {
    /// Read the passphrase from the first line of this file
    #[arg(long, value_name = "FILE")]
    pub passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Create a new vault: generates a key pair and protects the private key with a passphrase
    #[command(long_about = "Create a new vault.

A key pair is generated. Snapshots are encrypted to the PUBLIC key, so creating a
snapshot never needs the passphrase. The private key is stored encrypted with your
passphrase and is needed to read snapshots back (show, verify --deep, and later restore).

If you lose the passphrase, snapshots can NOT be recovered. The vault lives on this
disk: it protects against destructive cleanup, not against disk failure. Back up the
vault folder elsewhere.")]
    Init {
        #[command(flatten)]
        vault: VaultArgs,
        #[command(flatten)]
        pass: PassphraseArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum MinImportance {
    High,
    Medium,
    Low,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Encrypt and store at-risk files in the vault, then verify what was written
    #[command(
        long_about = "Encrypt and store at-risk files in the vault, then verify what was written.

Stores files (not directories) from the scan that are rated at least --min-importance
(default: medium). Generated directories such as node_modules are never stored. Tracked
changes are not stored (commit them with Git). Nested repositories, symlinks, junctions,
over-size files and non-UTF-8 names are NOT stored and are listed explicitly; the
snapshot is then marked INCOMPLETE.

A snapshot is reported as created only after every written object was re-read and its
SHA-256 matched. Use --dry-run to see the plan without touching the vault.

Exit codes: 0 complete, 1 error, 3 incomplete snapshot, 130 cancelled with Ctrl+C."
    )]
    Create {
        /// Include every worktree of the repository, not just the current one
        #[arg(long)]
        all: bool,
        /// Lowest importance to include
        #[arg(long, value_enum, default_value_t = MinImportance::Medium)]
        min_importance: MinImportance,
        /// Largest single file to store, in MiB
        #[arg(long, value_name = "MIB", default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..))]
        max_file_size: u64,
        /// Show what would be stored without reading files or touching the vault
        #[arg(long)]
        dry_run: bool,
        /// Scan even if the repository root is your home directory or a filesystem root
        #[arg(long)]
        allow_broad_root: bool,
        /// Stop scanning after this many seconds (0 = no limit); copying is not time-limited
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
        #[command(flatten)]
        vault: VaultArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
    /// List snapshots (needs no passphrase)
    List {
        #[command(flatten)]
        vault: VaultArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
    /// Decrypt and show what a snapshot contains (needs the passphrase)
    Show {
        /// Snapshot id, or `latest`
        id: String,
        #[command(flatten)]
        vault: VaultArgs,
        #[command(flatten)]
        pass: PassphraseArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
    /// Check snapshot integrity; --deep also decrypts and compares every file hash
    #[command(long_about = "Check snapshot integrity.

Without --deep: re-reads every stored object and compares its size and SHA-256 with the
snapshot index (no passphrase needed). This detects corruption, not a malicious writer.
With --deep: also decrypts the manifest and every file (needs the passphrase) and compares
plaintext hashes.

Exit codes: 0 ok, 1 error, 4 integrity problems found.")]
    Verify {
        /// Snapshot id, or `latest`
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Verify every snapshot in the vault
        #[arg(long)]
        all: bool,
        /// Decrypt everything and compare plaintext hashes (needs the passphrase)
        #[arg(long)]
        deep: bool,
        #[command(flatten)]
        vault: VaultArgs,
        #[command(flatten)]
        pass: PassphraseArgs,
        /// Print machine-readable JSON (and nothing else) to stdout
        #[arg(long)]
        json: bool,
    },
}
