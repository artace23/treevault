use clap::{Parser, Subcommand};

use crate::context::DEFAULT_TIMEOUT_SECS;

/// Protect what Git doesn't track.
///
/// TreeVault shows which ignored and untracked files (secrets, local databases,
/// keys, untracked source, agent plans) you could permanently lose when deleting
/// a worktree or cleaning a repository.
///
/// v0.1.0 is a read-only scanner: it never modifies, moves or deletes files,
/// never reads file contents, and does not yet back up or restore anything.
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
}
