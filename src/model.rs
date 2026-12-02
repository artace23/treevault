//! Data models shared by the scanner and the output layers.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::context::Interrupt;

/// Bump when the JSON output changes incompatibly.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Untracked,
    Ignored,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::Untracked => "untracked",
            Origin::Ignored => "ignored",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    /// Symbolic link or Windows junction. Never followed.
    Symlink,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Secrets,
    Certificates,
    Databases,
    LocalConfig,
    AgentFiles,
    Source,
    Documentation,
    NestedRepository,
    Generated,
    Other,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Secrets => "secrets",
            Category::Certificates => "certificates/keys",
            Category::Databases => "database",
            Category::LocalConfig => "local config",
            Category::AgentFiles => "agent files",
            Category::Source => "source",
            Category::Documentation => "docs",
            Category::NestedRepository => "nested repo",
            Category::Generated => "generated",
            Category::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Importance {
    Low,
    Medium,
    High,
}

/// An untracked or ignored entry, classified by name/location heuristics.
/// File contents are never read.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Repository-relative path using `/` separators (lossy if `path_lossy`).
    pub path: String,
    /// True when the real path contained non-UTF-8 bytes that were replaced.
    pub path_lossy: bool,
    pub origin: Origin,
    pub kind: EntryKind,
    pub category: Category,
    pub importance: Importance,
    pub reason: &'static str,
    pub size_bytes: Option<u64>,
}

/// A tracked file with staged and/or unstaged changes.
#[derive(Debug, Clone, Serialize)]
pub struct TrackedChange {
    pub path: String,
    pub path_lossy: bool,
    pub original_path: Option<String>,
    /// Two-character Git status code (`X` index, `Y` worktree; `.` = unchanged).
    pub xy: String,
    /// `staged`, `modified`, `staged_and_modified` or `conflicted`.
    pub state: &'static str,
    pub staged: bool,
    pub unstaged: bool,
    pub conflicted: bool,
}

/// Something that prevented a complete scan.
#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorktreeInfo {
    pub path: String,
    pub path_lossy: bool,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub prunable: bool,
    /// The worktree containing the directory treevault was run from.
    pub current: bool,
    /// First entry of `git worktree list` (the main worktree).
    pub main: bool,
    /// Whether the worktree directory exists on disk.
    pub exists: bool,
    #[serde(skip)]
    pub fs_path: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub tracked_changes: usize,
    pub untracked: usize,
    pub ignored: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Summary {
    pub fn of(changes: &[TrackedChange], findings: &[Finding]) -> Summary {
        let mut s = Summary {
            tracked_changes: changes.len(),
            ..Summary::default()
        };
        for f in findings {
            match f.origin {
                Origin::Untracked => s.untracked += 1,
                Origin::Ignored => s.ignored += 1,
            }
            match f.importance {
                Importance::High => s.high += 1,
                Importance::Medium => s.medium += 1,
                Importance::Low => s.low += 1,
            }
        }
        s
    }

    pub fn add(&mut self, other: &Summary) {
        self.tracked_changes += other.tracked_changes;
        self.untracked += other.untracked;
        self.ignored += other.ignored;
        self.high += other.high;
        self.medium += other.medium;
        self.low += other.low;
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WorktreeReport {
    #[serde(flatten)]
    pub info: WorktreeInfo,
    pub scanned: bool,
    pub skipped_reason: Option<String>,
    pub tracked_changes: Vec<TrackedChange>,
    pub findings: Vec<Finding>,
    pub issues: Vec<Issue>,
    /// Non-fatal remarks that affect how to read this worktree's results.
    pub notes: Vec<String>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub treevault_version: &'static str,
    pub repository_root: String,
    /// `current` or `all`.
    pub scope: &'static str,
    /// False if any filesystem or Git error, limit, Ctrl+C or timeout limited the scan.
    pub complete: bool,
    /// Set when the scan was stopped early; results are then partial.
    pub interrupted: Option<Interrupt>,
    pub warnings: Vec<String>,
    pub worktrees: Vec<WorktreeReport>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorktreesReport {
    pub schema_version: u32,
    pub treevault_version: &'static str,
    pub repository_root: String,
    pub worktrees: Vec<WorktreeInfo>,
}
