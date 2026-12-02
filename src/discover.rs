//! Turns Git's path lists into classified findings.
//!
//! Filesystem safety: only `symlink_metadata` is used (never follows links),
//! file contents are never opened, and every error becomes an `Issue`.
//! Residual race: between the metadata check and `read_dir` an attacker with
//! write access could swap a directory for a link; the window is minimised by
//! re-checking immediately before each `read_dir`, and the effect is limited
//! to listing names (nothing is ever read or modified).

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};

use crate::classify;
use crate::context::{Interrupt, ScanContext};
use crate::model::{EntryKind, Finding, Issue, Origin};
use crate::pathutil;

/// Cap on entries visited when expanding one ignored directory.
pub const MAX_WALK_ENTRIES: usize = 10_000;

/// How often (in entries) cancellation and the deadline are checked.
const CHECK_EVERY: usize = 256;

#[derive(Debug, Default)]
pub struct Discovered {
    pub findings: Vec<Finding>,
    pub issues: Vec<Issue>,
    /// Set when Ctrl+C or the time limit stopped discovery.
    pub interrupted: Option<Interrupt>,
    /// Set when the per-worktree entry cap stopped discovery.
    pub capped: bool,
}

impl Discovered {
    pub fn stopped(&self) -> bool {
        self.interrupted.is_some() || self.capped
    }
}

/// True for symlinks and Windows junctions/other reparse points.
pub fn is_link_like(meta: &Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse_point(meta)
}

/// Windows junctions and other reparse points (never followed).
#[cfg(windows)]
fn is_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &Metadata) -> bool {
    false
}

fn kind_of(meta: &Metadata) -> EntryKind {
    if is_link_like(meta) {
        EntryKind::Symlink
    } else if meta.is_file() {
        EntryKind::File
    } else if meta.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::Other
    }
}

fn issue(out: &mut Discovered, path: &str, message: String) {
    out.issues.push(Issue {
        path: Some(path.to_string()),
        message,
    });
}

fn push(
    out: &mut Discovered,
    rel: String,
    lossy: bool,
    kind: EntryKind,
    size: Option<u64>,
    origin: Origin,
) {
    let cls = classify::classify(&rel, kind, origin);
    out.findings.push(Finding {
        path: rel,
        path_lossy: lossy,
        origin,
        kind,
        category: cls.category,
        importance: cls.importance,
        reason: cls.reason,
        size_bytes: size,
    });
}

/// Returns true (and records why) when discovery must stop.
fn should_stop(out: &mut Discovered, ctx: &ScanContext, counter: usize) -> bool {
    if out.findings.len() >= ctx.max_entries {
        if !out.capped {
            out.capped = true;
            out.issues.push(Issue {
                path: None,
                message: format!(
                    "entry limit reached ({} entries): remaining files were NOT classified",
                    ctx.max_entries
                ),
            });
        }
        return true;
    }
    if counter.is_multiple_of(CHECK_EVERY) {
        if let Some(i) = ctx.interrupted() {
            out.interrupted = Some(i);
            return true;
        }
    }
    false
}

/// Classify raw Git paths (relative to `root`) and append to `out`.
pub fn discover(
    root: &Path,
    origin: Origin,
    raw: &[Vec<u8>],
    out: &mut Discovered,
    ctx: &ScanContext,
) {
    for (i, entry) in raw.iter().enumerate() {
        if should_stop(out, ctx, i) {
            return;
        }
        let is_dir = entry.last() == Some(&b'/');
        let rel_bytes = if is_dir {
            &entry[..entry.len() - 1]
        } else {
            &entry[..]
        };
        let (rel, lossy) = pathutil::display(rel_bytes);
        let abs = root.join(pathutil::bytes_to_path(rel_bytes));
        if is_dir {
            handle_dir(out, abs, rel, lossy, origin, ctx);
        } else {
            match fs::symlink_metadata(&abs) {
                Ok(meta) => {
                    let kind = kind_of(&meta);
                    let size = (kind == EntryKind::File).then_some(meta.len());
                    push(out, rel, lossy, kind, size, origin);
                }
                Err(e) => {
                    issue(out, &rel, format!("cannot read metadata: {e}"));
                    push(out, rel, lossy, EntryKind::File, None, origin);
                }
            }
        }
    }
}

fn handle_dir(
    out: &mut Discovered,
    abs: PathBuf,
    rel: String,
    lossy: bool,
    origin: Origin,
    ctx: &ScanContext,
) {
    let base = rel.rsplit('/').next().unwrap_or("").to_lowercase();
    // Untracked directories are nested repositories; known generated
    // directories are reported as one entry and never walked.
    if origin == Origin::Untracked || classify::is_generated_dir(&base) {
        push(out, rel, lossy, EntryKind::Directory, None, origin);
        return;
    }
    match fs::symlink_metadata(&abs) {
        Ok(meta) if is_link_like(&meta) => push(out, rel, lossy, EntryKind::Symlink, None, origin),
        Ok(_) => walk(out, abs, rel, lossy, origin, ctx),
        Err(e) => issue(out, &rel, format!("cannot read metadata: {e}")),
    }
}

/// Bounded, link-safe expansion of an unknown ignored directory so sensitive
/// files inside it are not hidden behind a single collapsed entry.
fn walk(
    out: &mut Discovered,
    start: PathBuf,
    start_rel: String,
    start_lossy: bool,
    origin: Origin,
    ctx: &ScanContext,
) {
    let mut stack = vec![(start, start_rel, start_lossy)];
    let mut visited = 0usize;
    while let Some((dir, rel, dir_lossy)) = stack.pop() {
        if should_stop(out, ctx, 0) {
            return;
        }
        // Re-check right before reading: the entry may have been swapped for a link.
        match fs::symlink_metadata(&dir) {
            Ok(m) if !is_link_like(&m) && m.is_dir() => {}
            Ok(_) => {
                issue(
                    out,
                    &rel,
                    "changed during the scan (no longer a plain directory); not read".into(),
                );
                continue;
            }
            Err(e) => {
                issue(out, &rel, format!("cannot read metadata: {e}"));
                continue;
            }
        }
        let entries = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                issue(out, &rel, format!("cannot read directory: {e}"));
                continue;
            }
        };
        for item in entries {
            let item = match item {
                Ok(i) => i,
                Err(e) => {
                    issue(out, &rel, format!("cannot read directory entry: {e}"));
                    continue;
                }
            };
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                issue(
                    out,
                    &rel,
                    format!("scan incomplete: stopped after {MAX_WALK_ENTRIES} entries in this ignored directory"),
                );
                return;
            }
            if should_stop(out, ctx, visited) {
                return;
            }
            let name = item.file_name();
            let child_rel = format!("{rel}/{}", name.to_string_lossy());
            let child_lossy = dir_lossy || name.to_str().is_none();
            let child = item.path();
            let meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(e) => {
                    issue(out, &child_rel, format!("cannot read metadata: {e}"));
                    continue;
                }
            };
            let kind = kind_of(&meta);
            if kind == EntryKind::Directory {
                let lname = name.to_string_lossy().to_lowercase();
                if classify::is_generated_dir(&lname) {
                    push(out, child_rel, child_lossy, kind, None, origin);
                } else {
                    stack.push((child, child_rel, child_lossy));
                }
            } else {
                let size = (kind == EntryKind::File).then_some(meta.len());
                push(out, child_rel, child_lossy, kind, size, origin);
            }
        }
    }
}
