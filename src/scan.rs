//! Orchestrates repository detection, worktree enumeration and scanning.
//! Everything here is read-only.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::context::{Interrupt, ScanContext};
use crate::discover::{self, Discovered};
use crate::error::Error;
use crate::git::{self, RawChange};
use crate::model::{
    Issue, Origin, ScanReport, Summary, TrackedChange, WorktreeInfo, WorktreeReport, SCHEMA_VERSION,
};
use crate::pathutil;

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOptions {
    /// Scan every worktree, not just the current one.
    pub all: bool,
    /// Allow scanning a home directory or filesystem root.
    pub allow_broad_root: bool,
}

fn same_dir(candidate: &Path, root: &Path, root_canon: Option<&Path>) -> bool {
    match (fs::canonicalize(candidate), root_canon) {
        (Ok(a), Some(b)) => a.as_path() == b,
        _ => candidate == root,
    }
}

/// Why scanning `path` is unusually broad, if it is.
pub fn broad_root_reason(path: &Path) -> Option<&'static str> {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if canon.parent().is_none() {
        return Some("it is a filesystem root");
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(home) = std::env::var_os(var) {
            if fs::canonicalize(&home).is_ok_and(|h| h == canon) {
                return Some("it is your home directory");
            }
        }
    }
    None
}

/// Repository root and all worktrees of the repository containing `cwd`.
pub fn list_worktrees(
    cwd: &Path,
    ctx: &ScanContext,
) -> Result<(PathBuf, Vec<WorktreeInfo>), Error> {
    let root = git::repo_root(cwd, ctx)?;
    let entries = git::list_worktrees(&root, ctx)?;
    let root_canon = fs::canonicalize(&root).ok();
    let infos = entries
        .into_iter()
        .enumerate()
        .map(|(idx, e)| WorktreeInfo {
            exists: !e.bare && e.path.is_dir(),
            current: !e.bare && same_dir(&e.path, &root, root_canon.as_deref()),
            main: idx == 0,
            path: e.path_display,
            path_lossy: e.path_lossy,
            branch: e.branch,
            head: e.head,
            detached: e.detached,
            bare: e.bare,
            locked: e.locked,
            prunable: e.prunable,
            fs_path: e.path,
        })
        .collect();
    Ok((root, infos))
}

fn to_tracked(raw: RawChange) -> TrackedChange {
    let (path, path_lossy) = pathutil::display(&raw.path);
    let staged = !raw.conflicted && raw.xy[0] != b'.';
    let unstaged = !raw.conflicted && raw.xy[1] != b'.';
    let state = if raw.conflicted {
        "conflicted"
    } else if staged && unstaged {
        "staged_and_modified"
    } else if staged {
        "staged"
    } else {
        "modified"
    };
    TrackedChange {
        path,
        path_lossy,
        original_path: raw.original_path.as_deref().map(|p| pathutil::display(p).0),
        xy: String::from_utf8_lossy(&raw.xy).into_owned(),
        state,
        staged,
        unstaged,
        conflicted: raw.conflicted,
    }
}

fn empty_report(info: WorktreeInfo) -> WorktreeReport {
    WorktreeReport {
        info,
        scanned: false,
        skipped_reason: None,
        tracked_changes: Vec::new(),
        findings: Vec::new(),
        issues: Vec::new(),
        notes: Vec::new(),
        summary: Summary::default(),
    }
}

/// Record a failed step; remember if it was an interruption.
fn record(report: &mut WorktreeReport, interrupt: &mut Option<Interrupt>, what: &str, err: &Error) {
    let message = if let Error::Interrupted(i) = err {
        *interrupt = Some(*i);
        format!(
            "{what}: scan interrupted, {}; results are partial",
            i.describe()
        )
    } else {
        format!("{what}: {err}")
    };
    report.issues.push(Issue {
        path: None,
        message,
    });
}

/// Git succeeded but reported problems (unreadable or over-long paths, ...):
/// those files may be missing from the list, so the scan is incomplete.
fn git_warning_issue(what: &str, warnings: Option<String>) -> Option<Issue> {
    warnings.map(|w| Issue {
        path: None,
        message: format!(
            "Git reported problems while listing {what}; some files may be missing: {w}"
        ),
    })
}

/// Number of distinct filter drivers behind `filter.<name>.<key>=` overrides.
fn filter_driver_count(overrides: &[String]) -> usize {
    overrides
        .iter()
        .filter_map(|o| {
            let key = o.strip_suffix('=')?.strip_prefix("filter.")?;
            key.rsplit_once('.').map(|(name, _)| name)
        })
        .collect::<HashSet<_>>()
        .len()
}

fn truncated_issue(what: &str) -> Issue {
    Issue {
        path: None,
        message: format!(
            "{what}: Git output exceeded the size limit and was cut off; results are partial"
        ),
    }
}

fn scan_worktree(info: WorktreeInfo, ctx: &ScanContext) -> (WorktreeReport, Option<Interrupt>) {
    let mut report = empty_report(info);
    let mut interrupt = None;
    if report.info.bare {
        report.skipped_reason = Some("bare repository entry has no working tree".into());
        return (report, None);
    }
    if !report.info.exists {
        report.skipped_reason = Some(if report.info.prunable {
            "worktree directory is missing (prunable)".into()
        } else {
            "worktree directory is missing".into()
        });
        return (report, None);
    }
    report.scanned = true;
    let root = report.info.fs_path.clone();
    let label = root.file_name().map_or_else(
        || "worktree".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );

    'work: {
        ctx.progress
            .set(&format!("scanning {label}: tracked changes…"));
        match git::filter_overrides(&root, ctx) {
            Ok(overrides) => match git::tracked_changes(&root, ctx, &overrides) {
                Ok((raw, truncated, warnings)) => {
                    report.tracked_changes = raw.into_iter().map(to_tracked).collect();
                    if truncated {
                        report.issues.push(truncated_issue("tracked changes"));
                    }
                    report
                        .issues
                        .extend(git_warning_issue("tracked changes", warnings));
                    // Only worth mentioning when there are changes that could be over-reported.
                    let drivers = filter_driver_count(&overrides);
                    if drivers > 0 && !report.tracked_changes.is_empty() {
                        report.notes.push(format!(
                            "{drivers} configured Git filter driver(s) were disabled so no repository-defined \
                             command runs; files using them (e.g. Git LFS) may be listed as modified"
                        ));
                    }
                }
                Err(e) => {
                    record(
                        &mut report,
                        &mut interrupt,
                        "could not list tracked changes",
                        &e,
                    );
                    if interrupt.is_some() {
                        break 'work;
                    }
                }
            },
            Err(e) => {
                record(
                    &mut report,
                    &mut interrupt,
                    "could not inspect Git filter configuration",
                    &e,
                );
                if interrupt.is_some() {
                    break 'work;
                }
            }
        }

        let mut found = Discovered::default();
        for (origin, what) in [
            (Origin::Untracked, "untracked files"),
            (Origin::Ignored, "ignored files"),
        ] {
            if found.stopped() {
                break;
            }
            ctx.progress
                .set(&format!("scanning {label}: listing {what}…"));
            let listing = match origin {
                Origin::Untracked => git::untracked_paths(&root, ctx),
                Origin::Ignored => git::ignored_paths(&root, ctx),
            };
            match listing {
                Ok((raw, truncated, warnings)) => {
                    if truncated {
                        report.issues.push(truncated_issue(what));
                    }
                    report.issues.extend(git_warning_issue(what, warnings));
                    ctx.progress.set(&format!(
                        "scanning {label}: classifying {} {what}…",
                        raw.len()
                    ));
                    discover::discover(&root, origin, &raw, &mut found, ctx);
                }
                Err(e) => {
                    record(
                        &mut report,
                        &mut interrupt,
                        &format!("could not list {what}"),
                        &e,
                    );
                    if interrupt.is_some() {
                        break;
                    }
                }
            }
        }
        if let Some(i) = found.interrupted {
            interrupt = Some(i);
            found.issues.push(Issue {
                path: None,
                message: format!("scan interrupted, {}; results are partial", i.describe()),
            });
        }
        report.findings = found.findings;
        report.issues.extend(found.issues);
    }

    report
        .findings
        .sort_by(|a, b| (Reverse(a.importance), &a.path).cmp(&(Reverse(b.importance), &b.path)));
    report.tracked_changes.sort_by(|a, b| a.path.cmp(&b.path));
    report.summary = Summary::of(&report.tracked_changes, &report.findings);
    (report, interrupt)
}

/// Scan the current worktree, or every worktree with `opts.all`.
pub fn scan(cwd: &Path, opts: &ScanOptions, ctx: &ScanContext) -> Result<ScanReport, Error> {
    let (root, infos) = list_worktrees(cwd, ctx)?;
    let (root_display, _) = pathutil::display(root.to_string_lossy().as_bytes());
    let selected: Vec<WorktreeInfo> = if opts.all {
        infos
    } else {
        infos.into_iter().filter(|i| i.current).collect()
    };
    if selected.is_empty() {
        return Err(Error::Internal(
            "the current directory is not listed by `git worktree list`".into(),
        ));
    }

    // Refuse unusually broad roots unless explicitly allowed.
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let candidates = std::iter::once(root.clone()).chain(
        selected
            .iter()
            .filter(|w| !w.bare && w.exists)
            .map(|w| w.fs_path.clone()),
    );
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        if let Some(reason) = broad_root_reason(&path) {
            let shown = pathutil::display(path.to_string_lossy().as_bytes()).0;
            if !opts.allow_broad_root {
                return Err(Error::BroadRoot {
                    path: crate::output::terminal::sanitize(&shown),
                    reason,
                });
            }
            warnings.push(format!(
                "scanning {shown} because --allow-broad-root was given ({reason}); results may be large and slow"
            ));
        }
    }

    let mut interrupted = None;
    let mut worktrees = Vec::with_capacity(selected.len());
    for info in selected {
        if interrupted.is_some() {
            let mut r = empty_report(info);
            r.skipped_reason = Some("scan interrupted before this worktree was reached".into());
            worktrees.push(r);
            continue;
        }
        let (report, int) = scan_worktree(info, ctx);
        interrupted = int;
        worktrees.push(report);
    }
    ctx.progress.clear();

    let mut summary = Summary::default();
    for w in &worktrees {
        summary.add(&w.summary);
    }
    Ok(ScanReport {
        schema_version: SCHEMA_VERSION,
        treevault_version: env!("CARGO_PKG_VERSION"),
        repository_root: root_display,
        scope: if opts.all { "all" } else { "current" },
        complete: interrupted.is_none() && worktrees.iter().all(|w| w.issues.is_empty()),
        interrupted,
        warnings,
        worktrees,
        summary,
    })
}
