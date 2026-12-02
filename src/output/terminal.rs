//! Human-readable output. Respects NO_COLOR and non-interactive stdout.

use std::ffi::OsStr;
use std::io::IsTerminal;

use crate::context::windows_without_vt_hint;
use crate::model::{
    Category, EntryKind, Finding, Importance, ScanReport, WorktreeInfo, WorktreeReport,
    WorktreesReport,
};

/// Max low-importance findings listed per worktree (all appear in `--json`).
const LOW_DISPLAY_LIMIT: usize = 20;

pub fn color_enabled(
    is_tty: bool,
    no_color: Option<&OsStr>,
    term: Option<&OsStr>,
    windows_without_vt_hint: bool,
) -> bool {
    if !is_tty {
        return false;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if term.is_some_and(|t| t == "dumb") {
        return false;
    }
    !windows_without_vt_hint
}

pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn detect() -> Style {
        let env = |k: &str| std::env::var_os(k);
        Style {
            color: color_enabled(
                std::io::stdout().is_terminal(),
                env("NO_COLOR").as_deref(),
                env("TERM").as_deref(),
                windows_without_vt_hint(),
            ),
        }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub(crate) fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub(crate) fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    pub(crate) fn red(&self, s: &str) -> String {
        self.paint("1;31", s)
    }
    pub(crate) fn yellow(&self, s: &str) -> String {
        self.paint("33", s)
    }
    pub(crate) fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }
}

/// Escape control characters (including newlines) so a hostile file name
/// cannot inject terminal escape sequences or fake output lines.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Like [`sanitize`] but keeps line breaks and tabs (for multi-line messages).
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub(crate) fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

fn short_head(head: &Option<String>) -> String {
    head.as_deref()
        .map(|h| h.chars().take(7).collect())
        .unwrap_or_default()
}

fn describe_head(i: &WorktreeInfo) -> String {
    if i.bare {
        return "bare".to_string();
    }
    let head = short_head(&i.head);
    match (&i.branch, i.detached) {
        (Some(b), _) if head.is_empty() => format!("branch {} (no commits yet)", sanitize(b)),
        (Some(b), _) => format!("branch {} @ {head}", sanitize(b)),
        (None, true) => format!("detached HEAD @ {head}"),
        (None, false) => "unknown HEAD".to_string(),
    }
}

fn tags(i: &WorktreeInfo) -> String {
    let mut t = Vec::new();
    if i.current {
        t.push("current");
    }
    if i.main {
        t.push("main");
    }
    if i.locked {
        t.push("locked");
    }
    if i.prunable {
        t.push("prunable");
    }
    if !i.exists && !i.bare {
        t.push("missing");
    }
    t.join(", ")
}

pub fn render_worktrees(report: &WorktreesReport, st: &Style) -> String {
    let mut o = String::new();
    line(
        &mut o,
        &format!(
            "{} {}",
            st.bold("TreeVault"),
            st.dim(&format!("v{} · worktrees", report.treevault_version))
        ),
    );
    line(
        &mut o,
        &format!(
            "{} {}\n",
            st.dim("repository"),
            sanitize(&report.repository_root)
        ),
    );
    for w in &report.worktrees {
        let marker = if w.current { st.cyan("*") } else { " ".into() };
        line(
            &mut o,
            &format!(
                "{marker} {}  {}",
                st.bold(&sanitize(&w.path)),
                st.dim(&format!("[{}]", describe_head(w)))
            ),
        );
        let t = tags(w);
        if !t.is_empty() {
            line(&mut o, &format!("    {}", st.dim(&t)));
        }
    }
    o
}

fn render_finding(o: &mut String, f: &Finding, st: &Style) {
    let label = match f.importance {
        Importance::High => st.red("HIGH  "),
        Importance::Medium => st.yellow("MEDIUM"),
        Importance::Low => st.dim("LOW   "),
    };
    let mut path = sanitize(&f.path);
    if f.kind == EntryKind::Directory {
        path.push('/');
    }
    if f.path_lossy {
        path.push_str(" (non-UTF-8 name)");
    }
    let mut meta = format!("{} · {}", f.category.label(), f.origin.label());
    if let Some(size) = f.size_bytes {
        meta.push_str(&format!(" · {}", human_size(size)));
    }
    line(o, &format!("    {label}  {path}  {}", st.dim(&meta)));
}

fn render_worktree(o: &mut String, w: &WorktreeReport, st: &Style) {
    let i = &w.info;
    line(o, "");
    let t = tags(i);
    let tag = if t.is_empty() {
        String::new()
    } else {
        format!(" {}", st.dim(&format!("[{t}]")))
    };
    line(
        o,
        &format!("{} {}{tag}", st.bold("worktree"), sanitize(&i.path)),
    );
    line(o, &format!("  {}", st.dim(&describe_head(i))));

    if let Some(reason) = &w.skipped_reason {
        line(o, &format!("  skipped: {reason}"));
        return;
    }
    for n in &w.notes {
        line(
            o,
            &format!("  {}", st.dim(&format!("note: {}", sanitize(n)))),
        );
    }

    if !w.tracked_changes.is_empty() {
        line(
            o,
            &format!(
                "\n  {} {}",
                st.bold("Tracked changes"),
                st.dim(&format!(
                    "({}) — safe in Git only once committed",
                    w.tracked_changes.len()
                ))
            ),
        );
        for c in &w.tracked_changes {
            let state = c.state.replace('_', " + ");
            line(o, &format!("    {state:<20} {}", sanitize(&c.path)));
        }
    }

    let (generated, at_risk): (Vec<&Finding>, Vec<&Finding>) = w
        .findings
        .iter()
        .partition(|f| f.category == Category::Generated);

    if at_risk.is_empty() && generated.is_empty() && w.issues.is_empty() {
        line(
            o,
            "\n  Nothing at risk: no untracked or ignored files found.",
        );
    }
    if !at_risk.is_empty() {
        line(
            o,
            &format!(
                "\n  {} {}",
                st.bold("Untracked & ignored files"),
                st.dim(&format!("({}) — not in Git history", at_risk.len()))
            ),
        );
        let mut low_shown = 0usize;
        let mut low_hidden = 0usize;
        for f in &at_risk {
            if f.importance == Importance::Low {
                if low_shown >= LOW_DISPLAY_LIMIT {
                    low_hidden += 1;
                    continue;
                }
                low_shown += 1;
            }
            render_finding(o, f, st);
        }
        if low_hidden > 0 {
            line(
                o,
                &format!(
                    "    {}",
                    st.dim(&format!(
                        "… and {low_hidden} more LOW entries (use --json for the full list)"
                    ))
                ),
            );
        }
    }
    if !generated.is_empty() {
        line(
            o,
            &format!(
                "\n  {} {}",
                st.bold("Generated directories"),
                st.dim("— usually reproducible, but not guaranteed safe to delete")
            ),
        );
        for f in &generated {
            render_finding(o, f, st);
        }
    }

    if !w.issues.is_empty() {
        line(
            o,
            &format!(
                "\n  {}",
                st.red("Incomplete scan — these results may be missing files:")
            ),
        );
        for issue in &w.issues {
            let at = issue
                .path
                .as_deref()
                .map(|p| format!("{}: ", sanitize(p)))
                .unwrap_or_default();
            line(o, &format!("    ! {at}{}", sanitize(&issue.message)));
        }
    }
}

pub fn render_scan(report: &ScanReport, st: &Style) -> String {
    let mut o = String::new();
    line(
        &mut o,
        &format!(
            "{} {}",
            st.bold("TreeVault"),
            st.dim(&format!(
                "v{} · read-only scan ({})",
                report.treevault_version,
                if report.scope == "all" {
                    "all worktrees"
                } else {
                    "current worktree"
                }
            ))
        ),
    );
    line(
        &mut o,
        &format!(
            "{} {}",
            st.dim("repository"),
            sanitize(&report.repository_root)
        ),
    );
    for w in &report.warnings {
        line(&mut o, &st.yellow(&format!("warning: {}", sanitize(w))));
    }
    for w in &report.worktrees {
        render_worktree(&mut o, w, st);
    }

    let s = &report.summary;
    line(&mut o, "");
    line(
        &mut o,
        &format!(
            "{} {} high · {} medium · {} low · {} tracked change(s) · {} worktree(s)",
            st.bold("Summary"),
            s.high,
            s.medium,
            s.low,
            s.tracked_changes,
            report.worktrees.len()
        ),
    );
    if let Some(i) = report.interrupted {
        line(
            &mut o,
            &st.red(&format!(
                "SCAN INTERRUPTED: {}. Results are PARTIAL (exit code {}).",
                i.describe(),
                if i == crate::context::Interrupt::Cancelled {
                    130
                } else {
                    3
                }
            )),
        );
    } else if !report.complete {
        line(
            &mut o,
            &st.red("WARNING: scan incomplete; results may be missing files (exit code 3)."),
        );
    }
    line(
        &mut o,
        &st.dim(
            "HIGH: secrets, keys, databases, untracked source, plans · MEDIUM: local config, docs, \
             agent files, ignored source · LOW: everything else",
        ),
    );
    line(
        &mut o,
        &st.dim(
            "Ratings are heuristic (names and locations only); file contents are never read. \
             Nothing was modified.",
        ),
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_rules() {
        let none = None;
        assert!(color_enabled(true, none, none, false));
        assert!(!color_enabled(false, none, none, false));
        assert!(!color_enabled(true, Some(OsStr::new("1")), none, false));
        assert!(color_enabled(true, Some(OsStr::new("")), none, false));
        assert!(!color_enabled(true, none, Some(OsStr::new("dumb")), false));
        assert!(!color_enabled(true, none, none, true));
    }

    #[test]
    fn sanitizes_control_chars() {
        assert!(!sanitize("a\x1b[31mb\n").contains('\x1b'));
        assert!(!sanitize("a\nb").contains('\n'));
        assert_eq!(sanitize("plain é"), "plain é");
        let t = sanitize_text("l1\n\x1b[2Jl2");
        assert!(t.contains('\n') && !t.contains('\x1b'));
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.0 KB");
    }
}
