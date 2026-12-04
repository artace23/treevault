//! Human-readable output for vault and snapshot commands.

use serde::Serialize;

use crate::model::Importance;
use crate::output::terminal::{human_size, line, sanitize, Style};
use crate::vault::restore::{RestoreReport, Status};
use crate::vault::snapshot::{
    CreateReport, ListReport, Manifest, PlanReport, SkippedItem, VerifyReport,
};

/// How many file rows to show before summarizing (JSON always has everything).
const ROW_LIMIT: usize = 50;

#[derive(Debug, Clone, Serialize)]
pub struct VaultInitReport {
    pub vault: String,
    pub format: u32,
    pub created: String,
    /// The public key snapshots are encrypted to (safe to share).
    pub recipient: String,
}

fn header(o: &mut String, st: &Style, what: &str) {
    line(
        o,
        &format!(
            "{} {}",
            st.bold("TreeVault"),
            st.dim(&format!("v{} · {what}", env!("CARGO_PKG_VERSION")))
        ),
    );
}

fn importance_label(i: Importance, st: &Style) -> String {
    match i {
        Importance::High => st.red("HIGH  "),
        Importance::Medium => st.yellow("MEDIUM"),
        Importance::Low => st.dim("LOW   "),
    }
}

fn skipped_block(o: &mut String, skipped: &[SkippedItem], st: &Style) {
    if skipped.is_empty() {
        return;
    }
    line(
        o,
        &format!(
            "\n  {}",
            st.red(&format!("NOT stored ({}):", skipped.len()))
        ),
    );
    for s in skipped.iter().take(ROW_LIMIT) {
        line(
            o,
            &format!(
                "    ! {}  {}",
                sanitize(&s.path),
                st.dim(&sanitize(&s.reason))
            ),
        );
    }
    if skipped.len() > ROW_LIMIT {
        line(
            o,
            &format!(
                "    {}",
                st.dim(&format!(
                    "… and {} more (use --json for the full list)",
                    skipped.len() - ROW_LIMIT
                ))
            ),
        );
    }
}

fn issues_block(o: &mut String, issues: &[String], st: &Style) {
    if issues.is_empty() {
        return;
    }
    line(o, &format!("\n  {}", st.red("Problems:")));
    for i in issues.iter().take(ROW_LIMIT) {
        line(o, &format!("    ! {}", sanitize(i)));
    }
    if issues.len() > ROW_LIMIT {
        line(
            o,
            &format!(
                "    {}",
                st.dim(&format!("… and {} more", issues.len() - ROW_LIMIT))
            ),
        );
    }
}

pub fn render_vault_init(r: &VaultInitReport, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "vault created");
    line(
        &mut o,
        &format!("{} {}", st.dim("vault     "), sanitize(&r.vault)),
    );
    let short: String = r.recipient.chars().take(28).collect();
    line(&mut o, &format!("{} {short}…", st.dim("public key ")));
    line(&mut o, "");
    line(&mut o, "  Next: treevault snapshot create");
    line(&mut o, "");
    line(&mut o, &st.bold("Read this:"));
    line(&mut o, "  - Your passphrase is the ONLY way to unlock snapshots. If you lose it, they cannot be recovered.");
    line(
        &mut o,
        "  - Creating snapshots needs no passphrase; show, verify --deep and restore do.",
    );
    line(&mut o, "  - This vault is on this disk. It protects against destructive cleanup, NOT disk failure.");
    line(
        &mut o,
        "    Copy the whole vault folder (including identity.age) somewhere else if it matters.",
    );
    o
}

pub fn render_plan(r: &PlanReport, st: &Style) -> String {
    let mut o = String::new();
    header(
        &mut o,
        st,
        "snapshot plan (dry run: nothing read, nothing written)",
    );
    line(
        &mut o,
        &format!("{} {}", st.dim("repository"), sanitize(&r.repository_root)),
    );
    line(
        &mut o,
        &format!(
            "\n  Would store {} file(s), {} total, from {} worktree(s):",
            r.would_store.len(),
            human_size(r.plaintext_bytes),
            r.worktrees
        ),
    );
    for f in r.would_store.iter().take(ROW_LIMIT) {
        let size = f.size_bytes.map(human_size).unwrap_or_default();
        line(
            &mut o,
            &format!(
                "    {}  {}  {}",
                importance_label(f.importance, st),
                sanitize(&f.path),
                st.dim(&format!(
                    "{} · {} · {size}",
                    f.category.label(),
                    f.origin.label()
                ))
            ),
        );
    }
    if r.would_store.len() > ROW_LIMIT {
        line(
            &mut o,
            &format!(
                "    {}",
                st.dim(&format!(
                    "… and {} more (use --json for the full list)",
                    r.would_store.len() - ROW_LIMIT
                ))
            ),
        );
    }
    skipped_block(&mut o, &r.skipped, st);
    if !r.scan_complete {
        line(
            &mut o,
            &st.red(
                "\nWARNING: the scan was incomplete; a real snapshot would be marked INCOMPLETE.",
            ),
        );
    }
    line(
        &mut o,
        &st.dim(
            "\nNot selected: generated directories and anything rated below the minimum importance. \
             Tracked changes are not stored (commit them with Git).",
        ),
    );
    o
}

pub fn render_create(r: &CreateReport, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "snapshot created");
    line(
        &mut o,
        &format!("{} {}", st.dim("snapshot  "), st.bold(&r.id)),
    );
    line(
        &mut o,
        &format!("{} {}", st.dim("vault     "), sanitize(&r.vault)),
    );
    line(
        &mut o,
        &format!("{} {}", st.dim("repository"), sanitize(&r.repository_root)),
    );
    line(
        &mut o,
        &format!(
            "\n  Stored {} file(s) from {} worktree(s): {} → {} encrypted",
            r.files_stored,
            r.worktrees,
            human_size(r.plaintext_bytes),
            human_size(r.stored_bytes)
        ),
    );
    line(
        &mut o,
        "  Integrity check passed: every written object was re-read and its SHA-256 matched the index.",
    );
    skipped_block(&mut o, &r.skipped, st);
    issues_block(&mut o, &r.issues, st);
    line(&mut o, "");
    if r.complete {
        line(&mut o, &st.bold("SNAPSHOT COMPLETE"));
    } else {
        line(
            &mut o,
            &st.red(
                "SNAPSHOT INCOMPLETE: items listed above are NOT protected by it (exit code 3).",
            ),
        );
    }
    line(
        &mut o,
        &st.dim(
            "Encrypted with age; the passphrase is needed only to read it back. The vault is local: it \
             protects against cleanup, not disk failure.",
        ),
    );
    o
}

pub fn render_list(r: &ListReport, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "snapshots");
    line(
        &mut o,
        &format!("{} {}\n", st.dim("vault"), sanitize(&r.vault)),
    );
    if r.snapshots.is_empty() {
        line(
            &mut o,
            "  No snapshots yet. Create one with: treevault snapshot create",
        );
    }
    for s in &r.snapshots {
        match (&s.problem, s.complete) {
            (Some(p), _) => line(
                &mut o,
                &format!(
                    "  {}  {}",
                    sanitize(&s.id),
                    st.red(&format!("PROBLEM: {}", sanitize(p)))
                ),
            ),
            (None, complete) => {
                let status = if complete == Some(true) {
                    "complete".to_string()
                } else {
                    st.red("INCOMPLETE")
                };
                line(
                    &mut o,
                    &format!(
                        "  {}  {}  {:>4} file(s)  {:>9}  {status}",
                        sanitize(&s.id),
                        s.created.as_deref().unwrap_or("?"),
                        s.files.unwrap_or(0),
                        s.stored_bytes.map(human_size).unwrap_or_default(),
                    ),
                );
            }
        }
    }
    if !r.leftovers.is_empty() {
        line(
            &mut o,
            &st.yellow(&format!(
                "\n  {} leftover temporary folder(s) from interrupted runs: {} (never listed as snapshots; safe to delete manually)",
                r.leftovers.len(),
                r.leftovers.iter().map(|l| sanitize(l)).collect::<Vec<_>>().join(", ")
            )),
        );
    }
    line(
        &mut o,
        &st.dim("\nFile names are not shown here (they are encrypted). Use `snapshot show <id>` with the passphrase."),
    );
    o
}

pub fn render_show(m: &Manifest, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "snapshot contents");
    line(
        &mut o,
        &format!("{} {}", st.dim("snapshot  "), st.bold(&m.id)),
    );
    line(&mut o, &format!("{} {}", st.dim("created   "), m.created));
    line(
        &mut o,
        &format!("{} {}", st.dim("repository"), sanitize(&m.repository_root)),
    );
    for (i, w) in m.worktrees.iter().enumerate() {
        let head = if w.detached {
            "detached".to_string()
        } else {
            w.branch.clone().unwrap_or_else(|| "?".into())
        };
        line(
            &mut o,
            &format!(
                "  worktree {i}: {} [{}]",
                sanitize(&w.path),
                sanitize(&head)
            ),
        );
    }
    line(&mut o, &format!("\n  {} file(s):", m.entries.len()));
    for e in m.entries.iter().take(ROW_LIMIT * 4) {
        line(
            &mut o,
            &format!(
                "    {}  {}  {}",
                importance_label(e.importance, st),
                sanitize(&e.path),
                st.dim(&format!(
                    "{} · {} · wt {}",
                    e.category.label(),
                    human_size(e.size),
                    e.worktree
                ))
            ),
        );
    }
    if m.entries.len() > ROW_LIMIT * 4 {
        line(
            &mut o,
            &format!(
                "    … and {} more (use --json)",
                m.entries.len() - ROW_LIMIT * 4
            ),
        );
    }
    skipped_block(&mut o, &m.skipped, st);
    issues_block(&mut o, &m.issues, st);
    line(&mut o, "");
    line(
        &mut o,
        &st.dim("This snapshot is not signed: it proves nothing about who created it."),
    );
    line(
        &mut o,
        &if m.complete {
            st.bold("SNAPSHOT COMPLETE")
        } else {
            st.red("SNAPSHOT INCOMPLETE")
        },
    );
    o
}

pub fn render_verify(reports: &[VerifyReport], st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "snapshot verification");
    for r in reports {
        line(&mut o, "");
        let status = if r.ok {
            st.bold("OK")
        } else {
            st.red("FAILED")
        };
        line(
            &mut o,
            &format!(
                "  {}  {status}  {}",
                sanitize(&r.id),
                st.dim(&format!(
                    "{} object(s) hash-checked{}",
                    r.objects_checked,
                    if r.deep {
                        format!(", {} file(s) decrypted and compared", r.files_checked)
                    } else {
                        String::new()
                    }
                ))
            ),
        );
        for p in &r.problems {
            line(&mut o, &format!("    ! {}", sanitize(p)));
        }
        if r.snapshot_complete == Some(false) {
            line(
                &mut o,
                &st.yellow("    note: this snapshot was created INCOMPLETE (see `snapshot show`)"),
            );
        }
    }
    line(&mut o, "");
    if reports.iter().any(|r| !r.deep && r.ok) {
        line(
            &mut o,
            &st.dim(
                "Shallow check: stored files match their recorded SHA-256. Add --deep (needs the passphrase) \
                 to decrypt and compare every file.",
            ),
        );
    }
    line(
        &mut o,
        &st.dim(
            "Integrity only: snapshots are not signed, so this does not prove who created them. Anyone with write access to the vault could have added or altered one.",
        ),
    );
    o
}

pub fn render_restore(r: &RestoreReport, st: &Style) -> String {
    let mut o = String::new();
    header(
        &mut o,
        st,
        if r.dry_run {
            "restore preview (integrity-checked; nothing written)"
        } else {
            "restore"
        },
    );
    line(
        &mut o,
        &format!(
            "{} {}",
            st.dim("snapshot   "),
            st.bold(&sanitize(&r.snapshot))
        ),
    );
    line(
        &mut o,
        &format!("{} {}", st.dim("destination"), sanitize(&r.destination)),
    );
    if !r.snapshot_complete {
        line(
            &mut o,
            &st.yellow("note: this snapshot was created INCOMPLETE; some files were never stored (see `snapshot show`)"),
        );
    }
    line(&mut o, "");
    for f in r.files.iter().take(ROW_LIMIT * 4) {
        let (label, color): (&str, fn(&Style, &str) -> String) = match f.status {
            Status::Restored => ("restored", Style::bold),
            Status::Identical => ("identical", Style::dim),
            Status::WouldRestore => ("would restore", Style::bold),
            Status::Conflict => ("CONFLICT", Style::red),
            Status::Blocked => ("BLOCKED", Style::red),
            Status::Corrupt => ("CORRUPT", Style::red),
            Status::Failed => ("FAILED", Style::red),
            Status::NotAttempted => ("not attempted", Style::yellow),
        };
        let detail = f
            .detail
            .as_deref()
            .map(|d| format!("  {}", st.dim(&sanitize(d))))
            .unwrap_or_default();
        let padded = format!("{label:<15}");
        line(
            &mut o,
            &format!("  {}  {}{detail}", color(st, &padded), sanitize(&f.path)),
        );
    }
    if r.files.len() > ROW_LIMIT * 4 {
        line(
            &mut o,
            &format!(
                "  ... and {} more (use --json)",
                r.files.len() - ROW_LIMIT * 4
            ),
        );
    }
    line(&mut o, "");
    let verb = if r.dry_run {
        "would restore"
    } else {
        "restored"
    };
    line(
        &mut o,
        &format!(
            "{} {} {verb} · {} identical · {} conflict(s) · {} blocked · {} corrupt · {} failed",
            st.bold("Summary"),
            r.restored,
            r.identical,
            r.conflicts,
            r.blocked,
            r.corrupt,
            r.failed
        ),
    );
    if r.conflicts > 0 {
        line(
            &mut o,
            &st.yellow(&format!(
                "{} existing file(s) differ from the snapshot and were NOT touched (existing files are never replaced). To compare, restore into a separate directory with --to.",
                r.conflicts
            )),
        );
    }
    if r.corrupt > 0 {
        line(
            &mut o,
            &st.red("Some stored data failed its integrity check (damaged or tampered) and was NOT written (exit code 4)."),
        );
    }
    if let Some(i) = r.interrupted {
        line(
            &mut o,
            &st.red(&format!(
                "INTERRUPTED: {}. Remaining files were not attempted.",
                i.describe()
            )),
        );
    }
    if !r.dry_run {
        if r.ok {
            line(&mut o, &st.bold("RESTORE COMPLETE"));
        } else {
            line(
                &mut o,
                &st.red("RESTORE INCOMPLETE: see the files marked above (exit code 3)."),
            );
        }
    }
    line(
        &mut o,
        &st.dim("Permissions and timestamps are not restored. Every file was hash-checked against the snapshot before being placed. Snapshots are not signed: that proves the data matches the snapshot, not who made it."),
    );
    o
}
