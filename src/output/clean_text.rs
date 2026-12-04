//! Human-readable cleanup preview. File names are sanitized (they may be hostile).

use std::collections::BTreeMap;

use crate::clean::plan::{CleanPlan, Reason};
use crate::output::terminal::{human_size, line, sanitize, Style};

const ROW_LIMIT: usize = 50;

pub fn render_preview(p: &CleanPlan, st: &Style) -> String {
    let mut o = String::new();
    line(
        &mut o,
        &format!(
            "{} {}",
            st.bold("TreeVault"),
            st.dim(&format!(
                "v{} · cleanup PREVIEW (nothing is deleted, moved or changed)",
                env!("CARGO_PKG_VERSION")
            ))
        ),
    );
    line(
        &mut o,
        &format!("{} {}", st.dim("repository"), sanitize(p.repository_root())),
    );
    line(&mut o, &format!("{} {}", st.dim("plan id   "), p.plan_id()));
    line(
        &mut o,
        &format!(
            "\n  {} file(s), {} could be removed by a protected cleanup:",
            p.totals().files,
            human_size(p.totals().bytes)
        ),
    );
    for f in p.files().iter().take(ROW_LIMIT) {
        line(
            &mut o,
            &format!(
                "    {}  {}",
                sanitize(&f.path),
                st.dim(&format!(
                    "{} · {} · {} · sha256 {}…",
                    f.category.label(),
                    f.origin.label(),
                    human_size(f.size),
                    &f.sha256[..12.min(f.sha256.len())]
                ))
            ),
        );
    }
    if p.files().len() > ROW_LIMIT {
        line(
            &mut o,
            &format!(
                "    {}",
                st.dim(&format!(
                    "… and {} more (use --json for the full list)",
                    p.files().len() - ROW_LIMIT
                ))
            ),
        );
    }

    if !p.excluded().is_empty() {
        let mut by_reason: BTreeMap<Reason, usize> = BTreeMap::new();
        for e in p.excluded() {
            *by_reason.entry(e.reason).or_default() += 1;
        }
        line(
            &mut o,
            &format!(
                "\n  {} entr(ies) would never be removed:",
                p.excluded().len()
            ),
        );
        for (r, n) in &by_reason {
            line(&mut o, &format!("    {n:>5}  {}", r.label()));
        }
        // Surface the individually interesting ones (not the long list of directories).
        for e in p
            .excluded()
            .iter()
            .filter(|e| e.reason != Reason::Directory)
            .take(ROW_LIMIT)
        {
            line(
                &mut o,
                &format!(
                    "    ! {}  {}",
                    sanitize(&e.path),
                    st.dim(&format!("{}: {}", e.reason.label(), sanitize(&e.detail)))
                ),
            );
        }
    }

    if !p.issues().is_empty() {
        line(
            &mut o,
            &format!(
                "\n  {}",
                st.red(&format!(
                    "Plan is INCOMPLETE ({} issue(s)):",
                    p.issues().len()
                ))
            ),
        );
        for i in p.issues().iter().take(ROW_LIMIT) {
            line(&mut o, &format!("    ! {}", sanitize(i)));
        }
    }

    let pf = p.platform();
    line(
        &mut o,
        &format!("\n  {}", st.bold("This version cannot delete anything.")),
    );
    line(
        &mut o,
        "    `clean` only plans and previews. A future protected cleanup would first create an",
    );
    line(
        &mut o,
        "    encrypted snapshot of exactly these files, verify it by decrypting every file, and",
    );
    line(
        &mut o,
        "    ask for confirmation. Use `treevault snapshot create` today to back files up.",
    );
    line(
        &mut o,
        &format!(
            "    {}",
            st.dim(&format!(
                "platform {}: strong file identity {}, hard-link detection {}",
                pf.os,
                if pf.strong_file_identity { "yes" } else { "NO" },
                if pf.hard_link_detection { "yes" } else { "NO" }
            ))
        ),
    );
    for b in &pf.blockers {
        line(&mut o, &format!("    {} {}", st.dim("blocker:"), st.dim(b)));
    }
    o
}
