use std::io::{ErrorKind, Write};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::context::{Interrupt, Progress, ScanContext};
use crate::error::Error;
use crate::model::{WorktreesReport, SCHEMA_VERSION};
use crate::output::{json, terminal};
use crate::pathutil;
use crate::scan::{self, ScanOptions};

fn cwd() -> Result<std::path::PathBuf, Error> {
    std::env::current_dir().map_err(|e| Error::Io {
        context: "cannot determine the current directory".to_string(),
        source: e,
    })
}

fn write_stdout(text: &str) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() != ErrorKind::BrokenPipe {
            eprintln!("error: failed to write output: {e}");
        }
    }
}

/// Exit codes: 0 complete, 3 incomplete, 130 cancelled with Ctrl+C.
pub fn scan(
    all: bool,
    json_mode: bool,
    allow_broad_root: bool,
    timeout_secs: u64,
) -> Result<i32, Error> {
    let timeout = (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs));
    let mut ctx = ScanContext::new(timeout);
    ctx.progress = Progress::detect();

    // First Ctrl+C asks the scan to stop and report partial results; a second
    // one exits immediately.
    let flag = ctx.cancel.clone();
    if ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    })
    .is_err()
    {
        eprintln!(
            "warning: could not install the Ctrl+C handler; Ctrl+C will exit without a report"
        );
    }

    let opts = ScanOptions {
        all,
        allow_broad_root,
    };
    let result = scan::scan(&cwd()?, &opts, &ctx);
    ctx.progress.clear();
    let report = result?;
    let text = if json_mode {
        json::render(&report)?
    } else {
        terminal::render_scan(&report, &terminal::Style::detect())
    };
    write_stdout(&text);
    Ok(match report.interrupted {
        Some(Interrupt::Cancelled) => 130,
        _ if !report.complete => 3,
        _ => 0,
    })
}

pub fn worktrees(json_mode: bool) -> Result<i32, Error> {
    let ctx = ScanContext::new(Some(Duration::from_secs(60)));
    let (root, worktrees) = scan::list_worktrees(&cwd()?, &ctx)?;
    let report = WorktreesReport {
        schema_version: SCHEMA_VERSION,
        treevault_version: env!("CARGO_PKG_VERSION"),
        repository_root: pathutil::display(root.to_string_lossy().as_bytes()).0,
        worktrees,
    };
    let text = if json_mode {
        json::render(&report)?
    } else {
        terminal::render_worktrees(&report, &terminal::Style::detect())
    };
    write_stdout(&text);
    Ok(0)
}
