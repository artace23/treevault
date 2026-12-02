//! Scan-wide cancellation, deadline, resource limits and progress reporting.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

/// Default wall-clock limit for one `scan` invocation (`--timeout 0` disables it).
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// Maximum bytes accepted from a single Git command (~64 MiB).
pub const MAX_GIT_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum untracked/ignored entries classified per worktree.
pub const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Interrupt {
    /// The user pressed Ctrl+C.
    Cancelled,
    /// The `--timeout` limit was reached.
    TimedOut,
}

impl Interrupt {
    pub fn describe(self) -> &'static str {
        match self {
            Interrupt::Cancelled => "cancelled by user (Ctrl+C)",
            Interrupt::TimedOut => "time limit reached (change it with --timeout)",
        }
    }
}

/// True on Windows when no sign of an ANSI-capable terminal is present.
pub fn windows_without_vt_hint() -> bool {
    let has = |k: &str| std::env::var_os(k).is_some();
    cfg!(windows) && !has("WT_SESSION") && !has("TERM") && !has("ANSICON")
}

/// Single-line status on stderr, only for interactive terminals.
pub struct Progress {
    enabled: bool,
}

impl Progress {
    pub fn disabled() -> Progress {
        Progress { enabled: false }
    }

    pub fn detect() -> Progress {
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        Progress {
            enabled: std::io::stderr().is_terminal() && !dumb && !windows_without_vt_hint(),
        }
    }

    pub fn set(&self, msg: &str) {
        if self.enabled {
            let text: String = crate::output::terminal::sanitize(msg)
                .chars()
                .take(72)
                .collect();
            let _ = write!(std::io::stderr(), "\r\x1b[2K{text}");
        }
    }

    pub fn clear(&self) {
        if self.enabled {
            let _ = write!(std::io::stderr(), "\r\x1b[2K");
        }
    }
}

pub struct ScanContext {
    pub cancel: Arc<AtomicBool>,
    pub deadline: Option<Instant>,
    pub max_git_output: usize,
    pub max_entries: usize,
    pub progress: Progress,
}

impl ScanContext {
    pub fn new(timeout: Option<Duration>) -> ScanContext {
        ScanContext {
            cancel: Arc::new(AtomicBool::new(false)),
            deadline: timeout.map(|t| Instant::now() + t),
            max_git_output: MAX_GIT_OUTPUT_BYTES,
            max_entries: MAX_ENTRIES,
            progress: Progress::disabled(),
        }
    }

    pub fn interrupted(&self) -> Option<Interrupt> {
        if self.cancel.load(Ordering::SeqCst) {
            Some(Interrupt::Cancelled)
        } else if self.deadline.is_some_and(|d| Instant::now() >= d) {
            Some(Interrupt::TimedOut)
        } else {
            None
        }
    }
}

impl Default for ScanContext {
    fn default() -> Self {
        ScanContext::new(None)
    }
}
