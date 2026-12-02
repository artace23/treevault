use std::fmt;
use std::io;

use crate::context::Interrupt;

#[derive(Debug)]
pub enum Error {
    /// The `git` executable could not be started.
    GitNotFound,
    NotARepository,
    NotInWorkTree,
    /// The repository root is a home directory or filesystem root.
    BroadRoot {
        path: String,
        reason: &'static str,
    },
    /// The scan was stopped by Ctrl+C or the time limit.
    Interrupted(Interrupt),
    Git {
        command: String,
        status: Option<i32>,
        stderr: String,
    },
    Io {
        context: String,
        source: io::Error,
    },
    /// A vault, key, passphrase or snapshot problem (message is user-facing).
    Vault(String),
    /// Stored data failed an integrity check; nothing was restored from it.
    Integrity(String),
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::GitNotFound => write!(
                f,
                "Git was not found. Install Git (https://git-scm.com) and make sure \
                 `git` can be run from this terminal."
            ),
            Error::NotARepository => write!(
                f,
                "not a Git repository (or any parent directory). \
                 Run treevault inside a Git working tree."
            ),
            Error::NotInWorkTree => write!(
                f,
                "this location is not inside a Git working tree (bare repository or \
                 .git directory?). Run treevault from a checked-out worktree."
            ),
            Error::BroadRoot { path, reason } => write!(
                f,
                "refusing to scan {path}: {reason}.\n\
                 Scanning a repository this broad can take a very long time and list unrelated files.\n\
                 Run treevault inside a smaller project, or pass --allow-broad-root to scan anyway \
                 (--timeout limits how long it may take)."
            ),
            Error::Interrupted(i) => write!(f, "scan interrupted: {}", i.describe()),
            Error::Git {
                command,
                status,
                stderr,
            } => {
                let code = status.map_or_else(|| "signal".to_string(), |c| c.to_string());
                write!(f, "`git {command}` failed (exit {code}): {stderr}")
            }
            Error::Io { context, source } => write!(f, "{context}: {source}"),
            Error::Vault(msg) => write!(f, "{msg}"),
            Error::Integrity(msg) => write!(f, "integrity check failed: {msg}"),
            Error::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
