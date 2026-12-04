//! Read-only, supervised Git CLI integration.
//!
//! Safety decisions:
//! - `--no-optional-locks` / `GIT_OPTIONAL_LOCKS=0`: never refresh or write the index.
//! - `core.fsmonitor=false`: never run the fsmonitor hook.
//! - Only `rev-parse`, `config` (read), `worktree list`, `status` and `ls-files` are ever run.
//! - `git status` compares file contents and would run repository-configured
//!   clean/smudge/process filter commands, so every configured filter driver is
//!   blanked with `-c` for that call (see [`filter_overrides`]).
//! - Submodules are not descended into (`--ignore-submodules=dirty`).
//! - Every subprocess is supervised: it is killed on Ctrl+C or timeout, and its
//!   output is capped so a huge repository cannot exhaust memory.
//! - NUL-delimited output is used wherever Git offers it.
//!
//! Residual trust: like any Git command, TreeVault trusts the repository's own
//! `.git` directory. Git's `safe.directory` protection (repositories owned by
//! other users are refused) is left intact.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::context::ScanContext;
use crate::error::Error;
use crate::pathutil;

const MAX_STDERR_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Result of a supervised Git command.
#[derive(Debug)]
pub struct Output {
    pub stdout: Vec<u8>,
    /// True when output exceeded the cap and the command was stopped early.
    pub truncated: bool,
    /// Problems Git reported on stderr while still succeeding (for example
    /// unreadable directories or over-long paths). Never discard these.
    pub warnings: Option<String>,
}

/// Condense Git's stderr into a short message, or `None` if it was empty.
pub fn summarize_stderr(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let mut msg = lines
        .iter()
        .take(3)
        .copied()
        .collect::<Vec<_>>()
        .join(" | ");
    if lines.len() > 3 {
        msg.push_str(&format!(" (+{} more warnings)", lines.len() - 3));
    }
    Some(msg)
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
    flag: Option<Arc<AtomicBool>>,
) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() + n > cap {
                        let take = cap - buf.len();
                        buf.extend_from_slice(&chunk[..take]);
                        if let Some(f) = &flag {
                            f.store(true, Ordering::SeqCst);
                        }
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        buf
    })
}

/// Run a prepared command under supervision. Public so the supervision logic
/// (timeout, cancellation, output cap) can be tested with arbitrary commands.
pub fn run_command(
    cmd: &mut Command,
    ctx: &ScanContext,
    max_stdout: usize,
) -> Result<Output, Error> {
    if let Some(i) = ctx.interrupted() {
        return Err(Error::Interrupted(i));
    }
    let name = cmd.get_program().to_string_lossy().into_owned();
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound && name == "git" {
                Error::GitNotFound
            } else {
                Error::Io {
                    context: format!("failed to run {name}"),
                    source: e,
                }
            }
        })?;
    let (Some(out_pipe), Some(err_pipe)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::Internal("child pipes unavailable".into()));
    };
    let truncated = Arc::new(AtomicBool::new(false));
    let out_thread = spawn_reader(out_pipe, max_stdout, Some(truncated.clone()));
    let err_thread = spawn_reader(err_pipe, MAX_STDERR_BYTES, None);

    let mut stop = None;
    let mut status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(_) => break None,
        }
        if let Some(i) = ctx.interrupted() {
            stop = Some(i);
            break None;
        }
        if truncated.load(Ordering::SeqCst) {
            break None;
        }
        thread::sleep(POLL_INTERVAL);
    };
    if status.is_none() {
        let _ = child.kill();
        status = child.wait().ok();
    }
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let was_truncated = truncated.load(Ordering::SeqCst);

    if let Some(i) = stop {
        return Err(Error::Interrupted(i));
    }
    if !status.is_some_and(|s| s.success()) && !was_truncated {
        // A Ctrl+C in a console is delivered to Git too; report it as such.
        if let Some(i) = ctx.interrupted() {
            return Err(Error::Interrupted(i));
        }
        return Err(Error::Git {
            command: args.join(" "),
            status: status.and_then(|s| s.code()),
            stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
        });
    }
    Ok(Output {
        stdout,
        truncated: was_truncated,
        warnings: summarize_stderr(&stderr),
    })
}

fn run(cwd: &Path, config: &[String], args: &[&str], ctx: &ScanContext) -> Result<Output, Error> {
    if !cwd.is_dir() {
        return Err(Error::Io {
            context: format!("directory {} does not exist", cwd.display()),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
    }
    let mut cmd = Command::new("git");
    cmd.args(["--no-optional-locks", "-c", "core.fsmonitor=false"]);
    for c in config {
        cmd.arg("-c").arg(c);
    }
    cmd.args(args)
        .current_dir(cwd)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_EXTERNAL_DIFF");
    run_command(&mut cmd, ctx, ctx.max_git_output)
}

fn trim_newline(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    bytes
}

/// Drop a possibly cut-off final record from truncated NUL-delimited output.
fn cut_at_last_nul(mut bytes: Vec<u8>) -> Vec<u8> {
    let keep = bytes.iter().rposition(|b| *b == 0).map_or(0, |i| i + 1);
    bytes.truncate(keep);
    bytes
}

/// Root of the working tree containing `cwd`.
pub fn repo_root(cwd: &Path, ctx: &ScanContext) -> Result<PathBuf, Error> {
    match run(cwd, &[], &["rev-parse", "--show-toplevel"], ctx) {
        Ok(out) => Ok(pathutil::bytes_to_path(&trim_newline(out.stdout))),
        Err(Error::Git { stderr, .. }) if stderr.contains("not a git repository") => {
            Err(Error::NotARepository)
        }
        Err(Error::Git { stderr, .. }) if stderr.contains("work tree") => Err(Error::NotInWorkTree),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub path_display: String,
    pub path_lossy: bool,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub prunable: bool,
}

impl WorktreeEntry {
    fn new(path: &[u8]) -> Self {
        let (path_display, path_lossy) = pathutil::display(path);
        WorktreeEntry {
            path: pathutil::bytes_to_path(path),
            path_display,
            path_lossy,
            head: None,
            branch: None,
            detached: false,
            bare: false,
            locked: false,
            prunable: false,
        }
    }
}

/// Parse `git worktree list --porcelain` output. `sep` is NUL for `-z`
/// output and `\n` for the fallback.
pub fn parse_worktrees(bytes: &[u8], sep: u8) -> Vec<WorktreeEntry> {
    let mut entries = Vec::new();
    let mut current: Option<WorktreeEntry> = None;
    for field in bytes.split(|b| *b == sep) {
        if field.is_empty() {
            entries.extend(current.take());
            continue;
        }
        let (key, value) = match field.iter().position(|b| *b == b' ') {
            Some(i) => (&field[..i], &field[i + 1..]),
            None => (field, &b""[..]),
        };
        if key == b"worktree" {
            entries.extend(current.take());
            current = Some(WorktreeEntry::new(value));
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        match key {
            b"HEAD" => {
                let all_zero = value.iter().all(|b| *b == b'0');
                if !value.is_empty() && !all_zero {
                    entry.head = Some(String::from_utf8_lossy(value).into_owned());
                }
            }
            b"branch" => {
                let name = String::from_utf8_lossy(value).into_owned();
                entry.branch = Some(
                    name.strip_prefix("refs/heads/")
                        .unwrap_or(&name)
                        .to_string(),
                );
            }
            b"detached" => entry.detached = true,
            b"bare" => entry.bare = true,
            b"locked" => entry.locked = true,
            b"prunable" => entry.prunable = true,
            _ => {}
        }
    }
    entries.extend(current);
    entries
}

pub fn list_worktrees(root: &Path, ctx: &ScanContext) -> Result<Vec<WorktreeEntry>, Error> {
    match run(root, &[], &["worktree", "list", "--porcelain", "-z"], ctx) {
        Ok(out) => Ok(parse_worktrees(&cut_at_last_nul(out.stdout), 0)),
        // Git older than 2.36 has no `-z` for this command.
        Err(Error::Git { .. }) => {
            let out = run(root, &[], &["worktree", "list", "--porcelain"], ctx)?;
            Ok(parse_worktrees(&out.stdout, b'\n'))
        }
        Err(e) => Err(e),
    }
}

/// `-c` values that blank every configured clean/smudge/process filter driver.
///
/// `git status` compares file contents and would otherwise execute those
/// commands, which are controlled by the repository's config. Only the
/// configuration is read here; nothing is executed.
pub fn filter_overrides(worktree: &Path, ctx: &ScanContext) -> Result<Vec<String>, Error> {
    let out = match run(
        worktree,
        &[],
        &[
            "config",
            "-z",
            "--get-regexp",
            r"^filter\..+\.(clean|smudge|process)$",
        ],
        ctx,
    ) {
        Ok(o) => o,
        // Exit status 1 means "no matching keys".
        Err(Error::Git {
            status: Some(1), ..
        }) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut overrides = Vec::new();
    for rec in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let key = rec.split(|b| *b == b'\n').next().unwrap_or(rec);
        let key = std::str::from_utf8(key).map_err(|_| {
            Error::Internal(
                "a Git filter driver has a non-UTF-8 name; refusing to run `git status` \
                 because its command could not be disabled"
                    .into(),
            )
        })?;
        overrides.push(format!("{key}="));
    }
    Ok(overrides)
}

/// Listed paths, whether the list was truncated, and any Git stderr warnings.
pub type PathList = (Vec<Vec<u8>>, bool, Option<String>);
/// Tracked changes, whether the output was truncated, and any Git stderr warnings.
pub type TrackedList = (Vec<RawChange>, bool, Option<String>);

/// A tracked file with changes, from `git status --porcelain=v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChange {
    pub path: Vec<u8>,
    pub original_path: Option<Vec<u8>>,
    pub xy: [u8; 2],
    pub conflicted: bool,
}

fn splitn_bytes(s: &[u8], n: usize) -> Vec<&[u8]> {
    let mut parts = Vec::with_capacity(n);
    let mut rest = s;
    while parts.len() + 1 < n {
        match rest.iter().position(|b| *b == b' ') {
            Some(i) => {
                parts.push(&rest[..i]);
                rest = &rest[i + 1..];
            }
            None => break,
        }
    }
    parts.push(rest);
    parts
}

pub fn parse_status(out: &[u8]) -> Result<Vec<RawChange>, Error> {
    let mut changes = Vec::new();
    let mut fields = out.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let Some(rec) = fields.next() {
        let (n, path_idx, conflicted) = match rec.first() {
            Some(b'1') => (9, 8, false),
            Some(b'2') => (10, 9, false),
            Some(b'u') => (11, 10, true),
            Some(b'?' | b'!' | b'#') => continue,
            _ => {
                return Err(Error::Internal(format!(
                    "unexpected `git status` record: {}",
                    String::from_utf8_lossy(rec)
                )))
            }
        };
        let parts = splitn_bytes(rec, n);
        if parts.len() != n || parts[1].len() != 2 {
            return Err(Error::Internal(format!(
                "malformed `git status` record: {}",
                String::from_utf8_lossy(rec)
            )));
        }
        let original_path = if rec[0] == b'2' {
            fields.next().map(<[u8]>::to_vec)
        } else {
            None
        };
        changes.push(RawChange {
            path: parts[path_idx].to_vec(),
            original_path,
            xy: [parts[1][0], parts[1][1]],
            conflicted,
        });
    }
    Ok(changes)
}

/// Staged, modified or conflicted tracked files (untracked excluded) and
/// whether the output was truncated. `config` is from [`filter_overrides`].
pub fn tracked_changes(
    worktree: &Path,
    ctx: &ScanContext,
    config: &[String],
) -> Result<TrackedList, Error> {
    let out = run(
        worktree,
        config,
        &[
            "status",
            "--porcelain=v2",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=dirty",
        ],
        ctx,
    )?;
    let data = if out.truncated {
        cut_at_last_nul(out.stdout)
    } else {
        out.stdout
    };
    Ok((parse_status(&data)?, out.truncated, out.warnings))
}

fn nul_list(out: Output) -> PathList {
    let data = if out.truncated {
        cut_at_last_nul(out.stdout)
    } else {
        out.stdout
    };
    let items = data
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    (items, out.truncated, out.warnings)
}

/// Untracked, non-ignored paths (nested repositories appear as `dir/`) and
/// whether the list was truncated.
pub fn untracked_paths(worktree: &Path, ctx: &ScanContext) -> Result<PathList, Error> {
    run(
        worktree,
        &[],
        &["ls-files", "-z", "--others", "--exclude-standard"],
        ctx,
    )
    .map(nul_list)
}

/// Ignored paths (fully ignored directories are collapsed to `dir/`) and
/// whether the list was truncated.
pub fn ignored_paths(worktree: &Path, ctx: &ScanContext) -> Result<PathList, Error> {
    run(
        worktree,
        &[],
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ],
        ctx,
    )
    .map(nul_list)
}

/// Every path in the index (tracked files, including staged additions), as raw bytes, and
/// whether the list was truncated. Used by `clean` as an independent check that a file
/// selected for cleanup is not tracked. A truncated list MUST be treated as "unknown".
pub fn tracked_paths(worktree: &Path, ctx: &ScanContext) -> Result<PathList, Error> {
    run(worktree, &[], &["ls-files", "-z", "--cached"], ctx).map(nul_list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_records() {
        let out = b"1 .M N... 100644 100644 100644 aaa bbb src/a b.rs\0\
u UU N... 1 2 3 4 a b c conflict.txt\0\
2 R. N... 100644 100644 100644 aaa bbb R100 new.txt\0old.txt\0";
        let c = parse_status(out).unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].path, b"src/a b.rs");
        assert_eq!(c[0].xy, *b".M");
        assert!(c[1].conflicted);
        assert_eq!(c[2].path, b"new.txt");
        assert_eq!(c[2].original_path.as_deref(), Some(&b"old.txt"[..]));
    }

    #[test]
    fn rejects_unknown_status_record() {
        assert!(parse_status(b"zzz\0").is_err());
    }

    #[test]
    fn parses_worktrees_nul() {
        let out = b"worktree /a/b\0HEAD 1234abcd\0branch refs/heads/main\0\0\
worktree /c d\0HEAD 5678\0detached\0locked\0\0\
worktree /e\0HEAD 0000000000\0branch refs/heads/dev\0prunable gone\0\0";
        let w = parse_worktrees(out, 0);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].branch.as_deref(), Some("main"));
        assert_eq!(w[0].head.as_deref(), Some("1234abcd"));
        assert_eq!(w[1].path_display, "/c d");
        assert!(w[1].detached && w[1].locked && w[1].branch.is_none());
        assert!(w[2].head.is_none() && w[2].prunable);
    }

    #[test]
    fn parses_worktrees_newline_fallback() {
        let out = b"worktree /x\nHEAD abc\nbare\n\nworktree /y\nHEAD def\nbranch refs/heads/f\n\n";
        let w = parse_worktrees(out, b'\n');
        assert_eq!(w.len(), 2);
        assert!(w[0].bare);
        assert_eq!(w[1].branch.as_deref(), Some("f"));
    }

    #[test]
    fn summarizes_stderr_warnings() {
        assert_eq!(
            summarize_stderr(
                b"  
"
            ),
            None
        );
        let w = summarize_stderr(
            b"warning: a
warning: b
warning: c
warning: d
",
        )
        .unwrap();
        assert!(w.starts_with("warning: a | warning: b | warning: c"));
        assert!(w.ends_with("(+1 more warnings)"));
    }

    #[test]
    fn truncation_drops_partial_record() {
        assert_eq!(cut_at_last_nul(b"a\0bb\0cc".to_vec()), b"a\0bb\0");
        assert!(cut_at_last_nul(b"abc".to_vec()).is_empty());
    }
}
