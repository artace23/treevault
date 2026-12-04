//! Restore engine (v0.3.0): put files from a snapshot back on disk, safely.
//!
//! The decrypted manifest is treated as UNTRUSTED input. Snapshots are encrypted
//! to a public key without sender authentication, so anyone who can write into the
//! vault could forge a manifest. Every path and blob name is therefore validated
//! before it is used.
//!
//! Safety rules enforced here:
//! - Paths must be relative, free of `..`, drive prefixes and backslashes, and may
//!   never point into a `.git` directory (a forged `.git/config` could make Git run
//!   attacker-chosen commands later).
//! - Each parent directory must be a real directory (never a symlink or junction), and
//!   the final parent must canonicalize inside the destination root.
//! - Existing files are NEVER replaced. An identical file is skipped; a different one is a
//!   conflict and is left untouched. There is deliberately no overwrite option.
//! - Data is decrypted into a temporary file next to the destination, its length and
//!   SHA-256 are checked against the manifest, and only then is it placed. Unverified
//!   data never appears at a final path.
//! - By default new files are placed with a no-clobber operation (hard link, falling
//!   back to `create_new`), so a file created concurrently is not replaced.
//!
//! Not preserved in this version: permissions and timestamps (the manifest does not
//! record them). Restored files are owner-only on Unix and inherit directory
//! permissions on Windows.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::context::{Interrupt, ScanContext};
use crate::discover::is_link_like;
use crate::error::Error;
use crate::scan;
use crate::vault::crypto;
use crate::vault::snapshot::{
    open_new_secret, read_index, show, valid_object_name, Manifest, ManifestEntry, ObjectRef,
};

// ------------------------------------------------------------ path validation

const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate a manifest path and split it into components, or say why it is unsafe.
pub fn safe_components(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty() {
        return Err("empty path".into());
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err("absolute path".into());
    }
    if rel.contains('\\') {
        return Err("backslash in path".into());
    }
    if rel.chars().any(char::is_control) {
        return Err("control character in path".into());
    }
    let b = rel.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return Err("drive prefix".into());
    }
    let comps: Vec<&str> = rel.split('/').collect();
    for c in &comps {
        match *c {
            "" => return Err("empty path component".into()),
            "." | ".." => return Err("`.` or `..` component".into()),
            _ => {}
        }
        // Some filesystems (legacy HFS+) ignore invisible characters when matching names, so
        // `.gi<U+200C>t` can resolve to `.git`. Compare with those characters removed.
        let visible: String = c.chars().filter(|ch| !is_ignorable(*ch)).collect();
        let norm = visible.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        if norm == ".git" || norm == "git~1" {
            return Err("points into a .git directory".into());
        }
        if cfg!(windows) {
            if c.chars()
                .any(|ch| matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
            {
                return Err("character not allowed in Windows file names".into());
            }
            if c.ends_with('.') || c.ends_with(' ') {
                return Err("trailing dot or space (not allowed on Windows)".into());
            }
            let stem = c.split('.').next().unwrap_or("").to_ascii_uppercase();
            if WINDOWS_RESERVED.contains(&stem.as_str()) {
                return Err("reserved Windows device name".into());
            }
        }
    }
    Ok(comps)
}

/// Zero-width and bidirectional formatting characters that some filesystems ignore in names.
fn is_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn blob_name_ok(blob: &str) -> bool {
    valid_object_name(&format!("blobs/{blob}"))
}

// -------------------------------------------------------------------- report

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Restored,
    /// The file already exists with exactly the snapshot's content; nothing to do.
    Identical,
    WouldRestore,
    /// A different file exists; it is never replaced and was left untouched.
    Conflict,
    /// The destination is unsafe or unavailable; nothing was written.
    Blocked,
    /// The stored data failed its integrity check; nothing was written.
    Corrupt,
    /// An I/O error occurred; nothing was left behind.
    Failed,
    /// The run was interrupted before this file was reached.
    NotAttempted,
}

impl Status {
    fn is_ok(self) -> bool {
        matches!(
            self,
            Status::Restored | Status::Identical | Status::WouldRestore
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileOutcome {
    pub worktree: usize,
    pub path: String,
    pub size: u64,
    pub status: Status,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub snapshot: String,
    pub dry_run: bool,
    /// `in place` (the repository's worktrees) or the `--to` directory.
    pub destination: String,
    pub snapshot_complete: bool,
    pub interrupted: Option<Interrupt>,
    /// True only if every selected file was restored or already identical.
    pub ok: bool,
    pub restored: usize,
    pub identical: usize,
    pub conflicts: usize,
    pub blocked: usize,
    pub corrupt: usize,
    pub failed: usize,
    pub not_attempted: usize,
    pub files: Vec<FileOutcome>,
}

impl RestoreReport {
    fn tally(&mut self) {
        let count = |files: &[FileOutcome], s: &[Status]| {
            files.iter().filter(|f| s.contains(&f.status)).count()
        };
        self.restored = count(&self.files, &[Status::Restored, Status::WouldRestore]);
        self.identical = count(&self.files, &[Status::Identical]);
        self.conflicts = count(&self.files, &[Status::Conflict]);
        self.blocked = count(&self.files, &[Status::Blocked]);
        self.corrupt = count(&self.files, &[Status::Corrupt]);
        self.failed = count(&self.files, &[Status::Failed]);
        self.not_attempted = count(&self.files, &[Status::NotAttempted]);
        self.ok = self.interrupted.is_none() && self.files.iter().all(|f| f.status.is_ok());
    }
}

#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Exact relative paths, or `dir/` prefixes. Empty means everything.
    pub files: Vec<String>,
    /// Restrict to one worktree index (see `snapshot show`).
    pub worktree: Option<usize>,
    /// Restore into this directory instead of the repository's worktrees.
    pub to: Option<PathBuf>,
    /// Verify and report, but write nothing.
    pub dry_run: bool,
}

// ------------------------------------------------------------------- engine

fn selected<'a>(
    manifest: &'a Manifest,
    opts: &RestoreOptions,
) -> Result<Vec<&'a ManifestEntry>, Error> {
    let mut chosen: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| opts.worktree.is_none_or(|w| e.worktree == w))
        .filter(|e| {
            opts.files.is_empty()
                || opts
                    .files
                    .iter()
                    .any(|p| e.path == *p || (p.ends_with('/') && e.path.starts_with(p.as_str())))
        })
        .collect();
    if let Some(w) = opts.worktree {
        if w >= manifest.worktrees.len() {
            return Err(Error::Vault(format!(
                "this snapshot has {} worktree(s); --worktree {w} does not exist (see `snapshot show`)",
                manifest.worktrees.len()
            )));
        }
    }
    let unmatched: Vec<&String> = opts
        .files
        .iter()
        .filter(|p| {
            !manifest.entries.iter().any(|e| {
                opts.worktree.is_none_or(|w| e.worktree == w)
                    && (e.path == **p || (p.ends_with('/') && e.path.starts_with(p.as_str())))
            })
        })
        .collect();
    if !unmatched.is_empty() {
        return Err(Error::Vault(format!(
            "not in this snapshot: {} (see `treevault snapshot show`)",
            unmatched
                .iter()
                .map(|p| crate::output::terminal::sanitize(p))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if chosen.is_empty() {
        return Err(Error::Vault(
            "the snapshot contains no files to restore".into(),
        ));
    }
    chosen.sort_by(|a, b| (a.worktree, &a.path).cmp(&(b.worktree, &b.path)));
    Ok(chosen)
}

/// Where one worktree's files go: a usable directory, or the reason there is none.
type Base = Result<PathBuf, String>;

fn resolve_bases(
    cwd: &Path,
    manifest: &Manifest,
    chosen: &[&ManifestEntry],
    opts: &RestoreOptions,
    ctx: &ScanContext,
) -> Result<(HashMap<usize, Base>, String), Error> {
    let mut wts: Vec<usize> = chosen.iter().map(|e| e.worktree).collect();
    wts.dedup();
    let mut bases = HashMap::new();

    if let Some(to) = &opts.to {
        let flat = manifest.worktrees.len() <= 1 || opts.worktree.is_some();
        for w in wts {
            let dir = if flat {
                to.clone()
            } else {
                to.join(format!("worktree-{w}"))
            };
            bases.insert(w, Ok(dir));
        }
        return Ok((bases, to.display().to_string()));
    }

    // In place: only into worktrees of the repository we are standing in. A forged
    // manifest therefore cannot direct writes to arbitrary directories.
    let (_, infos) = scan::list_worktrees(cwd, ctx).map_err(|e| match e {
        Error::NotARepository | Error::NotInWorkTree => Error::Vault(
            "not inside a Git repository: run this from the repository to restore into, or pass --to <DIR>"
                .into(),
        ),
        other => other,
    })?;
    for w in wts {
        let recorded = &manifest.worktrees[w.min(manifest.worktrees.len() - 1)];
        let found = infos.iter().find(|i| i.path == recorded.path).or_else(|| {
            let want = fs::canonicalize(&recorded.path).ok()?;
            infos
                .iter()
                .find(|i| fs::canonicalize(&i.fs_path).is_ok_and(|c| c == want))
        });
        let base = match found {
            Some(i) if i.exists && !i.bare => Ok(i.fs_path.clone()),
            Some(_) => Err(format!(
                "worktree {} no longer exists on disk; recreate it, or use --to <DIR>",
                recorded.path
            )),
            None => Err(format!(
                "worktree {} is not part of this repository; recreate it (git worktree add) or use --to <DIR>",
                recorded.path
            )),
        };
        bases.insert(w, base);
    }
    Ok((bases, "in place".to_string()))
}

fn outcome(e: &ManifestEntry, status: Status, detail: impl Into<Option<String>>) -> FileOutcome {
    FileOutcome {
        worktree: e.worktree,
        path: e.path.clone(),
        size: e.size,
        status,
        detail: detail.into(),
    }
}

/// State of the destination after checking every parent directory.
enum Dest {
    /// Parent chain exists as real directories; nothing at the destination.
    Absent,
    /// Some parent directories do not exist yet (they would be created).
    ParentsMissing,
    /// A regular file exists (length given).
    File(u64),
}

/// Walk the parent chain without following links. `Err` is a `Blocked` reason.
fn inspect_destination(base: &Path, comps: &[&str]) -> Result<Dest, String> {
    let mut cur = base.to_path_buf();
    for c in &comps[..comps.len() - 1] {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if is_link_like(&m) => {
                return Err(format!(
                    "{} is a symlink or junction; not followed",
                    cur.display()
                ))
            }
            Ok(m) if !m.is_dir() => {
                return Err(format!("{} exists and is not a directory", cur.display()))
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Dest::ParentsMissing),
            Err(e) => return Err(format!("cannot inspect {}: {e}", cur.display())),
        }
    }
    cur.push(comps[comps.len() - 1]);
    match fs::symlink_metadata(&cur) {
        Ok(m) if is_link_like(&m) || !m.is_file() => Err(
            "a directory, symlink or special file already exists at the destination; it is never replaced"
                .into(),
        ),
        Ok(m) => Ok(Dest::File(m.len())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Dest::Absent),
        Err(e) => Err(format!("cannot inspect {}: {e}", cur.display())),
    }
}

/// Create missing parent directories one level at a time, re-checking each.
fn create_parents(base: &Path, comps: &[&str]) -> Result<PathBuf, String> {
    let mut cur = base.to_path_buf();
    for c in &comps[..comps.len() - 1] {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if !is_link_like(&m) && m.is_dir() => {}
            Ok(_) => return Err(format!("{} is not a plain directory", cur.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| format!("cannot create {}: {e}", cur.display()))?
            }
            Err(e) => return Err(format!("cannot inspect {}: {e}", cur.display())),
        }
    }
    Ok(cur)
}

fn temp_name() -> Result<String, Error> {
    let mut rnd = [0u8; 6];
    getrandom::fill(&mut rnd)
        .map_err(|e| Error::Internal(format!("no system randomness available: {e}")))?;
    Ok(format!(".treevault-restore-{}.tmp", crypto::hex(&rnd)))
}

/// Place verified data without ever clobbering an existing file.
fn place(tmp: &Path, dest: &Path) -> io::Result<()> {
    match fs::hard_link(tmp, dest) {
        Ok(()) => fs::remove_file(tmp),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => {
            // Hard links are unavailable on some filesystems: copy with create_new.
            let mut out = open_new_secret(dest)?;
            let result = io::copy(&mut File::open(tmp)?, &mut out)
                .and_then(|_| out.flush())
                .and_then(|()| out.sync_all());
            if result.is_err() {
                // We created `dest` just now, so removing the partial file is safe.
                let _ = fs::remove_file(dest);
                return result;
            }
            fs::remove_file(tmp)
        }
    }
}

struct Context<'a> {
    dir: &'a Path,
    objects: HashMap<&'a str, &'a ObjectRef>,
    identity: &'a age::pq::Identity,
    opts: &'a RestoreOptions,
}

fn restore_one(
    cx: &Context<'_>,
    e: &ManifestEntry,
    base: &Base,
    canonical_base: &mut HashMap<PathBuf, PathBuf>,
) -> FileOutcome {
    let comps = match safe_components(&e.path) {
        Ok(c) => c,
        Err(why) => {
            return outcome(
                e,
                Status::Blocked,
                format!("unsafe path in snapshot: {why}"),
            )
        }
    };
    let base = match base {
        Ok(b) => b,
        Err(why) => return outcome(e, Status::Blocked, why.clone()),
    };
    if !blob_name_ok(&e.blob) {
        return outcome(
            e,
            Status::Corrupt,
            "the manifest names an invalid blob".to_string(),
        );
    }
    let object_name = format!("blobs/{}", e.blob);
    let Some(obj) = cx.objects.get(object_name.as_str()) else {
        return outcome(
            e,
            Status::Corrupt,
            "the blob is not listed in the snapshot index".to_string(),
        );
    };

    let existing = match inspect_destination(base, &comps) {
        Ok(d) => d,
        Err(why) => return outcome(e, Status::Blocked, why),
    };
    let dest = comps.iter().fold(base.clone(), |p, c| p.join(c));
    if let Dest::File(len) = existing {
        let same = len == e.size
            && File::open(&dest)
                .and_then(|f| crypto::sha256_reader(BufReader::new(f)))
                .is_ok_and(|d| d.sha256 == e.sha256);
        if same {
            return outcome(e, Status::Identical, None);
        }
        return outcome(
            e,
            Status::Conflict,
            "a different file exists; it is never replaced and was left untouched".to_string(),
        );
    }

    // Integrity: ciphertext hash against the index, then decrypt and check plaintext.
    let blob_path = cx.dir.join(&object_name);
    match File::open(&blob_path).and_then(|f| crypto::sha256_reader(BufReader::new(f))) {
        Ok(d) if d.len == obj.size && d.sha256 == obj.sha256 => {}
        Ok(_) => {
            return outcome(
                e,
                Status::Corrupt,
                "stored data does not match the snapshot index (damaged or tampered)".to_string(),
            )
        }
        Err(err) => {
            return outcome(
                e,
                Status::Failed,
                format!("cannot read the stored data: {err}"),
            )
        }
    }
    let open_blob = || File::open(&blob_path).map(BufReader::new);
    let verify = |d: &crypto::Digest256| d.len == e.size && d.sha256 == e.sha256;

    if cx.opts.dry_run {
        let result = open_blob().map_err(|err| err.to_string()).and_then(|r| {
            crypto::decrypt_stream(cx.identity, r, io::sink()).map_err(|err| err.to_string())
        });
        return match result {
            Ok(d) if verify(&d) => outcome(e, Status::WouldRestore, None),
            Ok(_) => outcome(
                e,
                Status::Corrupt,
                "decrypted content does not match the manifest hash".to_string(),
            ),
            Err(msg) => outcome(e, Status::Corrupt, msg),
        };
    }

    // Create parents, then confirm the final parent really is inside the base.
    let parent = match create_parents(base, &comps) {
        Ok(p) => p,
        Err(why) => return outcome(e, Status::Blocked, why),
    };
    let canon_base = canonical_base
        .entry(base.clone())
        .or_insert_with(|| fs::canonicalize(base).unwrap_or_else(|_| base.clone()));
    match fs::canonicalize(&parent) {
        Ok(p) if p.starts_with(&*canon_base) => {}
        Ok(_) => {
            return outcome(
                e,
                Status::Blocked,
                "the destination resolves outside the target directory".to_string(),
            )
        }
        Err(err) => {
            return outcome(
                e,
                Status::Blocked,
                format!("cannot resolve the destination: {err}"),
            )
        }
    }

    let tmp = match temp_name() {
        Ok(n) => parent.join(n),
        Err(err) => return outcome(e, Status::Failed, err.to_string()),
    };
    let cleanup = |status: Status, detail: String| {
        let _ = fs::remove_file(&tmp);
        outcome(e, status, detail)
    };
    let out = match open_new_secret(&tmp) {
        Ok(f) => f,
        Err(err) => {
            return outcome(
                e,
                Status::Failed,
                format!("cannot create a temporary file: {err}"),
            )
        }
    };
    let mut writer = BufWriter::new(out);
    let digest = match open_blob() {
        Ok(r) => crypto::decrypt_stream(cx.identity, r, &mut writer),
        Err(err) => {
            return cleanup(
                Status::Failed,
                format!("cannot read the stored data: {err}"),
            )
        }
    };
    let digest = match digest {
        Ok(d) => d,
        Err(err) => return cleanup(Status::Corrupt, err.to_string()),
    };
    if !verify(&digest) {
        return cleanup(
            Status::Corrupt,
            "decrypted content does not match the manifest hash".to_string(),
        );
    }
    let synced = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)
        .and_then(|f| f.sync_all());
    if let Err(err) = synced {
        return cleanup(Status::Failed, format!("cannot write the file: {err}"));
    }
    match place(&tmp, &dest) {
        Ok(()) => outcome(e, Status::Restored, None),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => cleanup(
            Status::Conflict,
            "a file appeared at the destination while restoring; left untouched".to_string(),
        ),
        Err(err) => cleanup(Status::Failed, format!("cannot place the file: {err}")),
    }
}

/// Restore (or preview restoring) files from a snapshot.
///
/// Returns `Err(Error::Integrity)` if the snapshot's index or manifest cannot be
/// trusted at all; individual damaged files are reported as `corrupt` while the
/// rest are still restored.
pub fn restore(
    cwd: &Path,
    id: &str,
    dir: &Path,
    identity: &age::pq::Identity,
    opts: &RestoreOptions,
    ctx: &ScanContext,
) -> Result<RestoreReport, Error> {
    let index = read_index(dir).map_err(Error::Integrity)?;
    if index.id != id {
        return Err(Error::Integrity(format!(
            "the index belongs to snapshot {}, not {id}",
            index.id
        )));
    }
    // The manifest decides what to write, so it must match the index first.
    let manifest_ref = index
        .objects
        .iter()
        .find(|o| o.name == "manifest.age")
        .ok_or_else(|| Error::Integrity("the index does not list manifest.age".into()))?;
    let manifest_digest = File::open(dir.join("manifest.age"))
        .and_then(|f| crypto::sha256_reader(BufReader::new(f)))
        .map_err(|e| Error::Integrity(format!("cannot read manifest.age: {e}")))?;
    if manifest_digest.len != manifest_ref.size || manifest_digest.sha256 != manifest_ref.sha256 {
        return Err(Error::Integrity(
            "manifest.age does not match the snapshot index; nothing was restored".into(),
        ));
    }
    let manifest = show(dir, identity).map_err(|e| Error::Integrity(e.to_string()))?;
    if manifest.id != index.id {
        return Err(Error::Integrity(
            "the manifest belongs to another snapshot".into(),
        ));
    }
    if manifest.worktrees.is_empty() {
        return Err(Error::Integrity("the manifest lists no worktrees".into()));
    }
    if let Some(bad) = manifest
        .entries
        .iter()
        .find(|e| e.worktree >= manifest.worktrees.len())
    {
        return Err(Error::Integrity(format!(
            "the manifest refers to a missing worktree for {:?}",
            bad.path
        )));
    }

    let chosen = selected(&manifest, opts)?;
    let (bases, destination) = resolve_bases(cwd, &manifest, &chosen, opts, ctx)?;
    if opts.to.is_some() && !opts.dry_run {
        for base in bases.values().flatten() {
            fs::create_dir_all(base).map_err(|e| Error::Io {
                context: format!("cannot create {}", base.display()),
                source: e,
            })?;
        }
    }

    let cx = Context {
        dir,
        objects: index.objects.iter().map(|o| (o.name.as_str(), o)).collect(),
        identity,
        opts,
    };
    let mut report = RestoreReport {
        snapshot: id.to_string(),
        dry_run: opts.dry_run,
        destination,
        snapshot_complete: manifest.complete,
        interrupted: None,
        ok: false,
        restored: 0,
        identical: 0,
        conflicts: 0,
        blocked: 0,
        corrupt: 0,
        failed: 0,
        not_attempted: 0,
        files: Vec::with_capacity(chosen.len()),
    };
    let mut canonical = HashMap::new();
    let total = chosen.len();
    for (n, e) in chosen.iter().enumerate() {
        if report.interrupted.is_none() {
            report.interrupted = ctx.interrupted();
        }
        if report.interrupted.is_some() {
            report
                .files
                .push(outcome(e, Status::NotAttempted, "interrupted".to_string()));
            continue;
        }
        ctx.progress
            .set(&format!("restoring {}/{}: {}", n + 1, total, e.path));
        report
            .files
            .push(restore_one(&cx, e, &bases[&e.worktree], &mut canonical));
    }
    ctx.progress.clear();
    report.tally();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_relative_paths() {
        for p in [
            "a.txt",
            "dir/a.txt",
            "dir with space/файл.py",
            ".env",
            ".github/ci.yml",
            "a/.hidden/b",
        ] {
            assert!(safe_components(p).is_ok(), "{p}");
        }
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        for p in [
            "",
            "/etc/passwd",
            "\\windows\\x",
            "../x",
            "a/../../x",
            "a/./b",
            "a//b",
            "a/",
            "C:evil",
            "C:/evil",
            "a\\b",
            "a\\..\\..\\x",
            "x\0y",
            "a/\n/b",
        ] {
            assert!(safe_components(p).is_err(), "{p:?} must be rejected");
        }
    }

    #[test]
    fn rejects_git_directories() {
        for p in [
            ".git/config",
            "sub/.git/hooks/pre-commit",
            ".GIT/config",
            ".git./config",
            "a/git~1/x",
        ] {
            assert!(safe_components(p).is_err(), "{p:?} must be rejected");
        }
        assert!(safe_components(".gitignore").is_ok());
        assert!(safe_components("a/.github/x").is_ok());
    }

    #[test]
    fn windows_specific_names_are_rejected_on_windows() {
        for p in [
            "con", "aux.txt", "dir/NUL", "COM1.log", "ab:c", "x?y", "trail.", "trail ",
        ] {
            assert_eq!(safe_components(p).is_err(), cfg!(windows), "{p:?}");
        }
    }

    #[test]
    fn invisible_characters_cannot_disguise_a_git_directory() {
        for p in [
            ".gi\u{200C}t/config",
            ".g\u{200B}it/hooks/x",
            "\u{FEFF}.git/config",
            "sub/.git\u{200D}/x",
            ".gi\u{00AD}t/x",
        ] {
            assert!(safe_components(p).is_err(), "{p:?} must be rejected");
        }
        // Legitimate names that use these characters (e.g. emoji sequences) are still accepted.
        assert!(safe_components("family-\u{1F468}\u{200D}\u{1F469}.txt").is_ok());
    }

    #[test]
    fn single_letter_colon_prefix_is_rejected_everywhere() {
        // Looks like a Windows drive prefix (`a:`), so it is refused on every platform.
        assert!(safe_components("a:b").is_err());
    }

    #[test]
    fn blob_names_are_validated() {
        assert!(blob_name_ok("000001.age"));
        for bad in [
            "../manifest.age",
            "000001.age/..",
            "a.age",
            "000001",
            "000001.age.exe",
            "",
        ] {
            assert!(!blob_name_ok(bad), "{bad}");
        }
    }
}
