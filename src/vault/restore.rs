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
//! - **Capability-relative writes.** The destination root is opened once as a directory
//!   handle (an [`Anchor`], backed by `cap-std`). Directory walking, directory creation,
//!   temporary-file creation, placement and cleanup all happen *relative to that handle*, one
//!   path component at a time, so replacing a directory with a link after it was opened cannot
//!   redirect a write outside the destination. There is no absolute-path fallback.
//! - Each parent directory must still be a real directory (never a symlink or junction); this
//!   policy check is kept as defence in depth, independent of the capability boundary.
//! - Existing files are NEVER replaced. An identical file is skipped; a different one is a
//!   conflict and is left untouched. There is deliberately no overwrite option.
//! - Data is decrypted into a temporary file next to the destination, its length and
//!   SHA-256 are checked against the manifest, and only then is it placed. Unverified
//!   data never appears at a final path, and the placed file is hashed again afterwards so a
//!   substituted temporary file is reported instead of being accepted.
//! - New files are placed with an atomic no-clobber operation (hard link, falling back to
//!   `create_new` on filesystems without hard links), so a file created concurrently is not
//!   replaced.
//!
//! This is not race-free: see SECURITY.md for the assumptions and the remaining limits
//! (the destination root itself, mount points, renamed directories, hard links).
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
use crate::error::Error;
use crate::scan;
use crate::vault::anchor::{Anchor, AnyFile, Backend};
use crate::vault::crypto;
use crate::vault::snapshot::{
    read_index, show, valid_object_name, Manifest, ManifestEntry, ObjectRef,
};

// ------------------------------------------------------------ path validation

/// Reserved Windows device names. Superscript digits (`COM¹`) are normalised before matching
/// (RUSTSEC-2024-0445 was exactly such a bypass in another sandbox).
const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6",
    "LPT7", "LPT8", "LPT9",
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
            let stem: String = c
                .split('.')
                .next()
                .unwrap_or("")
                .trim_end()
                .chars()
                .map(|ch| match ch {
                    '\u{b9}' => '1',
                    '\u{b2}' => '2',
                    '\u{b3}' => '3',
                    other => other,
                })
                .collect::<String>()
                .to_ascii_uppercase();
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

/// Moments at which the engine reports what it is doing to an [`Interference`] probe.
///
/// Production passes a probe that does nothing. The adversarial tests use it to change the
/// filesystem at exact moments, which makes races deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Parent directories are open (and created, when restoring); the temp file is not yet.
    ParentsReady,
    /// The verified temporary file is written and closed; placement is about to happen.
    BeforePlace,
    /// The file was placed and re-verified.
    AfterPlace,
}

pub(crate) trait Interference {
    fn at(&self, stage: Stage, rel: &str);
    /// TEST KNOB: skip the link / is-a-directory policy checks so tests can show that the
    /// capability boundary alone still contains the write.
    fn skip_link_policy(&self) -> bool {
        false
    }
}

struct Quiet;

impl Interference for Quiet {
    fn at(&self, _: Stage, _: &str) {}
}

/// The opened destination root for one worktree, or why there is none.
enum Root {
    Open(Anchor),
    /// Preview only: the `--to` directory does not exist yet, so every file would be new.
    Missing,
    Unavailable(String),
}

enum Parent {
    Ready(Anchor),
    /// Preview only: some parent directories do not exist yet.
    Missing,
}

/// Walk the parent directories one component at a time, holding a handle at each step.
/// Missing directories are created (unless previewing). `Err` is a `Blocked` reason.
fn walk_parents(
    root: &Anchor,
    parents: &[&str],
    create: bool,
    skip_policy: bool,
) -> Result<Parent, String> {
    let mut cur = root
        .try_clone()
        .map_err(|e| format!("cannot use the destination directory: {e}"))?;
    for c in parents {
        let mut created = false;
        loop {
            match cur.meta(c) {
                Ok(m) if !skip_policy && m.is_link => {
                    return Err(format!("`{c}` is a symlink or junction; never followed"))
                }
                Ok(m) if !skip_policy && !m.is_dir => {
                    return Err(format!("`{c}` exists and is not a directory"))
                }
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound && !created => {
                    if !create {
                        return Ok(Parent::Missing);
                    }
                    match cur.create_dir(c) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("cannot create `{c}`: {e}")),
                    }
                    created = true; // look again at what is there now
                }
                Err(e) => return Err(format!("cannot inspect `{c}`: {e}")),
            }
        }
        cur = cur.child_dir(c).map_err(|e| {
            format!("`{c}` cannot be opened inside the destination (a link leaving it?): {e}")
        })?;
    }
    Ok(Parent::Ready(cur))
}

fn temp_name() -> Result<String, Error> {
    let mut rnd = [0u8; 6];
    getrandom::fill(&mut rnd)
        .map_err(|e| Error::Internal(format!("no system randomness available: {e}")))?;
    Ok(format!(".treevault-restore-{}.tmp", crypto::hex(&rnd)))
}

enum Placement {
    /// Something already exists at the destination.
    Exists,
    /// Placement failed. The text says exactly what happened to any partial file.
    Other(io::Error, String),
}

/// A failed copy left a partial file at `name`, which this run created with `create_new`.
/// Never remove a file that may have been replaced by another process:
/// 1. empty the file through OUR handle (touches only the object we created);
/// 2. remove the name only if it still refers to that same object (Unix: device + inode);
/// 3. otherwise leave it and say so. Every outcome is reported, none is ignored.
fn discard_partial(p: &Anchor, name: &str, dst: &AnyFile) -> String {
    let emptied = dst.set_len(0);
    let tail = match &emptied {
        Ok(()) => "it was emptied",
        Err(_) => "it could NOT be emptied and may hold partial data",
    };
    match p.entry_is_file(name, dst) {
        Ok(Some(true)) => match p.remove_file(name) {
            Ok(()) => String::new(),
            Err(e) => format!(
                "; the incomplete file `{name}` could not be removed ({e}); {tail}; please delete it before retrying"
            ),
        },
        Ok(Some(false)) => format!(
            "; `{name}` was replaced by another process while restoring and was left untouched"
        ),
        Ok(None) => format!(
            "; an incomplete file remains at `{name}` (this platform cannot prove it is still the file this run created, so it was not removed; {tail}); please delete it before retrying"
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(
            "; the incomplete file `{name}` could not be inspected ({e}) and was left in place; {tail}; please delete it before retrying"
        ),
    }
}

/// Fallback for filesystems without hard links: create the destination with `create_new`
/// (atomic no-clobber) and copy the verified bytes into it.
fn copy_no_clobber(p: &Anchor, tmp: &str, name: &str) -> Result<(), Placement> {
    copy_no_clobber_with(p, tmp, name, |_| Ok(()))
}

/// `copy_no_clobber` with a fault-injection point after the destination is created.
fn copy_no_clobber_with(
    p: &Anchor,
    tmp: &str,
    name: &str,
    inject: impl FnOnce(&mut AnyFile) -> io::Result<()>,
) -> Result<(), Placement> {
    let mut dst = match p.create_new(name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Placement::Exists),
        Err(e) => return Err(Placement::Other(e, String::new())),
    };
    let result = inject(&mut dst)
        .and_then(|()| p.open_read(tmp))
        .and_then(|mut src| io::copy(&mut src, &mut dst))
        .and_then(|_| dst.flush())
        .and_then(|()| dst.sync_all());
    if let Err(e) = result {
        let note = discard_partial(p, name, &dst);
        return Err(Placement::Other(e, note));
    }
    Ok(())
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
    root: &Root,
    probe: &dyn Interference,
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
    let root_anchor = match root {
        Root::Open(a) => Some(a),
        Root::Missing => None,
        Root::Unavailable(why) => return outcome(e, Status::Blocked, why.clone()),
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
    let Some((name, parents)) = comps.split_last() else {
        return outcome(e, Status::Blocked, "empty path".to_string());
    };
    let name: &str = name;

    // Walk to the parent directory, holding a handle at every level.
    let parent: Option<Anchor> = match root_anchor {
        None => None,
        Some(r) => match walk_parents(r, parents, !cx.opts.dry_run, probe.skip_link_policy()) {
            Ok(Parent::Ready(p)) => Some(p),
            Ok(Parent::Missing) => None,
            Err(why) => return outcome(e, Status::Blocked, why),
        },
    };

    // What is at the destination right now?
    if let Some(p) = &parent {
        match p.meta(name) {
            Ok(m) if m.is_link || !m.is_file => {
                return outcome(
                    e,
                    Status::Blocked,
                    "a directory, symlink or special file already exists at the destination; it is never replaced"
                        .to_string(),
                )
            }
            Ok(m) => {
                let same = m.len == e.size
                    && p.open_read(name)
                        .and_then(|f| crypto::sha256_reader(BufReader::new(f)))
                        .is_ok_and(|d| d.sha256 == e.sha256);
                if same {
                    return outcome(e, Status::Identical, None);
                }
                return outcome(
                    e,
                    Status::Conflict,
                    "a different file exists; it is never replaced and was left untouched"
                        .to_string(),
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return outcome(
                    e,
                    Status::Blocked,
                    format!("cannot inspect the destination: {err}"),
                )
            }
        }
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

    let Some(p) = parent else {
        return outcome(
            e,
            Status::Failed,
            "internal error: the destination directory is unavailable".to_string(),
        );
    };
    probe.at(Stage::ParentsReady, &e.path);

    // Stage the verified bytes next to the destination, inside the same directory handle.
    let tmp = match temp_name() {
        Ok(n) => n,
        Err(err) => return outcome(e, Status::Failed, err.to_string()),
    };
    let cleanup = |status: Status, mut detail: String| {
        // The staging name is random and private to this run; a failed removal is reported.
        match p.remove_file(&tmp) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => detail.push_str(&format!(
                "; the temporary file `{tmp}` could not be removed ({err}); please delete it"
            )),
        }
        outcome(e, status, detail)
    };
    let out = match p.create_new(&tmp) {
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

    // Atomic no-clobber placement.
    probe.at(Stage::BeforePlace, &e.path);
    let placed = match p.hard_link(&tmp, name) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(Placement::Exists),
        Err(_) => copy_no_clobber(&p, &tmp, name),
    };
    match placed {
        Ok(()) => {}
        Err(Placement::Exists) => {
            return cleanup(
                Status::Conflict,
                "a file appeared at the destination while restoring; left untouched".to_string(),
            )
        }
        Err(Placement::Other(err, note)) => {
            return cleanup(
                Status::Failed,
                format!("cannot place the file: {err}{note}"),
            )
        }
    }
    let leftover = p.remove_file(&tmp).err();

    // Re-verify what is now at the destination: a temporary file swapped between the check and
    // the placement would otherwise be accepted. A mismatch is left in place and reported.
    let rehash = p
        .open_read(name)
        .map_err(|err| err.to_string())
        .and_then(|f| crypto::sha256_reader(BufReader::new(f)).map_err(|err| err.to_string()));
    match rehash {
        Ok(d) if verify(&d) => {}
        Ok(_) => {
            return outcome(
                e,
                Status::Failed,
                "the file at the destination does not match the snapshot: it changed while being placed (possible interference); it was left in place, please inspect it"
                    .to_string(),
            )
        }
        Err(msg) => {
            return outcome(
                e,
                Status::Failed,
                format!("the placed file could not be re-verified ({msg}); please inspect it"),
            )
        }
    }
    probe.at(Stage::AfterPlace, &e.path);
    let detail = leftover.map(|err| {
        format!(
            "restored, but the temporary file could not be removed ({err}); it is safe to delete"
        )
    });
    outcome(e, Status::Restored, detail)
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
    restore_inner(
        cwd,
        id,
        dir,
        identity,
        opts,
        ctx,
        Backend::Capability,
        &Quiet,
    )
}

/// The engine behind [`restore`], with an injectable backend and probe for the tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_inner(
    cwd: &Path,
    id: &str,
    dir: &Path,
    identity: &age::pq::Identity,
    opts: &RestoreOptions,
    ctx: &ScanContext,
    backend: Backend,
    probe: &dyn Interference,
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

    // Open each destination root exactly once. This is the only place a path is followed from
    // the ambient filesystem; everything below it is relative to the opened handle.
    let mut roots: HashMap<usize, Root> = HashMap::new();
    for (w, base) in &bases {
        let root = match base {
            Err(why) => Root::Unavailable(why.clone()),
            Ok(path) => {
                let explicit_to = opts.to.is_some();
                match Anchor::open_root(path, backend, explicit_to && !opts.dry_run) {
                    Ok(a) => Root::Open(a),
                    Err(e)
                        if explicit_to && opts.dry_run && e.kind() == io::ErrorKind::NotFound =>
                    {
                        Root::Missing
                    }
                    Err(e) if explicit_to && !opts.dry_run => {
                        return Err(Error::Io {
                            context: format!("cannot create or open {}", path.display()),
                            source: e,
                        })
                    }
                    Err(e) => Root::Unavailable(format!(
                        "cannot open the destination directory {}: {e}",
                        path.display()
                    )),
                }
            }
        };
        roots.insert(*w, root);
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
            .push(restore_one(&cx, e, &roots[&e.worktree], probe));
    }
    ctx.progress.clear();
    report.tally();
    Ok(report)
}

#[cfg(test)]
mod attack_tests;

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

    // ---- B6: failed copy-fallback placement ----------------------------------------------

    fn anchor_with_staged(dir: &Path, staged: &[u8]) -> Anchor {
        std::fs::write(dir.join("staged.tmp"), staged).unwrap();
        Anchor::open_root(dir, Backend::Capability, false).unwrap()
    }

    #[test]
    fn a_successful_copy_fallback_places_the_exact_bytes() {
        let t = tempfile::tempdir().unwrap();
        let a = anchor_with_staged(t.path(), b"verified");
        copy_no_clobber(&a, "staged.tmp", "out.txt")
            .map_err(|_| ())
            .unwrap();
        assert_eq!(
            std::fs::read(t.path().join("out.txt")).unwrap(),
            b"verified"
        );
    }

    #[test]
    fn copy_fallback_never_replaces_an_existing_file() {
        let t = tempfile::tempdir().unwrap();
        let a = anchor_with_staged(t.path(), b"new");
        std::fs::write(t.path().join("out.txt"), b"user data").unwrap();
        assert!(matches!(
            copy_no_clobber(&a, "staged.tmp", "out.txt"),
            Err(Placement::Exists)
        ));
        assert_eq!(
            std::fs::read(t.path().join("out.txt")).unwrap(),
            b"user data"
        );
    }

    #[test]
    fn a_failed_copy_removes_the_partial_file_it_created() {
        let t = tempfile::tempdir().unwrap();
        let a = anchor_with_staged(t.path(), b"data");
        // The staged source is missing: the copy fails after `out.txt` was created.
        let err = copy_no_clobber(&a, "missing.tmp", "out.txt").unwrap_err();
        let Placement::Other(_, note) = err else {
            panic!("expected a failure")
        };
        #[cfg(unix)]
        {
            assert!(
                !t.path().join("out.txt").exists(),
                "partial file left behind"
            );
            assert_eq!(note, "", "a clean removal needs no warning");
        }
        #[cfg(not(unix))]
        {
            // Windows cannot prove identity on stable Rust: the file is emptied and the
            // failure names the path instead of deleting something that may be another file.
            assert_eq!(
                std::fs::metadata(t.path().join("out.txt")).unwrap().len(),
                0
            );
            assert!(
                note.contains("out.txt") && note.contains("remains"),
                "{note}"
            );
        }
    }

    #[test]
    fn a_partial_file_replaced_by_another_process_is_never_removed() {
        let t = tempfile::tempdir().unwrap();
        let a = anchor_with_staged(t.path(), b"data");
        let dir = t.path().to_path_buf();
        // After the destination is created, another process swaps in its own file.
        let err = copy_no_clobber_with(&a, "staged.tmp", "out.txt", move |_dst| {
            let _ = std::fs::remove_file(dir.join("out.txt"));
            std::fs::write(dir.join("out.txt"), b"someone else's data")?;
            Err(io::Error::other("injected failure"))
        })
        .unwrap_err();
        let Placement::Other(_, note) = err else {
            panic!("expected a failure")
        };
        assert_eq!(
            std::fs::read(t.path().join("out.txt")).unwrap(),
            b"someone else's data",
            "a replaced file must never be removed or altered"
        );
        assert!(note.contains("out.txt"), "{note}");
    }

    #[test]
    fn a_removal_failure_is_reported_with_the_path() {
        // Mutation guard for the `let _ =` this replaced: when the name cannot be removed the
        // message must say so. A directory in place of the file makes removal fail.
        let t = tempfile::tempdir().unwrap();
        let a = anchor_with_staged(t.path(), b"data");
        let dir = t.path().to_path_buf();
        let err = copy_no_clobber_with(&a, "staged.tmp", "out.txt", move |_dst| {
            let _ = std::fs::remove_file(dir.join("out.txt"));
            std::fs::create_dir(dir.join("out.txt"))?;
            Err(io::Error::other("injected failure"))
        })
        .unwrap_err();
        let Placement::Other(_, note) = err else {
            panic!("expected a failure")
        };
        assert!(note.contains("out.txt"), "{note}");
        assert!(
            t.path().join("out.txt").is_dir(),
            "the replacement was touched"
        );
    }
}
