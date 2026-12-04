//! Snapshots: selective, encrypted copies of at-risk ignored/untracked files.
//!
//! On-disk layout of one snapshot (`<vault>/snapshots/<id>/`):
//!
//! ```text
//! snapshot.json     plain index: id, time, completeness, and size + SHA-256 of each object
//! manifest.age      encrypted manifest: repository, worktrees, file paths, plaintext hashes, skips
//! blobs/NNNNNN.age  one encrypted blob per stored file (names do not reveal paths)
//! ```
//!
//! Guarantees and limits:
//! - A snapshot is written into `.tmp-<id>`, every object is re-read and its SHA-256
//!   compared with the index, and only then is the directory renamed into place. A
//!   crash or failed verification never produces a listed snapshot.
//! - `verify` checks ciphertext hashes without a passphrase; `verify --deep`
//!   decrypts everything and compares plaintext hashes with the manifest.
//! - Snapshots are encrypted to a PUBLIC key, so there is no sender authentication:
//!   anyone who can write into the vault can add forged snapshots. Integrity checks
//!   detect corruption, not a malicious writer.
//! - File contents are read only for files selected by the plan, streamed (bounded
//!   memory), and are encrypted before reaching the vault. Nothing is printed.

use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::{BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::discover::is_link_like;
use crate::error::Error;
use crate::model::{Category, EntryKind, Importance, Origin, ScanReport};
use crate::pathutil;
use crate::scan::{self, ScanOptions};
use crate::timeutil;
use crate::vault::crypto::{self, hex};
use crate::vault::{write_new, Vault};

pub const SNAPSHOT_FORMAT: u32 = 1;
/// Default per-file size limit (256 MiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
const INDEX_FILE: &str = "snapshot.json";
const MANIFEST_FILE: &str = "manifest.age";
const BLOB_DIR: &str = "blobs";
const MAX_META_BYTES: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------- data model

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectRef {
    /// `manifest.age` or `blobs/NNNNNN.age`.
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// The unencrypted index. Contains no file names or paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotIndex {
    pub format: u32,
    pub id: String,
    pub created: String,
    pub treevault_version: String,
    /// False if anything selected was not stored or the scan was incomplete.
    pub complete: bool,
    pub files: usize,
    pub stored_bytes: u64,
    pub objects: Vec<ObjectRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestWorktree {
    pub path: String,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub detached: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub worktree: usize,
    pub path: String,
    pub size: u64,
    /// SHA-256 of the plaintext file.
    pub sha256: String,
    pub blob: String,
    pub category: Category,
    pub importance: Importance,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedItem {
    pub worktree: usize,
    pub path: String,
    pub reason: String,
}

/// The encrypted manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub id: String,
    pub created: String,
    pub treevault_version: String,
    pub repository_root: String,
    pub complete: bool,
    pub scan_complete: bool,
    pub min_importance: Importance,
    pub max_file_size: u64,
    pub worktrees: Vec<ManifestWorktree>,
    pub entries: Vec<ManifestEntry>,
    pub skipped: Vec<SkippedItem>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub all: bool,
    pub min_importance: Importance,
    pub max_file_size: u64,
    pub allow_broad_root: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions {
            all: false,
            min_importance: Importance::Medium,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            allow_broad_root: false,
        }
    }
}

// ---------------------------------------------------------------------- plan

#[derive(Debug, Clone)]
pub struct Candidate {
    pub worktree: usize,
    pub abs: PathBuf,
    pub rel: String,
    pub size: Option<u64>,
    pub category: Category,
    pub importance: Importance,
    pub origin: Origin,
}

#[derive(Debug)]
pub struct Plan {
    pub scan: ScanReport,
    pub candidates: Vec<Candidate>,
    /// Selected items that cannot be stored (with the reason). Never silent.
    pub skipped: Vec<SkippedItem>,
}

/// Decide what a snapshot would store, without reading any file contents.
///
/// Selected: files rated at least `min_importance`. Generated directories are
/// never selected. Tracked changes are not included (Git can protect those by
/// committing).
pub fn plan(cwd: &Path, opts: &CreateOptions, ctx: &ScanContext) -> Result<Plan, Error> {
    let scan = scan::scan(
        cwd,
        &ScanOptions {
            all: opts.all,
            allow_broad_root: opts.allow_broad_root,
        },
        ctx,
    )?;
    if let Some(i) = scan.interrupted {
        return Err(Error::Interrupted(i));
    }
    let mut candidates = Vec::new();
    let mut skipped = Vec::new();
    for (wt, w) in scan.worktrees.iter().enumerate() {
        for f in &w.findings {
            if f.category == Category::Generated || f.importance < opts.min_importance {
                continue;
            }
            let mut skip = |reason: &str| {
                skipped.push(SkippedItem {
                    worktree: wt,
                    path: f.path.clone(),
                    reason: reason.to_string(),
                });
            };
            match f.kind {
                EntryKind::Directory => {
                    skip("nested Git repository or directory: not copied by this version")
                }
                EntryKind::Symlink => skip("symbolic link or junction: not followed or copied"),
                EntryKind::Other => skip("not a regular file: not copied"),
                EntryKind::File if f.path_lossy => {
                    skip("file name is not valid UTF-8: not supported by this version")
                }
                EntryKind::File if f.size_bytes.is_some_and(|s| s > opts.max_file_size) => {
                    skip("larger than --max-file-size")
                }
                EntryKind::File => candidates.push(Candidate {
                    worktree: wt,
                    abs: w
                        .info
                        .fs_path
                        .join(pathutil::bytes_to_path(f.path.as_bytes())),
                    rel: f.path.clone(),
                    size: f.size_bytes,
                    category: f.category,
                    importance: f.importance,
                    origin: f.origin,
                }),
            }
        }
    }
    Ok(Plan {
        scan,
        candidates,
        skipped,
    })
}

// -------------------------------------------------------------------- create

#[derive(Debug, Clone, Serialize)]
pub struct CreateReport {
    pub id: String,
    pub vault: String,
    pub created: String,
    /// True only if every selected item was stored and the scan was complete.
    pub complete: bool,
    /// Always true for a returned report: written objects were re-read and their
    /// SHA-256 matched the index. This is an integrity check only.
    pub integrity_checked: bool,
    /// Always false: snapshots are not signed, so nothing proves who created them.
    pub sender_authenticated: bool,
    pub files_stored: usize,
    pub plaintext_bytes: u64,
    pub stored_bytes: u64,
    pub skipped: Vec<SkippedItem>,
    pub issues: Vec<String>,
    pub repository_root: String,
    pub worktrees: usize,
}

enum Failure {
    /// This one file could not be stored; the snapshot continues but is incomplete.
    Skip(String),
    /// The vault could not be written; abort the snapshot.
    Fatal(Error),
}

struct Stored {
    entry: ManifestEntry,
    object: ObjectRef,
    changed: bool,
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    !is_link_like(b) && a.len() == b.len()
}

pub(crate) fn open_new_secret(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn store_file(
    blob_dir: &Path,
    n: usize,
    c: &Candidate,
    recipient: &age::pq::Recipient,
    max: u64,
) -> Result<Stored, Failure> {
    let skip = |m: String| Failure::Skip(m);
    let meta =
        fs::symlink_metadata(&c.abs).map_err(|e| skip(format!("cannot read metadata: {e}")))?;
    if is_link_like(&meta) || !meta.is_file() {
        return Err(skip(
            "no longer a regular file (changed since the scan): not copied".into(),
        ));
    }
    if meta.len() > max {
        return Err(skip("larger than --max-file-size".into()));
    }
    let file = crate::safeopen::open_regular_file(&c.abs)
        .map_err(|e| skip(format!("cannot open: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| skip(format!("cannot read metadata: {e}")))?;
    if !opened.is_file() || !same_file(&meta, &opened) {
        return Err(skip("changed while being opened: not copied".into()));
    }

    let name = format!("{n:06}.age");
    let path = blob_dir.join(&name);
    let out = open_new_secret(&path).map_err(|e| {
        Failure::Fatal(Error::Io {
            context: format!("cannot create {}", path.display()),
            source: e,
        })
    })?;
    // `take(max + 1)` bounds the read even if the file grows while we copy it.
    let reader = BufReader::new(file).take(max.saturating_add(1));
    let result = crypto::encrypt_stream(recipient, reader, BufWriter::new(out));
    let (plain, cipher, writer) = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&path);
            return Err(skip(format!("could not be encrypted into the vault: {e}")));
        }
    };
    if plain.len > max {
        let _ = fs::remove_file(&path);
        return Err(skip("grew beyond --max-file-size while being read".into()));
    }
    let file = writer.into_inner().map_err(|e| {
        Failure::Fatal(Error::Io {
            context: format!("cannot flush {}", path.display()),
            source: e.into_error(),
        })
    })?;
    file.sync_all().map_err(|e| {
        Failure::Fatal(Error::Io {
            context: format!("cannot sync {}", path.display()),
            source: e,
        })
    })?;
    Ok(Stored {
        changed: plain.len != meta.len(),
        entry: ManifestEntry {
            worktree: c.worktree,
            path: c.rel.clone(),
            size: plain.len,
            sha256: plain.sha256,
            blob: name.clone(),
            category: c.category,
            importance: c.importance,
            origin: c.origin,
        },
        object: ObjectRef {
            name: format!("{BLOB_DIR}/{name}"),
            size: cipher.len,
            sha256: cipher.sha256,
        },
    })
}

fn new_snapshot_id() -> Result<String, Error> {
    let mut rnd = [0u8; 4];
    getrandom::fill(&mut rnd)
        .map_err(|e| Error::Internal(format!("no system randomness available: {e}")))?;
    Ok(format!(
        "{}-{}",
        timeutil::compact(timeutil::now_unix()),
        hex(&rnd)
    ))
}

fn check_vault_outside_worktrees(vault: &Vault, scan: &ScanReport) -> Result<(), Error> {
    let vault_c = fs::canonicalize(&vault.root).map_err(|e| Error::Io {
        context: format!("cannot resolve {}", vault.root.display()),
        source: e,
    })?;
    for w in &scan.worktrees {
        if let Ok(wt_c) = fs::canonicalize(&w.info.fs_path) {
            if vault_c.starts_with(&wt_c) {
                return Err(Error::Vault(format!(
                    "the vault ({}) is inside worktree {}. Use a vault outside every repository \
                     (--vault or TREEVAULT_HOME)",
                    vault.root.display(),
                    w.info.fs_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Create, verify and finalize a snapshot. Never reports success before the
/// written objects have been re-read and hash-checked.
pub fn create(
    cwd: &Path,
    vault: &Vault,
    opts: &CreateOptions,
    ctx: &mut ScanContext,
) -> Result<CreateReport, Error> {
    let plan = plan(cwd, opts, ctx)?;
    // The time limit applies to scanning; copying files is bounded by their
    // size limit and can still be cancelled with Ctrl+C.
    ctx.deadline = None;
    check_vault_outside_worktrees(vault, &plan.scan)?;

    let id = new_snapshot_id()?;
    let snapshots = vault.snapshots_dir();
    fs::create_dir_all(&snapshots).map_err(|e| Error::Io {
        context: format!("cannot create {}", snapshots.display()),
        source: e,
    })?;
    let tmp = snapshots.join(format!(".tmp-{id}"));
    let final_dir = snapshots.join(&id);
    fs::create_dir(&tmp).map_err(|e| Error::Io {
        context: format!("cannot create {}", tmp.display()),
        source: e,
    })?;

    let result = build(&tmp, &id, vault, opts, &plan, ctx);
    match result {
        Ok(report_parts) => {
            fs::rename(&tmp, &final_dir).map_err(|e| Error::Io {
                context: format!("cannot finalize snapshot {id}"),
                source: e,
            })?;
            ctx.progress.clear();
            Ok(CreateReport {
                vault: vault.root.display().to_string(),
                ..report_parts
            })
        }
        Err(e) => {
            ctx.progress.clear();
            // Only our own temporary directory is removed.
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

fn build(
    tmp: &Path,
    id: &str,
    vault: &Vault,
    opts: &CreateOptions,
    plan: &Plan,
    ctx: &ScanContext,
) -> Result<CreateReport, Error> {
    let blob_dir = tmp.join(BLOB_DIR);
    fs::create_dir(&blob_dir).map_err(|e| Error::Io {
        context: format!("cannot create {}", blob_dir.display()),
        source: e,
    })?;

    let created = timeutil::iso8601(timeutil::now_unix());
    let mut entries = Vec::new();
    let mut objects = Vec::new();
    let mut skipped = plan.skipped.clone();
    let mut issues: Vec<String> = Vec::new();
    for w in &plan.scan.worktrees {
        for i in &w.issues {
            issues.push(format!("scan ({}): {}", w.info.path, i.message));
        }
    }

    let total = plan.candidates.len();
    for (n, c) in plan.candidates.iter().enumerate() {
        if let Some(i) = ctx.interrupted() {
            return Err(Error::Interrupted(i));
        }
        ctx.progress
            .set(&format!("storing {}/{}: {}", n + 1, total, c.rel));
        match store_file(&blob_dir, n, c, &vault.recipient, opts.max_file_size) {
            Ok(s) => {
                if s.changed {
                    issues.push(format!("{}: file changed while being read", c.rel));
                }
                entries.push(s.entry);
                objects.push(s.object);
            }
            Err(Failure::Skip(reason)) => skipped.push(SkippedItem {
                worktree: c.worktree,
                path: c.rel.clone(),
                reason,
            }),
            Err(Failure::Fatal(e)) => return Err(e),
        }
    }

    let complete = plan.scan.complete && skipped.is_empty() && issues.is_empty();
    let manifest = Manifest {
        format: SNAPSHOT_FORMAT,
        id: id.to_string(),
        created: created.clone(),
        treevault_version: env!("CARGO_PKG_VERSION").to_string(),
        repository_root: plan.scan.repository_root.clone(),
        complete,
        scan_complete: plan.scan.complete,
        min_importance: opts.min_importance,
        max_file_size: opts.max_file_size,
        worktrees: plan
            .scan
            .worktrees
            .iter()
            .map(|w| ManifestWorktree {
                path: w.info.path.clone(),
                branch: w.info.branch.clone(),
                head: w.info.head.clone(),
                detached: w.info.detached,
            })
            .collect(),
        entries: entries.clone(),
        skipped: skipped.clone(),
        issues: issues.clone(),
    };
    let manifest_json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| Error::Internal(format!("manifest serialization: {e}")))?;
    let manifest_ct = crypto::encrypt_bytes(&vault.recipient, &manifest_json)?;
    write_new(&tmp.join(MANIFEST_FILE), &manifest_ct, true)?;
    let manifest_digest = crypto::sha256_reader(&manifest_ct[..]).map_err(|e| Error::Io {
        context: "cannot hash the manifest".into(),
        source: e,
    })?;
    objects.insert(
        0,
        ObjectRef {
            name: MANIFEST_FILE.to_string(),
            size: manifest_digest.len,
            sha256: manifest_digest.sha256,
        },
    );

    let stored_bytes = objects.iter().map(|o| o.size).sum();
    let index = SnapshotIndex {
        format: SNAPSHOT_FORMAT,
        id: id.to_string(),
        created: created.clone(),
        treevault_version: env!("CARGO_PKG_VERSION").to_string(),
        complete,
        files: entries.len(),
        stored_bytes,
        objects,
    };
    let index_json = serde_json::to_vec_pretty(&index)
        .map_err(|e| Error::Internal(format!("index serialization: {e}")))?;
    write_new(&tmp.join(INDEX_FILE), &index_json, false)?;

    // Final gate: re-read everything from disk and compare with the index.
    ctx.progress.set("verifying written snapshot…");
    let problems = verify_objects(tmp, &index);
    if !problems.is_empty() {
        return Err(Error::Vault(format!(
            "the written snapshot failed verification and was discarded: {}",
            problems.join("; ")
        )));
    }

    Ok(CreateReport {
        id: id.to_string(),
        vault: String::new(),
        created,
        complete,
        integrity_checked: true,
        sender_authenticated: false,
        files_stored: entries.len(),
        plaintext_bytes: entries.iter().map(|e| e.size).sum(),
        stored_bytes,
        skipped,
        issues,
        repository_root: plan.scan.repository_root.clone(),
        worktrees: plan.scan.worktrees.len(),
    })
}

// -------------------------------------------------------------- list / load

fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if meta.len() > MAX_META_BYTES {
        return Err(format!("{} is unreasonably large", path.display()));
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

pub fn read_index(dir: &Path) -> Result<SnapshotIndex, String> {
    let bytes = read_limited(&dir.join(INDEX_FILE))?;
    let index: SnapshotIndex =
        serde_json::from_slice(&bytes).map_err(|e| format!("{INDEX_FILE} is not valid: {e}"))?;
    if index.format != SNAPSHOT_FORMAT {
        return Err(format!("unsupported snapshot format {}", index.format));
    }
    Ok(index)
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotSummary {
    pub id: String,
    pub created: Option<String>,
    pub complete: Option<bool>,
    pub files: Option<usize>,
    pub stored_bytes: Option<u64>,
    /// Set when the snapshot's index could not be read; never hidden.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListReport {
    pub vault: String,
    pub snapshots: Vec<SnapshotSummary>,
    /// Leftover `.tmp-*` directories from interrupted runs (safe to delete manually).
    pub leftovers: Vec<String>,
}

/// List snapshots from their plain indexes (no passphrase needed).
pub fn list(vault: &Vault) -> Result<ListReport, Error> {
    let dir = vault.snapshots_dir();
    let mut snapshots = Vec::new();
    let mut leftovers = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| Error::Io {
        context: format!("cannot read {}", dir.display()),
        source: e,
    })?;
    for item in entries {
        let item = item.map_err(|e| Error::Io {
            context: format!("cannot read {}", dir.display()),
            source: e,
        })?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") {
            leftovers.push(name);
            continue;
        }
        if !item.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        snapshots.push(match read_index(&item.path()) {
            Ok(ix) => SnapshotSummary {
                id: ix.id,
                created: Some(ix.created),
                complete: Some(ix.complete),
                files: Some(ix.files),
                stored_bytes: Some(ix.stored_bytes),
                problem: None,
            },
            Err(p) => SnapshotSummary {
                id: name,
                created: None,
                complete: None,
                files: None,
                stored_bytes: None,
                problem: Some(p),
            },
        });
    }
    snapshots.sort_by(|a, b| a.id.cmp(&b.id));
    leftovers.sort();
    Ok(ListReport {
        vault: vault.root.display().to_string(),
        snapshots,
        leftovers,
    })
}

fn valid_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !id.starts_with('.')
}

/// Resolve `latest` or an exact id to its directory. Rejects path tricks.
pub fn resolve(vault: &Vault, id: &str) -> Result<(String, PathBuf), Error> {
    if id == "latest" {
        let report = list(vault)?;
        let newest = report
            .snapshots
            .iter()
            .rfind(|s| s.problem.is_none())
            .ok_or_else(|| Error::Vault("the vault has no snapshots".into()))?;
        return Ok((newest.id.clone(), vault.snapshots_dir().join(&newest.id)));
    }
    if !valid_snapshot_id(id) {
        return Err(Error::Vault(format!("invalid snapshot id {id:?}")));
    }
    let dir = vault.snapshots_dir().join(id);
    if !dir.is_dir() {
        return Err(Error::Vault(format!("no snapshot {id} in this vault")));
    }
    Ok((id.to_string(), dir))
}

/// Decrypt and parse a snapshot's manifest.
pub fn show(dir: &Path, identity: &age::pq::Identity) -> Result<Manifest, Error> {
    let ct = read_limited(&dir.join(MANIFEST_FILE)).map_err(Error::Vault)?;
    let plain = crypto::decrypt_bytes(identity, &ct)?;
    serde_json::from_slice(&plain)
        .map_err(|e| Error::Vault(format!("the manifest is not valid: {e}")))
}

// -------------------------------------------------------------------- verify

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub id: String,
    pub deep: bool,
    /// True only if no problem was found.
    pub ok: bool,
    pub objects_checked: usize,
    /// Files decrypted and hash-checked (deep verification only).
    pub files_checked: usize,
    pub snapshot_complete: Option<bool>,
    pub problems: Vec<String>,
}

pub(crate) fn valid_object_name(name: &str) -> bool {
    if name == MANIFEST_FILE {
        return true;
    }
    match name.strip_prefix("blobs/") {
        Some(rest) => {
            rest.len() > 4
                && rest.ends_with(".age")
                && rest[..rest.len() - 4].chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

/// Re-read every object listed in the index and compare size and SHA-256.
/// Also reports unlisted objects and a missing manifest. No passphrase needed.
pub fn verify_objects(dir: &Path, index: &SnapshotIndex) -> Vec<String> {
    let mut problems = Vec::new();
    let mut listed = BTreeSet::new();
    for obj in &index.objects {
        if !valid_object_name(&obj.name) {
            problems.push(format!("index lists an invalid object name {:?}", obj.name));
            continue;
        }
        if !listed.insert(obj.name.clone()) {
            problems.push(format!("object {} is listed twice", obj.name));
            continue;
        }
        let path = dir.join(&obj.name);
        match File::open(&path).and_then(|f| crypto::sha256_reader(BufReader::new(f))) {
            Ok(d) => {
                if d.len != obj.size {
                    problems.push(format!(
                        "{}: size {} does not match the index ({})",
                        obj.name, d.len, obj.size
                    ));
                } else if d.sha256 != obj.sha256 {
                    problems.push(format!("{}: SHA-256 does not match the index", obj.name));
                }
            }
            Err(e) => problems.push(format!("{}: cannot be read ({e})", obj.name)),
        }
    }
    if !listed.contains(MANIFEST_FILE) {
        problems.push("the index does not list manifest.age".into());
    }
    if let Ok(rd) = fs::read_dir(dir.join(BLOB_DIR)) {
        for item in rd.flatten() {
            let name = format!("{BLOB_DIR}/{}", item.file_name().to_string_lossy());
            if !listed.contains(&name) {
                problems.push(format!("{name} is present but not listed in the index"));
            }
        }
    }
    problems
}

/// Shallow verification (ciphertext hashes) and, with `identity`, deep
/// verification (decrypt every file and compare plaintext hashes).
pub fn verify(
    id: &str,
    dir: &Path,
    identity: Option<&age::pq::Identity>,
    ctx: &ScanContext,
) -> Result<VerifyReport, Error> {
    let mut report = VerifyReport {
        id: id.to_string(),
        deep: identity.is_some(),
        ok: false,
        objects_checked: 0,
        files_checked: 0,
        snapshot_complete: None,
        problems: Vec::new(),
    };
    let index = match read_index(dir) {
        Ok(ix) => ix,
        Err(p) => {
            report.problems.push(p);
            return Ok(report);
        }
    };
    report.snapshot_complete = Some(index.complete);
    if index.id != id {
        report
            .problems
            .push(format!("the index belongs to snapshot {}", index.id));
    }
    report.objects_checked = index.objects.len();
    report.problems.extend(verify_objects(dir, &index));

    if let Some(identity) = identity {
        match show(dir, identity) {
            Err(e) => report.problems.push(format!("manifest: {e}")),
            Ok(manifest) => {
                if manifest.id != index.id {
                    report
                        .problems
                        .push("the manifest belongs to another snapshot".into());
                }
                if manifest.entries.len() != index.files {
                    report.problems.push(format!(
                        "the manifest lists {} files but the index says {}",
                        manifest.entries.len(),
                        index.files
                    ));
                }
                let listed: BTreeSet<&str> =
                    index.objects.iter().map(|o| o.name.as_str()).collect();
                let mut referenced = BTreeSet::new();
                for e in &manifest.entries {
                    if let Some(i) = ctx.interrupted() {
                        return Err(Error::Interrupted(i));
                    }
                    let obj = format!("{BLOB_DIR}/{}", e.blob);
                    referenced.insert(obj.clone());
                    if !valid_object_name(&obj) || !listed.contains(obj.as_str()) {
                        report
                            .problems
                            .push(format!("{}: blob {} is not in the index", e.path, e.blob));
                        continue;
                    }
                    let opened = File::open(dir.join(&obj)).map_err(|e| e.to_string());
                    let outcome = opened.and_then(|f| {
                        crypto::decrypt_stream(identity, BufReader::new(f), std::io::sink())
                            .map_err(|e| e.to_string())
                    });
                    match outcome {
                        Ok(d) if d.len == e.size && d.sha256 == e.sha256 => {
                            report.files_checked += 1
                        }
                        Ok(_) => report.problems.push(format!(
                            "{}: decrypted content does not match the manifest hash",
                            e.path
                        )),
                        Err(msg) => report.problems.push(format!("{}: {msg}", e.path)),
                    }
                }
                for o in &index.objects {
                    if o.name != MANIFEST_FILE && !referenced.contains(&o.name) {
                        report
                            .problems
                            .push(format!("{} is not referenced by the manifest", o.name));
                    }
                }
            }
        }
    }
    report.ok = report.problems.is_empty();
    Ok(report)
}

// ------------------------------------------------------------------ dry run

#[derive(Debug, Clone, Serialize)]
pub struct PlanFile {
    pub worktree: usize,
    pub path: String,
    pub size_bytes: Option<u64>,
    pub category: Category,
    pub importance: Importance,
    pub origin: Origin,
}

/// What `snapshot create --dry-run` reports. No file contents were read.
#[derive(Debug, Clone, Serialize)]
pub struct PlanReport {
    pub dry_run: bool,
    pub repository_root: String,
    pub scan_complete: bool,
    pub min_importance: Importance,
    pub worktrees: usize,
    pub would_store: Vec<PlanFile>,
    pub plaintext_bytes: u64,
    pub skipped: Vec<SkippedItem>,
}

impl Plan {
    pub fn report(&self, opts: &CreateOptions) -> PlanReport {
        PlanReport {
            dry_run: true,
            repository_root: self.scan.repository_root.clone(),
            scan_complete: self.scan.complete,
            min_importance: opts.min_importance,
            worktrees: self.scan.worktrees.len(),
            plaintext_bytes: self.candidates.iter().filter_map(|c| c.size).sum(),
            would_store: self
                .candidates
                .iter()
                .map(|c| PlanFile {
                    worktree: c.worktree,
                    path: c.rel.clone(),
                    size_bytes: c.size,
                    category: c.category,
                    importance: c.importance,
                    origin: c.origin,
                })
                .collect(),
            skipped: self.skipped.clone(),
        }
    }
}
