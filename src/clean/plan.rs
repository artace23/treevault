//! The cleanup planner: decides which files a protected cleanup COULD remove.
//!
//! **This module never modifies, moves or deletes anything.** It reads the contents of each
//! eligible file once, only to compute a SHA-256 (nothing is printed or stored), and records
//! the file's identity from the open handle.
//!
//! Selection is deliberately conservative and fails closed:
//! - only regular files that Git reports as untracked or ignored are eligible;
//! - the index is consulted independently (`git ls-files --cached`, compared
//!   case-insensitively); if it cannot be listed completely, NOTHING is eligible;
//! - links, junctions, special files, directories (nested repositories, generated
//!   directories), non-UTF-8 names, unsafe paths, `.git`, hard-linked files, files larger than
//!   the backup limit, and anything inside the vault are excluded, each with a reason;
//! - any file that changes while being hashed is excluded.
//!
//! The plan is immutable once built: its fields are not writable from outside this crate, and
//! `plan_id` is a SHA-256 over everything a later step would rely on.

use std::collections::HashSet;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::identity::{self, FileIdentity, PlatformSupport};
use crate::context::ScanContext;
use crate::discover::is_link_like;
use crate::error::Error;
use crate::git;
use crate::model::{Category, EntryKind, Finding, Importance, Origin, SCHEMA_VERSION};
use crate::pathutil;
use crate::scan::{self, ScanOptions};
use crate::vault::crypto;
use crate::vault::restore::safe_components;

/// Same limit as `snapshot create`: a file too large to back up is never deletable.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// What the user asked to clean.
#[derive(Debug, Clone)]
pub enum Selection {
    /// Every eligible file (the default preview).
    All,
    /// Only these repository-relative paths (never directories).
    Files(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct CleanOptions {
    pub selection: Selection,
    /// Plan across every worktree instead of the current one.
    pub all_worktrees: bool,
    pub max_file_size: u64,
    pub allow_broad_root: bool,
    /// Files inside this directory are never eligible.
    pub vault_root: Option<PathBuf>,
}

impl Default for CleanOptions {
    fn default() -> Self {
        CleanOptions {
            selection: Selection::All,
            all_worktrees: false,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            allow_broad_root: false,
            vault_root: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The file is in the Git index.
    Tracked,
    /// The index could not be listed completely, so tracking cannot be ruled out.
    TrackingUnknown,
    GitMetadata,
    UnsafePath,
    Symlink,
    /// A directory entry (nested repository or generated directory): never removed.
    Directory,
    NotRegularFile,
    NonUtf8Name,
    TooLarge,
    /// More than one directory entry names this file object.
    HardLinked,
    InsideVault,
    Unreadable,
    ChangedWhileHashing,
    /// `--file` named something the scan does not list as an untracked or ignored file.
    NotListed,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Reason::Tracked => "tracked by Git",
            Reason::TrackingUnknown => "Git tracking status could not be verified",
            Reason::GitMetadata => "Git metadata",
            Reason::UnsafePath => "unsafe path",
            Reason::Symlink => "symbolic link or junction",
            Reason::Directory => "directory (never removed)",
            Reason::NotRegularFile => "not a regular file",
            Reason::NonUtf8Name => "name is not valid UTF-8",
            Reason::TooLarge => "larger than the backup size limit",
            Reason::HardLinked => "has more than one hard link",
            Reason::InsideVault => "inside the vault",
            Reason::Unreadable => "could not be read",
            Reason::ChangedWhileHashing => "changed while being inspected",
            Reason::NotListed => "not an untracked or ignored file",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedFile {
    pub worktree: usize,
    pub path: String,
    pub size: u64,
    /// SHA-256 of the file contents when it was planned.
    pub sha256: String,
    pub identity: FileIdentity,
    pub category: Category,
    pub importance: Importance,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize)]
pub struct Excluded {
    pub worktree: usize,
    pub path: String,
    pub reason: Reason,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanWorktree {
    pub index: usize,
    pub path: String,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub detached: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Totals {
    pub files: usize,
    pub bytes: u64,
    pub excluded: usize,
}

/// An immutable cleanup plan. Building one deletes nothing.
#[derive(Debug, Clone, Serialize)]
pub struct CleanPlan {
    pub(crate) schema_version: u32,
    pub(crate) treevault_version: &'static str,
    /// Always `"preview"` in this version.
    pub(crate) mode: &'static str,
    /// SHA-256 over the repository, worktrees and every planned file (path, size, hash,
    /// identity). A later step must present the same id.
    pub(crate) plan_id: String,
    pub(crate) repository_root: String,
    /// `all` or `files`.
    pub(crate) selection: &'static str,
    pub(crate) scope: &'static str,
    /// False if the scan or any Git listing was incomplete. An incomplete plan could never
    /// authorize deletion.
    pub(crate) complete: bool,
    pub(crate) platform: PlatformSupport,
    pub(crate) worktrees: Vec<PlanWorktree>,
    pub(crate) files: Vec<PlannedFile>,
    pub(crate) excluded: Vec<Excluded>,
    pub(crate) issues: Vec<String>,
    pub(crate) totals: Totals,
}

impl CleanPlan {
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }
    pub fn complete(&self) -> bool {
        self.complete
    }
    pub fn files(&self) -> &[PlannedFile] {
        &self.files
    }
    pub fn excluded(&self) -> &[Excluded] {
        &self.excluded
    }
    pub fn totals(&self) -> &Totals {
        &self.totals
    }
    pub fn issues(&self) -> &[String] {
        &self.issues
    }
    pub fn platform(&self) -> &PlatformSupport {
        &self.platform
    }
    pub fn repository_root(&self) -> &str {
        &self.repository_root
    }
    pub fn worktrees(&self) -> &[PlanWorktree] {
        &self.worktrees
    }
}

/// Everything the plan id commits to.
#[derive(Serialize)]
struct IdInput<'a> {
    repository_root: &'a str,
    worktrees: &'a [PlanWorktree],
    files: &'a [PlannedFile],
}

fn compute_plan_id(
    root: &str,
    worktrees: &[PlanWorktree],
    files: &[PlannedFile],
) -> Result<String, Error> {
    let bytes = serde_json::to_vec(&IdInput {
        repository_root: root,
        worktrees,
        files,
    })
    .map_err(|e| Error::Internal(format!("plan serialization: {e}")))?;
    let digest = crypto::sha256_reader(&bytes[..]).map_err(|e| Error::Io {
        context: "cannot hash the plan".into(),
        source: e,
    })?;
    Ok(digest.sha256)
}

// ------------------------------------------------------------------ checks

fn lower(path: &str) -> String {
    path.to_lowercase()
}

fn tracked_set(
    worktree: &Path,
    ctx: &ScanContext,
    label: &str,
    issues: &mut Vec<String>,
) -> Result<Option<HashSet<String>>, Error> {
    match git::tracked_paths(worktree, ctx) {
        Ok((raw, truncated, warnings)) => {
            if truncated || warnings.is_some() {
                issues.push(format!(
                    "{label}: Git's list of tracked files was incomplete{}; no file in this \
                     worktree can be planned",
                    warnings.map(|w| format!(" ({w})")).unwrap_or_default()
                ));
                return Ok(None);
            }
            Ok(Some(
                raw.iter().map(|p| lower(&pathutil::display(p).0)).collect(),
            ))
        }
        Err(e @ Error::Interrupted(_)) => Err(e),
        Err(e) => {
            issues.push(format!(
                "{label}: could not list tracked files ({e}); no file in this worktree can be planned"
            ));
            Ok(None)
        }
    }
}

fn inside_vault(abs: &Path, vault: Option<&Path>) -> bool {
    let Some(vault) = vault else { return false };
    // Canonicalising the PARENT keeps this about where the file lives, not about a link
    // the file itself might be (links are excluded before this point).
    let resolved = abs
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .map(|p| p.join(abs.file_name().unwrap_or_default()));
    resolved.is_some_and(|r| r.starts_with(vault))
}

/// Inspect and hash one candidate file. Never writes.
fn fingerprint(abs: &Path, max: u64) -> Result<(FileIdentity, String), (Reason, String)> {
    let lst = fs::symlink_metadata(abs)
        .map_err(|e| (Reason::Unreadable, format!("cannot read metadata: {e}")))?;
    if is_link_like(&lst) {
        return Err((
            Reason::Symlink,
            "changed since the scan: now a link".to_string(),
        ));
    }
    if !lst.is_file() {
        return Err((
            Reason::NotRegularFile,
            "changed since the scan: no longer a regular file".to_string(),
        ));
    }
    let file = crate::safeopen::open_regular_file(abs)
        .map_err(|e| (Reason::Unreadable, format!("cannot open: {e}")))?;
    let before = identity::of_open_file(&file)
        .map_err(|e| (Reason::Unreadable, format!("cannot read metadata: {e}")))?;
    let by_path = identity::of_metadata(&lst);
    if before.strong && (before.device != by_path.device || before.file_id != by_path.file_id) {
        return Err((
            Reason::ChangedWhileHashing,
            "the opened file is not the file that was inspected".to_string(),
        ));
    }
    if before.links.is_some_and(|n| n > 1) {
        return Err((
            Reason::HardLinked,
            format!(
                "{} directory entries name this file; it is never planned for removal",
                before.links.unwrap_or(0)
            ),
        ));
    }
    if before.size > max {
        return Err((
            Reason::TooLarge,
            format!("{} bytes exceeds the {max}-byte limit", before.size),
        ));
    }
    let digest = crypto::sha256_reader(BufReader::new(&file))
        .map_err(|e| (Reason::Unreadable, format!("cannot read: {e}")))?;
    let after = identity::of_open_file(&file)
        .map_err(|e| (Reason::Unreadable, format!("cannot read metadata: {e}")))?;
    if before != after || digest.len != before.size {
        return Err((
            Reason::ChangedWhileHashing,
            "size or timestamps changed while the file was being hashed".to_string(),
        ));
    }
    Ok((before, digest.sha256))
}

// -------------------------------------------------------------------- plan

fn kind_reason(kind: EntryKind, category: Category) -> Option<(Reason, String)> {
    match kind {
        EntryKind::File => None,
        EntryKind::Directory => Some((
            Reason::Directory,
            if category == Category::Generated {
                "generated directory".to_string()
            } else {
                "directory or nested repository".to_string()
            },
        )),
        EntryKind::Symlink => Some((Reason::Symlink, "never followed or removed".to_string())),
        EntryKind::Other => Some((Reason::NotRegularFile, "special file".to_string())),
    }
}

struct Ctx<'a> {
    opts: &'a CleanOptions,
    vault: Option<PathBuf>,
}

fn consider(
    cx: &Ctx<'_>,
    wt: usize,
    root: &Path,
    f: &Finding,
    tracked: Option<&HashSet<String>>,
    files: &mut Vec<PlannedFile>,
    excluded: &mut Vec<Excluded>,
) {
    let mut exclude = |reason: Reason, detail: String| {
        excluded.push(Excluded {
            worktree: wt,
            path: f.path.clone(),
            reason,
            detail,
        });
    };
    if let Some((r, d)) = kind_reason(f.kind, f.category) {
        return exclude(r, d);
    }
    if f.path_lossy {
        return exclude(
            Reason::NonUtf8Name,
            "not supported by this version".to_string(),
        );
    }
    if let Err(why) = safe_components(&f.path) {
        let reason = if why.contains(".git") {
            Reason::GitMetadata
        } else {
            Reason::UnsafePath
        };
        return exclude(reason, why);
    }
    let Some(tracked) = tracked else {
        return exclude(
            Reason::TrackingUnknown,
            "fail closed: the index could not be listed".to_string(),
        );
    };
    if tracked.contains(&lower(&f.path)) {
        return exclude(
            Reason::Tracked,
            "a file with this name (ignoring case) is in the Git index".to_string(),
        );
    }
    let abs = root.join(pathutil::bytes_to_path(f.path.as_bytes()));
    if inside_vault(&abs, cx.vault.as_deref()) {
        return exclude(
            Reason::InsideVault,
            "vault contents are never removed".into(),
        );
    }
    match fingerprint(&abs, cx.opts.max_file_size) {
        Ok((identity, sha256)) => files.push(PlannedFile {
            worktree: wt,
            path: f.path.clone(),
            size: identity.size,
            sha256,
            identity,
            category: f.category,
            importance: f.importance,
            origin: f.origin,
        }),
        Err((r, d)) => exclude(r, d),
    }
}

/// Build a cleanup plan. Read-only apart from hashing the eligible files.
pub fn plan(cwd: &Path, opts: &CleanOptions, ctx: &ScanContext) -> Result<CleanPlan, Error> {
    let scan = scan::scan(
        cwd,
        &ScanOptions {
            all: opts.all_worktrees,
            allow_broad_root: opts.allow_broad_root,
        },
        ctx,
    )?;
    if let Some(i) = scan.interrupted {
        return Err(Error::Interrupted(i));
    }
    let cx = Ctx {
        opts,
        vault: opts
            .vault_root
            .as_deref()
            .and_then(|v| fs::canonicalize(v).ok()),
    };

    let mut issues: Vec<String> = Vec::new();
    for w in &scan.worktrees {
        for i in &w.issues {
            issues.push(format!("scan ({}): {}", w.info.path, i.message));
        }
    }
    let mut files = Vec::new();
    let mut excluded = Vec::new();
    let mut worktrees = Vec::new();

    for (wt, w) in scan.worktrees.iter().enumerate() {
        if !w.scanned {
            continue;
        }
        worktrees.push(PlanWorktree {
            index: wt,
            path: w.info.path.clone(),
            branch: w.info.branch.clone(),
            head: w.info.head.clone(),
            detached: w.info.detached,
        });
        let root = &w.info.fs_path;
        let tracked = tracked_set(root, ctx, &w.info.path, &mut issues)?;
        match &opts.selection {
            Selection::All => {
                for f in &w.findings {
                    if let Some(i) = ctx.interrupted() {
                        return Err(Error::Interrupted(i));
                    }
                    ctx.progress.set(&format!("inspecting {}", f.path));
                    consider(
                        &cx,
                        wt,
                        root,
                        f,
                        tracked.as_ref(),
                        &mut files,
                        &mut excluded,
                    );
                }
            }
            Selection::Files(wanted) => {
                if !w.info.current {
                    continue;
                }
                let mut seen = HashSet::new();
                for want in wanted {
                    if !seen.insert(want.clone()) {
                        continue;
                    }
                    if let Some(i) = ctx.interrupted() {
                        return Err(Error::Interrupted(i));
                    }
                    ctx.progress.set(&format!("inspecting {want}"));
                    match w.findings.iter().find(|f| &f.path == want) {
                        Some(f) => consider(
                            &cx,
                            wt,
                            root,
                            f,
                            tracked.as_ref(),
                            &mut files,
                            &mut excluded,
                        ),
                        None => {
                            let is_tracked =
                                tracked.as_ref().is_some_and(|t| t.contains(&lower(want)));
                            let (reason, detail) = if is_tracked {
                                (Reason::Tracked, "the file is in the Git index".to_string())
                            } else if safe_components(want).is_err() {
                                let why = safe_components(want).err().unwrap_or_default();
                                let r = if why.contains(".git") {
                                    Reason::GitMetadata
                                } else {
                                    Reason::UnsafePath
                                };
                                (r, why)
                            } else {
                                (
                                    Reason::NotListed,
                                    "the scan does not list it as an untracked or ignored file \
                                     (missing, inside a generated directory, or not in this worktree)"
                                        .to_string(),
                                )
                            };
                            excluded.push(Excluded {
                                worktree: wt,
                                path: want.clone(),
                                reason,
                                detail,
                            });
                        }
                    }
                }
            }
        }
    }
    ctx.progress.clear();
    if let Some(i) = ctx.interrupted() {
        return Err(Error::Interrupted(i));
    }
    files.sort_by(|a, b| (a.worktree, &a.path).cmp(&(b.worktree, &b.path)));
    excluded.sort_by(|a, b| (a.worktree, a.reason, &a.path).cmp(&(b.worktree, b.reason, &b.path)));

    let plan_id = compute_plan_id(&scan.repository_root, &worktrees, &files)?;
    let totals = Totals {
        files: files.len(),
        bytes: files.iter().map(|f| f.size).sum(),
        excluded: excluded.len(),
    };
    Ok(CleanPlan {
        schema_version: SCHEMA_VERSION,
        treevault_version: env!("CARGO_PKG_VERSION"),
        mode: "preview",
        plan_id,
        repository_root: scan.repository_root.clone(),
        selection: match opts.selection {
            Selection::All => "all",
            Selection::Files(_) => "files",
        },
        scope: if opts.all_worktrees { "all" } else { "current" },
        complete: scan.complete && issues.is_empty(),
        platform: identity::platform_support(),
        worktrees,
        files,
        excluded,
        issues,
        totals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(path: &str, kind: EntryKind) -> Finding {
        Finding {
            path: path.to_string(),
            path_lossy: false,
            origin: Origin::Ignored,
            kind,
            category: Category::Other,
            importance: Importance::Low,
            reason: "test",
            size_bytes: Some(1),
        }
    }

    fn run(
        root: &Path,
        f: &Finding,
        tracked: Option<&HashSet<String>>,
        vault: Option<PathBuf>,
    ) -> (Vec<PlannedFile>, Vec<Excluded>) {
        let opts = CleanOptions::default();
        let cx = Ctx { opts: &opts, vault };
        let (mut files, mut excluded) = (Vec::new(), Vec::new());
        consider(&cx, 0, root, f, tracked, &mut files, &mut excluded);
        (files, excluded)
    }

    fn setup() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        dir
    }

    #[test]
    fn a_file_in_the_index_is_never_planned_even_if_the_scan_listed_it() {
        let dir = setup();
        let tracked: HashSet<String> = ["a.txt".to_string()].into();
        let (files, ex) = run(
            dir.path(),
            &finding("a.txt", EntryKind::File),
            Some(&tracked),
            None,
        );
        assert!(files.is_empty());
        assert_eq!(ex[0].reason, Reason::Tracked);
    }

    #[test]
    fn tracking_is_compared_ignoring_case() {
        let dir = setup();
        let tracked: HashSet<String> = ["a.txt".to_string()].into();
        let (files, ex) = run(
            dir.path(),
            &finding("A.TXT", EntryKind::File),
            Some(&tracked),
            None,
        );
        assert!(files.is_empty());
        assert_eq!(ex[0].reason, Reason::Tracked);
    }

    #[test]
    fn an_unverifiable_index_makes_every_file_ineligible() {
        let dir = setup();
        let (files, ex) = run(dir.path(), &finding("a.txt", EntryKind::File), None, None);
        assert!(files.is_empty());
        assert_eq!(ex[0].reason, Reason::TrackingUnknown);
    }

    #[test]
    fn an_untracked_regular_file_is_planned_with_its_hash() {
        let dir = setup();
        let tracked = HashSet::new();
        let (files, ex) = run(
            dir.path(),
            &finding("a.txt", EntryKind::File),
            Some(&tracked),
            None,
        );
        assert!(ex.is_empty(), "{ex:?}");
        assert_eq!(files[0].size, 5);
        assert_eq!(
            files[0].sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn git_metadata_and_directories_are_never_planned() {
        let dir = setup();
        let tracked = HashSet::new();
        let (f, ex) = run(
            dir.path(),
            &finding(".git/config", EntryKind::File),
            Some(&tracked),
            None,
        );
        assert!(f.is_empty());
        assert_eq!(ex[0].reason, Reason::GitMetadata);
        let (f, ex) = run(
            dir.path(),
            &finding("sub", EntryKind::Directory),
            Some(&tracked),
            None,
        );
        assert!(f.is_empty());
        assert_eq!(ex[0].reason, Reason::Directory);
    }

    #[test]
    fn a_file_replaced_by_a_directory_after_the_scan_is_excluded() {
        let dir = setup();
        fs::remove_file(dir.path().join("a.txt")).unwrap();
        fs::create_dir(dir.path().join("a.txt")).unwrap();
        let tracked = HashSet::new();
        let (f, ex) = run(
            dir.path(),
            &finding("a.txt", EntryKind::File),
            Some(&tracked),
            None,
        );
        assert!(f.is_empty());
        assert_eq!(ex[0].reason, Reason::NotRegularFile);
    }

    #[test]
    fn files_inside_the_vault_are_never_planned() {
        let dir = setup();
        let vault = fs::canonicalize(dir.path()).unwrap();
        let tracked = HashSet::new();
        let (f, ex) = run(
            dir.path(),
            &finding("a.txt", EntryKind::File),
            Some(&tracked),
            Some(vault),
        );
        assert!(f.is_empty());
        assert_eq!(ex[0].reason, Reason::InsideVault);
    }
}
