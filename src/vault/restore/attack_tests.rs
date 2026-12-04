//! Deterministic adversarial tests for the capability-based restore write path.
//!
//! Each attack changes the filesystem at an exact moment (through the `Interference` seam),
//! so the races are reproducible. Every scenario runs against the real capability backend and,
//! where it demonstrates a breach, against the TEST-ONLY path-based backend that reproduces the
//! old vulnerable behaviour: that is the mutation test, proving the tests would notice if the
//! capability protection were bypassed. Only disposable temporary directories are used.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;

use super::*;
use crate::model::{Category, Importance, Origin};
use crate::vault::snapshot::{ManifestWorktree, SnapshotIndex, SNAPSHOT_FORMAT};
use crate::vault::Vault;

const ID: &str = "20260101T000000Z-attacktest";

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    dest: PathBuf,
    outside: PathBuf,
    snap: PathBuf,
    identity: age::pq::Identity,
}

/// Build a vault and a snapshot by hand (no Git needed) holding `files`.
fn fixture(files: &[(&str, &[u8])]) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let pass = SecretString::from("an attack test passphrase".to_string());
    let vault = Vault::init(&root.join("vault"), &pass, Some(10)).unwrap();
    let identity = vault.unlock(&pass).unwrap();

    let snap = root.join("snapshot");
    fs::create_dir_all(snap.join("blobs")).unwrap();
    let mut entries = Vec::new();
    let mut objects = Vec::new();
    for (i, (path, bytes)) in files.iter().enumerate() {
        let blob = format!("{i:06}.age");
        let file = fs::File::create(snap.join("blobs").join(&blob)).unwrap();
        let (plain, cipher, _) = crypto::encrypt_stream(&vault.recipient, *bytes, file).unwrap();
        entries.push(ManifestEntry {
            worktree: 0,
            path: (*path).to_string(),
            size: plain.len,
            sha256: plain.sha256,
            blob: blob.clone(),
            category: Category::Other,
            importance: Importance::High,
            origin: Origin::Ignored,
        });
        objects.push(ObjectRef {
            name: format!("blobs/{blob}"),
            size: cipher.len,
            sha256: cipher.sha256,
        });
    }
    let manifest = Manifest {
        format: SNAPSHOT_FORMAT,
        id: ID.to_string(),
        created: "2026-01-01T00:00:00Z".to_string(),
        treevault_version: "test".to_string(),
        repository_root: "repo".to_string(),
        complete: true,
        scan_complete: true,
        min_importance: Importance::Medium,
        max_file_size: 1 << 20,
        worktrees: vec![ManifestWorktree {
            path: "repo".to_string(),
            branch: None,
            head: None,
            detached: false,
        }],
        entries,
        skipped: Vec::new(),
        issues: Vec::new(),
    };
    let sealed =
        crypto::encrypt_bytes(&vault.recipient, &serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::write(snap.join("manifest.age"), &sealed).unwrap();
    let digest = crypto::sha256_reader(&sealed[..]).unwrap();
    objects.insert(
        0,
        ObjectRef {
            name: "manifest.age".to_string(),
            size: digest.len,
            sha256: digest.sha256,
        },
    );
    let index = SnapshotIndex {
        format: SNAPSHOT_FORMAT,
        id: ID.to_string(),
        created: "2026-01-01T00:00:00Z".to_string(),
        treevault_version: "test".to_string(),
        complete: true,
        files: files.len(),
        stored_bytes: objects.iter().map(|o| o.size).sum(),
        objects,
    };
    fs::write(
        snap.join("snapshot.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();

    let dest = root.join("dest");
    let outside = root.join("outside");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside).unwrap();
    Fx {
        _tmp: tmp,
        root,
        dest,
        outside,
        snap,
        identity,
    }
}

/// A probe that performs one filesystem action the first time `on`/`rel` is reached.
struct Attack<'a> {
    on: Stage,
    rel: &'a str,
    skip_policy: bool,
    fired: Cell<bool>,
    action: Box<dyn Fn() + 'a>,
}

impl<'a> Attack<'a> {
    fn new(on: Stage, rel: &'a str, action: impl Fn() + 'a) -> Self {
        Attack {
            on,
            rel,
            skip_policy: false,
            fired: Cell::new(false),
            action: Box::new(action),
        }
    }
    fn nothing() -> Self {
        Attack::new(Stage::AfterPlace, "<never>", || {})
    }
}

impl Interference for Attack<'_> {
    fn at(&self, stage: Stage, rel: &str) {
        if stage == self.on && rel == self.rel && !self.fired.replace(true) {
            (self.action)();
        }
    }
    fn skip_link_policy(&self) -> bool {
        self.skip_policy
    }
}

fn run(
    fx: &Fx,
    backend: Backend,
    probe: &dyn Interference,
    ctx: &ScanContext,
    dry: bool,
) -> RestoreReport {
    let opts = RestoreOptions {
        to: Some(fx.dest.clone()),
        dry_run: dry,
        ..RestoreOptions::default()
    };
    restore_inner(
        &fx.root,
        ID,
        &fx.snap,
        &fx.identity,
        &opts,
        ctx,
        backend,
        probe,
    )
    .unwrap()
}

/// Directory (junction on Windows, symlink elsewhere) pointing at `target`.
fn make_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

/// Every regular file below `dir`, never descending into links.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if crate::discover::is_link_like(&m) {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn temp_leftovers(dir: &Path) -> Vec<PathBuf> {
    files_under(dir)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".treevault-restore-"))
        })
        .collect()
}

fn quiet_ctx() -> ScanContext {
    ScanContext::default()
}

// ---------------------------------------------------------------------------- tests

/// Replace a parent directory with a link pointing OUTSIDE, after the engine has inspected and
/// opened it but before it writes. Returns (report, attack applied).
fn parent_swap(rel: &str, swap_dir: &str, backend: Backend) -> (Fx, RestoreReport, bool) {
    let fx = fixture(&[(rel, b"payload bytes".as_slice())]);
    let swap = swap_dir.split('/').fold(fx.dest.clone(), |p, c| p.join(c));
    fs::create_dir_all(rel_parent(&fx.dest, rel)).unwrap();
    let moved = swap.with_file_name(format!(
        "{}.moved",
        swap.file_name().unwrap().to_string_lossy()
    ));
    let applied = Cell::new(false);
    let outside = fx.outside.clone();
    let attack = Attack::new(Stage::ParentsReady, rel, || {
        // Replace the directory with a link that points outside the destination. (On Windows
        // the OS refuses to rename a directory that is held open, so under the capability
        // backend this may legitimately fail; the path-based backend holds no handle.)
        if fs::rename(&swap, &moved).is_ok() {
            // A competent attacker also mirrors the rest of the directory chain behind the link.
            let swapped = swap_dir.split('/').count();
            let parents: Vec<&str> = rel.split('/').collect();
            let mut mirrored = outside.clone();
            for c in &parents[swapped..parents.len() - 1] {
                mirrored.push(c);
            }
            fs::create_dir_all(&mirrored).unwrap();
            applied.set(make_dir_link(&swap, &outside));
        }
    });
    let report = run(&fx, backend, &attack, &quiet_ctx(), false);
    (fx, report, applied.get())
}

fn rel_parent(dest: &Path, rel: &str) -> PathBuf {
    let mut p = dest.to_path_buf();
    let comps: Vec<&str> = rel.split('/').collect();
    for c in &comps[..comps.len() - 1] {
        p.push(c);
    }
    p
}

#[test]
fn parent_directory_substitution_is_contained_and_detected_when_bypassed() {
    for (rel, swap_dir) in [("docs/a.txt", "docs"), ("a/b/c/file.txt", "a/b")] {
        // Protected: nothing may land outside, whether or not the swap could be applied.
        let (fx, report, applied) = parent_swap(rel, swap_dir, Backend::Capability);
        eprintln!(
            "capability / {rel}: swap applied = {applied}; status = {:?}",
            report.files[0].status
        );
        // On Unix a directory that is held open can be renamed and replaced by a link, so the
        // attack MUST have been applied: otherwise "nothing escaped" would prove nothing. (On
        // Windows the OS refuses to rename an open directory, which is protection in itself.)
        #[cfg(unix)]
        assert!(
            applied,
            "the swap was not applied on Unix, so containment is unproven ({rel})"
        );
        assert!(
            files_under(&fx.outside).is_empty(),
            "capability backend wrote outside the destination: {:?}",
            files_under(&fx.outside)
        );
        assert!(
            temp_leftovers(&fx.root).is_empty(),
            "temporary file left behind"
        );

        // Mutation: the test-only path-based backend IS vulnerable to the same attack.
        let (fx, _report, applied) = parent_swap(rel, swap_dir, Backend::PathBased);
        assert!(
            applied,
            "the attack could not be set up, so the mutation proof would be vacuous"
        );
        assert!(
            !files_under(&fx.outside).is_empty(),
            "the path-based backend should have been tricked into writing outside ({rel}): \
             the adversarial test is not able to detect the vulnerability"
        );
    }
}

#[test]
fn capability_containment_holds_even_when_the_link_policy_is_skipped() {
    // A link already sits where a parent directory should be. With the policy check disabled
    // (so only the capability boundary is left), a write must still not escape.
    for backend in [Backend::Capability, Backend::PathBased] {
        let fx = fixture(&[("docs/a.txt", b"payload".as_slice())]);
        assert!(make_dir_link(&fx.dest.join("docs"), &fx.outside));
        let mut attack = Attack::nothing();
        attack.skip_policy = true;
        let report = run(&fx, backend, &attack, &quiet_ctx(), false);
        let escaped = !files_under(&fx.outside).is_empty();
        match backend {
            Backend::Capability => {
                assert!(
                    !escaped,
                    "capability boundary alone failed to contain the write"
                );
                assert_ne!(report.files[0].status, Status::Restored);
            }
            Backend::PathBased => assert!(
                escaped,
                "mutation: without the policy check AND without capabilities the write must escape"
            ),
        }
    }
}

#[test]
fn the_link_policy_still_blocks_on_its_own() {
    // Defence in depth: the policy check refuses a linked parent even before any write.
    let fx = fixture(&[("docs/a.txt", b"payload".as_slice())]);
    assert!(make_dir_link(&fx.dest.join("docs"), &fx.outside));
    let report = run(
        &fx,
        Backend::Capability,
        &Attack::nothing(),
        &quiet_ctx(),
        false,
    );
    assert_eq!(report.files[0].status, Status::Blocked);
    assert!(files_under(&fx.outside).is_empty());
}

#[test]
fn concurrent_directory_renames_never_write_outside_the_destination() {
    // Rename the parent to another name inside the destination.
    let fx = fixture(&[("docs/a.txt", b"payload".as_slice())]);
    fs::create_dir_all(fx.dest.join("docs")).unwrap();
    let (from, to) = (fx.dest.join("docs"), fx.dest.join("elsewhere"));
    let attack = Attack::new(Stage::ParentsReady, "docs/a.txt", || {
        let _ = fs::rename(&from, &to);
    });
    let report = run(&fx, Backend::Capability, &attack, &quiet_ctx(), false);
    assert!(files_under(&fx.outside).is_empty());
    let found = files_under(&fx.dest);
    assert_eq!(
        found.len(),
        1,
        "exactly one restored file inside the destination: {found:?} ({report:?})"
    );
    assert!(temp_leftovers(&fx.root).is_empty());

    // Rename the destination root itself and put a fresh empty directory in its place. The
    // handle refers to the directory object that was opened, so the file lands in the moved
    // directory and the fresh directory (and everything outside) stays empty.
    let fx = fixture(&[("docs/a.txt", b"payload".as_slice())]);
    fs::create_dir_all(fx.dest.join("docs")).unwrap();
    let moved_root = fx.root.join("dest.moved");
    let (dest, moved) = (fx.dest.clone(), moved_root.clone());
    let applied = Cell::new(false);
    let attack = Attack::new(Stage::ParentsReady, "docs/a.txt", || {
        if fs::rename(&dest, &moved).is_ok() {
            applied.set(fs::create_dir(&dest).is_ok());
        }
    });
    let _ = run(&fx, Backend::Capability, &attack, &quiet_ctx(), false);
    eprintln!("capability / root rename: applied = {}", applied.get());
    #[cfg(unix)]
    assert!(
        applied.get(),
        "the root rename was not applied on Unix, so the assertions below prove nothing"
    );
    assert!(files_under(&fx.outside).is_empty());
    if applied.get() {
        assert!(
            files_under(&fx.dest).is_empty(),
            "the replacement directory must stay empty"
        );
        assert_eq!(
            files_under(&moved_root).len(),
            1,
            "the file follows the opened directory object"
        );
    }
    assert!(temp_leftovers(&fx.root).is_empty());
}

#[test]
fn a_file_created_concurrently_is_never_clobbered() {
    let fx = fixture(&[("x.txt", b"restored data".as_slice())]);
    let target = fx.dest.join("x.txt");
    let attack = Attack::new(Stage::BeforePlace, "x.txt", || {
        fs::write(&target, b"user data").unwrap();
    });
    let report = run(&fx, Backend::Capability, &attack, &quiet_ctx(), false);
    assert_eq!(report.files[0].status, Status::Conflict);
    assert_eq!(fs::read(fx.dest.join("x.txt")).unwrap(), b"user data");
    assert!(
        temp_leftovers(&fx.root).is_empty(),
        "the staged temporary file must be cleaned up"
    );
}

#[test]
fn a_substituted_temporary_file_is_detected_and_reported() {
    let fx = fixture(&[("x.txt", b"restored data".as_slice())]);
    let dest = fx.dest.clone();
    let attack = Attack::new(Stage::BeforePlace, "x.txt", || {
        for e in fs::read_dir(&dest).unwrap().flatten() {
            if e.file_name()
                .to_string_lossy()
                .starts_with(".treevault-restore-")
            {
                fs::write(e.path(), b"attacker-chosen content").unwrap();
            }
        }
    });
    let report = run(&fx, Backend::Capability, &attack, &quiet_ctx(), false);
    assert_eq!(report.files[0].status, Status::Failed, "{report:?}");
    assert!(report.files[0]
        .detail
        .as_deref()
        .unwrap()
        .contains("changed while being placed"));
    assert!(
        !report.ok,
        "a substituted file must never be reported as a success"
    );
    assert!(temp_leftovers(&fx.root).is_empty());
}

#[test]
fn cancellation_stops_cleanly_without_leftovers() {
    let fx = fixture(&[
        ("a.txt", b"one".as_slice()),
        ("b.txt", b"two".as_slice()),
        ("c.txt", b"three".as_slice()),
    ]);
    let ctx = quiet_ctx();
    let flag = ctx.cancel.clone();
    let attack = Attack::new(Stage::AfterPlace, "a.txt", move || {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let report = run(&fx, Backend::Capability, &attack, &ctx, false);
    assert_eq!(report.interrupted, Some(Interrupt::Cancelled));
    assert_eq!(report.restored, 1);
    assert_eq!(report.not_attempted, 2);
    assert_eq!(fs::read(fx.dest.join("a.txt")).unwrap(), b"one");
    assert!(!fx.dest.join("b.txt").exists() && !fx.dest.join("c.txt").exists());
    assert!(temp_leftovers(&fx.root).is_empty());
}

#[test]
fn a_link_at_the_destination_file_name_is_never_followed_or_replaced() {
    let fx = fixture(&[("x.txt", b"restored data".as_slice())]);
    assert!(make_dir_link(&fx.dest.join("x.txt"), &fx.outside));
    let report = run(
        &fx,
        Backend::Capability,
        &Attack::nothing(),
        &quiet_ctx(),
        false,
    );
    assert_eq!(report.files[0].status, Status::Blocked);
    assert!(files_under(&fx.outside).is_empty());
}

#[test]
fn normal_nested_restoration_is_byte_for_byte() {
    let big: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect();
    let fx = fixture(&[
        ("a/b/c/deep.bin", big.as_slice()),
        ("top.txt", b"top level".as_slice()),
        ("dir with space/файл.txt", "unicode".as_bytes()),
    ]);
    let report = run(
        &fx,
        Backend::Capability,
        &Attack::nothing(),
        &quiet_ctx(),
        false,
    );
    assert!(report.ok, "{report:?}");
    assert_eq!(report.restored, 3);
    assert_eq!(fs::read(fx.dest.join("a/b/c/deep.bin")).unwrap(), big);
    assert_eq!(fs::read(fx.dest.join("top.txt")).unwrap(), b"top level");
    assert_eq!(
        fs::read(fx.dest.join("dir with space/файл.txt")).unwrap(),
        "unicode".as_bytes()
    );
    assert!(temp_leftovers(&fx.root).is_empty());
    // Idempotent: a second run finds everything identical.
    let again = run(
        &fx,
        Backend::Capability,
        &Attack::nothing(),
        &quiet_ctx(),
        false,
    );
    assert_eq!(again.identical, 3);
}

#[test]
fn a_preview_of_a_missing_destination_creates_nothing() {
    let fx = fixture(&[("a/b.txt", b"payload".as_slice())]);
    fs::remove_dir(&fx.dest).unwrap();
    let report = run(
        &fx,
        Backend::Capability,
        &Attack::nothing(),
        &quiet_ctx(),
        true,
    );
    assert_eq!(report.files[0].status, Status::WouldRestore);
    assert!(!fx.dest.exists());
}

#[test]
fn superscript_digit_device_names_are_refused_on_windows() {
    for p in [
        "COM\u{b9}",
        "lpt\u{b2}.txt",
        "dir/COM\u{b3}",
        "conin$",
        "COM0",
        "NUL .txt",
    ] {
        assert_eq!(safe_components(p).is_err(), cfg!(windows), "{p:?}");
    }
}
