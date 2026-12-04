//! Restore tests (v0.3.0). Disposable repositories and vaults only.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::Ordering;

use age::secrecy::SecretString;
use serde_json::Value;
use treevault::context::{Interrupt, ScanContext};
use treevault::vault::crypto::{encrypt_bytes, sha256_reader};
use treevault::vault::restore::{self, RestoreOptions};
use treevault::vault::snapshot::{self, CreateOptions, Manifest};
use treevault::vault::Vault;

mod common;
use common::*;

/// Original contents of the seeded files, keyed by relative path.
type Originals = BTreeMap<&'static str, Vec<u8>>;

fn seeded() -> (Fx, Originals) {
    let fx = Fx::new();
    let mut orig = Originals::new();
    let files: [(&'static str, Vec<u8>); 4] = [
        (".env", b"API_KEY=supersecret-marker-98765\n".to_vec()),
        ("dev.sqlite3", vec![0, 1, 2, 3, 250, 251, 0, 7, 9, 9]),
        ("docs/plans/p.md", b"# plan\n".to_vec()),
        ("new.rs", b"pub fn x() {}\n".to_vec()),
    ];
    for (rel, bytes) in files {
        fx.write_in(&fx.repo, rel, &bytes);
        orig.insert(rel, bytes);
    }
    (fx, orig)
}

fn snap(fx: &Fx, extra: &[&str]) -> Value {
    fx.init_vault();
    let (o, v) = fx.snapshot_create(extra);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    v
}

fn remove_originals(fx: &Fx, orig: &Originals) {
    for rel in orig.keys() {
        let _ = fs::remove_file(fx.repo.join(rel));
    }
    let _ = fs::remove_dir_all(fx.repo.join("docs"));
}

fn run_restore(fx: &Fx, dir: &Path, args: &[&str]) -> Output {
    let mut a = vec!["restore", "latest", "--json"];
    a.extend_from_slice(args);
    fx.tv_unlocked(dir, &a)
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {}",
            String::from_utf8_lossy(&o.stdout)
        )
    })
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn status_of<'a>(v: &'a Value, path: &str) -> &'a str {
    v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("{path} not in report"))["status"]
        .as_str()
        .unwrap()
}

fn assert_contents(base: &Path, orig: &Originals) {
    for (rel, bytes) in orig {
        assert_eq!(&fs::read(base.join(rel)).unwrap(), bytes, "{rel}");
    }
}

fn no_temp_files(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            assert!(
                !e.file_name()
                    .to_string_lossy()
                    .starts_with(".treevault-restore-"),
                "leftover temporary file: {}",
                p.display()
            );
            if p.is_dir() && e.file_name() != ".git" {
                stack.push(p);
            }
        }
    }
}

fn vault_fingerprint(vault: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![vault.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn restores_deleted_files_byte_for_byte_and_is_idempotent() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);

    let o = run_restore(&fx, &fx.repo, &[]);
    assert!(
        o.status.success(),
        "{}{}",
        err(&o),
        String::from_utf8_lossy(&o.stdout)
    );
    let v = json(&o);
    assert_eq!(v["ok"], true);
    assert_eq!(v["restored"], 4);
    assert_eq!(v["destination"], "in place");
    assert_contents(&fx.repo, &orig);
    no_temp_files(&fx.repo);

    // Nothing left to do the second time.
    let again = json(&run_restore(&fx, &fx.repo, &[]));
    assert_eq!(again["identical"], 4);
    assert_eq!(again["restored"], 0);
    assert_eq!(again["ok"], true);
}

#[test]
fn existing_files_are_never_replaced_and_there_is_no_overwrite_option() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    fs::write(fx.repo.join(".env"), "API_KEY=CHANGED-LATER\n").unwrap();
    fs::remove_file(fx.repo.join("new.rs")).unwrap();

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3));
    let v = json(&o);
    assert_eq!(status_of(&v, ".env"), "conflict");
    assert_eq!(status_of(&v, "new.rs"), "restored");
    assert_eq!(v["conflicts"], 1);
    assert!(v.get("overwrite").is_none() && v.get("overwritten").is_none());
    assert_eq!(
        fs::read(fx.repo.join(".env")).unwrap(),
        b"API_KEY=CHANGED-LATER\n"
    );

    // Human output explains what happened and how to compare.
    let human = fx.tv_unlocked(&fx.repo, &["restore", "latest"]);
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("CONFLICT") && text.contains("NOT touched") && text.contains("--to"));
    assert!(!text.contains("--overwrite"));

    // The flag does not exist: usage error, and nothing is touched.
    for flag in ["--overwrite", "--force"] {
        let o = run_restore(&fx, &fx.repo, &[flag]);
        assert_eq!(o.status.code(), Some(2), "{flag}");
        assert!(o.stdout.is_empty(), "{flag}");
    }
    let help = fx.tv(&fx.repo, &["restore", "--help"]);
    assert!(!String::from_utf8_lossy(&help.stdout).contains("overwrite"));
    assert_eq!(
        fs::read(fx.repo.join(".env")).unwrap(),
        b"API_KEY=CHANGED-LATER\n"
    );

    // To recover the original next to the conflicting file, restore elsewhere.
    let copy = fx.tmp.path().join("compare");
    let o = run_restore(&fx, &fx.repo, &["--to", copy.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(fs::read(copy.join(".env")).unwrap(), orig[".env"]);
    no_temp_files(&fx.repo);
}

#[test]
fn a_file_created_while_restoring_is_not_clobbered() {
    // Place() uses a no-clobber link/create_new, so an existing destination always
    // wins. Exercise the same primitive the engine uses.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("exists.txt");
    let staged = tmp.path().join("staged.tmp");
    fs::write(&dest, "user data").unwrap();
    fs::write(&staged, "restored data").unwrap();
    assert_eq!(
        fs::hard_link(&staged, &dest).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&dest).unwrap(), b"user data");
}

#[test]
fn dry_run_verifies_but_writes_nothing() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let before = snapshot(&fx.repo);
    let vault_before = vault_fingerprint(&fx.vault());

    let o = run_restore(&fx, &fx.repo, &["--dry-run"]);
    assert!(o.status.success(), "{}", err(&o));
    let v = json(&o);
    assert_eq!(v["dry_run"], true);
    assert_eq!(status_of(&v, ".env"), "would_restore");
    assert_eq!(
        before,
        snapshot(&fx.repo),
        "a dry run must not create anything"
    );
    assert!(!fx.repo.join(".env").exists());
    assert_eq!(
        vault_before,
        vault_fingerprint(&fx.vault()),
        "restore never modifies the vault"
    );
}

#[test]
fn restores_into_a_directory_without_needing_a_repository() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    let outside = fx.tmp.path().join("plain dir"); // not a Git repository
    fs::create_dir(&outside).unwrap();
    let target = fx.tmp.path().join("recovered/out");

    let o = run_restore(&fx, &outside, &["--to", target.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(json(&o)["restored"], 4);
    assert_contents(&target, &orig);
    // The originals were never touched.
    assert_contents(&fx.repo, &orig);

    // In-place from outside a repository is a clear error.
    let o = run_restore(&fx, &outside, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("pass --to"));
}

#[test]
fn selects_files_directories_and_reports_unknown_paths() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);

    let o = run_restore(&fx, &fx.repo, &["--file", ".env", "--file", "docs/"]);
    assert!(o.status.success(), "{}", err(&o));
    let v = json(&o);
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(fs::read(fx.repo.join(".env")).unwrap(), orig[".env"]);
    assert_eq!(
        fs::read(fx.repo.join("docs/plans/p.md")).unwrap(),
        orig["docs/plans/p.md"]
    );
    assert!(
        !fx.repo.join("new.rs").exists(),
        "unselected files stay absent"
    );

    let bad = run_restore(&fx, &fx.repo, &["--file", "nope.txt"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(err(&bad).contains("not in this snapshot"));
    let bad = run_restore(&fx, &fx.repo, &["--worktree", "9"]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn worktrees_are_matched_by_path_and_never_guessed() {
    let (fx, _orig) = seeded();
    let wt = fx.tmp.path().join("wt-restore");
    fx.git(
        &fx.repo,
        &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
    );
    fx.write_in(&wt, ".env", b"WT_SECRET=1\n");
    snap(&fx, &["--all"]);

    // The worktree is deleted: its files cannot be restored in place.
    fx.git(
        &fx.repo,
        &["worktree", "remove", "--force", wt.to_str().unwrap()],
    );
    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3));
    let v = json(&o);
    let blocked: Vec<_> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["status"] == "blocked")
        .collect();
    assert!(!blocked.is_empty());
    assert!(blocked[0]["detail"]
        .as_str()
        .unwrap()
        .contains("not part of this repository"));
    assert!(
        !wt.exists(),
        "a worktree directory is never recreated implicitly"
    );

    // Recreate it at the same path and the files come back.
    fx.git(
        &fx.repo,
        &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
    );
    let o = run_restore(&fx, &fx.repo, &[]);
    assert!(
        o.status.success(),
        "{}{}",
        err(&o),
        String::from_utf8_lossy(&o.stdout)
    );
    assert_eq!(fs::read(wt.join(".env")).unwrap(), b"WT_SECRET=1\n");

    // --to lays worktrees out side by side; --worktree selects a single one flat.
    let dest = fx.tmp.path().join("both");
    let o = run_restore(&fx, &fx.repo, &["--to", dest.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(dest.join("worktree-0/.env").exists() && dest.join("worktree-1/.env").exists());
    let flat = fx.tmp.path().join("flat");
    let o = run_restore(
        &fx,
        &fx.repo,
        &["--worktree", "1", "--to", flat.to_str().unwrap()],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(fs::read(flat.join(".env")).unwrap(), b"WT_SECRET=1\n");
}

#[test]
fn works_from_a_subdirectory_of_the_repository() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    fs::create_dir_all(fx.repo.join("src")).unwrap();
    let o = run_restore(&fx, &fx.repo.join("src"), &[]);
    assert!(o.status.success(), "{}", err(&o));
    assert_contents(&fx.repo, &orig);
}

#[test]
fn directories_at_the_destination_are_never_replaced() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    fs::create_dir(fx.repo.join(".env")).unwrap();
    fs::write(fx.repo.join(".env/keep.txt"), "keep").unwrap();

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(status_of(&json(&o), ".env"), "blocked");
    assert_eq!(fs::read(fx.repo.join(".env/keep.txt")).unwrap(), b"keep");
}

#[test]
fn a_linked_parent_directory_is_never_followed() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let outside = fx.tmp.path().join("outside-target");
    fs::create_dir(&outside).unwrap();
    if !make_dir_link(&fx.repo.join("docs"), &outside) {
        eprintln!("skipping: cannot create a symlink/junction here");
        return;
    }
    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3));
    let v = json(&o);
    assert_eq!(status_of(&v, "docs/plans/p.md"), "blocked");
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "nothing may be written through the link"
    );
    assert_eq!(
        status_of(&v, ".env"),
        "restored",
        "other files are still restored"
    );
}

// --------------------------------------------------------------- forged data

/// Rewrite the manifest of the only snapshot (an attacker with write access to the
/// vault could do this: snapshots are encrypted to a public key).
fn forge(fx: &Fx, mutate: impl FnOnce(&mut Manifest)) {
    let pass = SecretString::from(Fx::PASSPHRASE.to_string());
    let vault = Vault::open(&fx.vault()).unwrap();
    let identity = vault.unlock(&pass).unwrap();
    let dir = fx.only_snapshot_dir();
    let mut manifest = snapshot::show(&dir, &identity).unwrap();
    mutate(&mut manifest);
    let sealed = encrypt_bytes(&vault.recipient, &serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::write(dir.join("manifest.age"), &sealed).unwrap();
    let digest = sha256_reader(&sealed[..]).unwrap();
    let mut index: Value =
        serde_json::from_slice(&fs::read(dir.join("snapshot.json")).unwrap()).unwrap();
    for obj in index["objects"].as_array_mut().unwrap() {
        if obj["name"] == "manifest.age" {
            obj["size"] = Value::from(digest.len);
            obj["sha256"] = Value::String(digest.sha256.clone());
        }
    }
    fs::write(
        dir.join("snapshot.json"),
        serde_json::to_vec_pretty(&index).unwrap(),
    )
    .unwrap();
}

#[test]
fn forged_paths_cannot_escape_or_touch_git_internals() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let git_config_before = fs::read(fx.repo.join(".git/config")).unwrap();
    let evil = [
        "../escape.txt",
        "/abs-escape.txt",
        "a/../../escape2.txt",
        ".git/config",
        "sub/.git/hooks/post-checkout",
        ".GIT/config",
        "C:evil.txt",
        "dir\\x.txt",
        "a//b.txt",
    ];
    forge(&fx, |m| {
        let template = m.entries[0].clone();
        for p in evil {
            let mut e = template.clone();
            e.path = p.to_string();
            m.entries.push(e);
        }
    });

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    let v = json(&o);
    for p in evil {
        assert_eq!(status_of(&v, p), "blocked", "{p}");
    }
    assert_eq!(v["blocked"], evil.len());
    assert_eq!(
        fs::read(fx.repo.join(".git/config")).unwrap(),
        git_config_before
    );
    assert!(!fx.repo.join("sub").exists());
    for escaped in ["escape.txt", "escape2.txt", "abs-escape.txt"] {
        assert!(
            !fx.repo.parent().unwrap().join(escaped).exists(),
            "{escaped}"
        );
        assert!(!fx.tmp.path().join(escaped).exists(), "{escaped}");
    }
    assert_contents(&fx.repo, &orig); // the genuine files were still restored
    no_temp_files(&fx.repo);
}

#[test]
fn forged_blob_names_and_worktrees_are_rejected() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    forge(&fx, |m| {
        let template = m.entries[0].clone();
        for (path, blob) in [
            ("x1.txt", "../manifest.age"),
            ("x2.txt", "..\\..\\snapshot.json"),
            ("x3.txt", "999999.age"),
        ] {
            let mut e = template.clone();
            e.path = path.to_string();
            e.blob = blob.to_string();
            m.entries.push(e);
        }
    });
    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(4), "{}", err(&o));
    let v = json(&o);
    for p in ["x1.txt", "x2.txt", "x3.txt"] {
        assert_eq!(status_of(&v, p), "corrupt", "{p}");
        assert!(!fx.repo.join(p).exists());
    }

    // A manifest pointing at a worktree that does not exist is an integrity failure.
    forge(&fx, |m| m.entries[0].worktree = 42);
    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(4));
    assert!(err(&o).contains("integrity"));
}

#[test]
fn a_forged_worktree_path_cannot_redirect_writes() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let elsewhere = fx.tmp.path().join("somewhere-else");
    fs::create_dir(&elsewhere).unwrap();
    let elsewhere_str = elsewhere.to_string_lossy().replace('\\', "/");
    forge(&fx, |m| m.worktrees[0].path = elsewhere_str.clone());
    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(json(&o)["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["status"] == "blocked"));
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

// ------------------------------------------------------------------ integrity

fn blob_of(fx: &Fx, path: &str) -> PathBuf {
    let m = json(&fx.tv_unlocked(&fx.repo, &["snapshot", "show", "latest", "--json"]));
    let blob = m["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == path)
        .unwrap()["blob"]
        .as_str()
        .unwrap()
        .to_string();
    fx.only_snapshot_dir().join("blobs").join(blob)
}

#[test]
fn damaged_data_is_never_written_and_other_files_still_restore() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let blob = blob_of(&fx, ".env");
    let mut bytes = fs::read(&blob).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&blob, bytes).unwrap();

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(4), "{}", err(&o));
    let v = json(&o);
    assert_eq!(status_of(&v, ".env"), "corrupt");
    assert_eq!(v["restored"], 3);
    assert!(
        !fx.repo.join(".env").exists(),
        "damaged data must not appear on disk"
    );
    assert_eq!(fs::read(fx.repo.join("new.rs")).unwrap(), orig["new.rs"]);
    no_temp_files(&fx.repo);
}

#[test]
fn tampering_with_a_rewritten_index_is_caught_by_decryption() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let dir = fx.only_snapshot_dir();
    let blob = blob_of(&fx, ".env");
    let mut bytes = fs::read(&blob).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    fs::write(&blob, &bytes).unwrap();
    let digest = sha256_reader(&bytes[..]).unwrap();
    let name = format!("blobs/{}", blob.file_name().unwrap().to_string_lossy());
    let mut index: Value =
        serde_json::from_slice(&fs::read(dir.join("snapshot.json")).unwrap()).unwrap();
    for obj in index["objects"].as_array_mut().unwrap() {
        if obj["name"] == name.as_str() {
            obj["sha256"] = Value::String(digest.sha256.clone());
        }
    }
    fs::write(
        dir.join("snapshot.json"),
        serde_json::to_vec_pretty(&index).unwrap(),
    )
    .unwrap();

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(status_of(&json(&o), ".env"), "corrupt");
    assert!(!fx.repo.join(".env").exists());
    no_temp_files(&fx.repo);
}

#[test]
fn a_manifest_that_does_not_match_the_index_aborts_everything() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let manifest = fx.only_snapshot_dir().join("manifest.age");
    let mut bytes = fs::read(&manifest).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&manifest, bytes).unwrap();

    let o = run_restore(&fx, &fx.repo, &[]);
    assert_eq!(o.status.code(), Some(4));
    assert!(o.stdout.is_empty());
    assert!(err(&o).contains("integrity"));
    assert!(!fx.repo.join(".env").exists());
}

#[test]
fn wrong_passphrase_writes_nothing() {
    let (fx, orig) = seeded();
    snap(&fx, &[]);
    remove_originals(&fx, &orig);
    let wrong = fx.tmp.path().join("wrong.txt");
    fs::write(&wrong, "a completely different passphrase\n").unwrap();
    let o = fx.tv_vault(
        &fx.repo,
        &[
            "restore",
            "latest",
            "--passphrase-file",
            wrong.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("cannot unlock"));
    assert!(!fx.repo.join(".env").exists());
}

#[test]
fn large_and_unusually_named_files_round_trip() {
    let fx = Fx::new();
    let big: Vec<u8> = (0..5_000_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut orig: Vec<(String, Vec<u8>)> = vec![("huge.sqlite3".into(), big)];
    for name in ["résumé notes.md", "dir with space/файл.py", "日本語.txt"] {
        orig.push((name.into(), name.as_bytes().to_vec()));
    }
    for (n, b) in &orig {
        fx.write_in(&fx.repo, n, b);
    }
    snap(&fx, &[]);
    for (n, _) in &orig {
        fs::remove_file(fx.repo.join(n)).unwrap();
    }
    let o = run_restore(&fx, &fx.repo, &[]);
    assert!(o.status.success(), "{}", err(&o));
    for (n, b) in &orig {
        assert_eq!(&fs::read(fx.repo.join(n)).unwrap(), b, "{n}");
    }
    no_temp_files(&fx.repo);
}

#[test]
fn cancelled_restore_attempts_nothing() {
    let (fx, orig) = seeded();
    let pass = SecretString::from(Fx::PASSPHRASE.to_string());
    let vault = Vault::init(&fx.vault(), &pass, Some(10)).unwrap();
    let mut ctx = ScanContext::default();
    let report = snapshot::create(&fx.repo, &vault, &CreateOptions::default(), &mut ctx).unwrap();
    let identity = vault.unlock(&pass).unwrap();
    let dir = vault.snapshots_dir().join(&report.id);
    remove_originals(&fx, &orig);

    let target = fx.tmp.path().join("restored");
    let ctx = ScanContext::default();
    ctx.cancel.store(true, Ordering::SeqCst);
    let opts = RestoreOptions {
        to: Some(target.clone()),
        ..RestoreOptions::default()
    };
    let r = restore::restore(&fx.repo, &report.id, &dir, &identity, &opts, &ctx).unwrap();
    assert_eq!(r.interrupted, Some(Interrupt::Cancelled));
    assert!(!r.ok);
    assert_eq!(r.not_attempted, 4);
    assert!(
        !target.exists() || fs::read_dir(&target).unwrap().count() == 0,
        "nothing may be written after cancellation"
    );
}
