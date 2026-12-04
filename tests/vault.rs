//! Vault and snapshot tests (v0.2.0). Disposable repositories and vaults only.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use age::secrecy::SecretString;
use serde_json::Value;
use treevault::context::{Interrupt, ScanContext};
use treevault::error::Error;
use treevault::vault::crypto::sha256_reader;
use treevault::vault::snapshot::{self, CreateOptions};
use treevault::vault::Vault;

mod common;
use common::*;

const SECRET: &str = "API_KEY=supersecret-marker-98765";

/// A repository with ignored secrets/databases and untracked plans/source.
fn seeded() -> Fx {
    let fx = Fx::new();
    fx.write(".env", &format!("{SECRET}\n"));
    fx.write_in(&fx.repo, "dev.sqlite3", &[0, 1, 2, 3, 250, 251, 0, 7]);
    fx.write("docs/plans/p.md", "# plan\n");
    fx.write("new.rs", "pub fn x() {}\n");
    fx
}

fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn json(o: &std::process::Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {}",
            String::from_utf8_lossy(&o.stdout)
        )
    })
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn round_trip_encrypts_and_verifies() {
    let fx = seeded();
    fx.init_vault();
    let (o, v) = fx.snapshot_create(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(v["complete"], true);
    assert_eq!(v["integrity_checked"], true);
    assert_eq!(v["sender_authenticated"], false);
    assert_eq!(v["files_stored"], 4);

    // Nothing readable in the vault: not contents, not file names.
    for f in all_files(&fx.vault()) {
        let bytes = fs::read(&f).unwrap();
        for needle in [
            "supersecret-marker-98765",
            "dev.sqlite3",
            "docs/plans/p.md",
            "new.rs",
        ] {
            assert!(
                !contains(&bytes, needle.as_bytes()),
                "{} leaks {needle}",
                f.display()
            );
        }
    }

    // `list` works without a passphrase and shows no names.
    let l = fx.tv_vault(&fx.repo, &["snapshot", "list", "--json"]);
    assert!(l.status.success());
    assert!(!String::from_utf8_lossy(&l.stdout).contains(".env"));
    assert_eq!(json(&l)["snapshots"].as_array().unwrap().len(), 1);

    // `show` needs the passphrase and the recorded hashes match the sources.
    let s = fx.tv_unlocked(&fx.repo, &["snapshot", "show", "latest", "--json"]);
    assert!(s.status.success(), "{}", stderr(&s));
    let m = json(&s);
    let entries = m["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    for e in entries {
        let src = fx.repo.join(e["path"].as_str().unwrap());
        let d = sha256_reader(fs::File::open(&src).unwrap()).unwrap();
        assert_eq!(e["sha256"], d.sha256, "{}", e["path"]);
        assert_eq!(e["size"], d.len);
    }

    // Shallow and deep verification pass.
    let shallow = fx.tv_vault(&fx.repo, &["snapshot", "verify", "latest", "--json"]);
    assert!(shallow.status.success());
    assert_eq!(json(&shallow)["ok"], true);
    let deep = fx.tv_unlocked(
        &fx.repo,
        &["snapshot", "verify", "latest", "--deep", "--json"],
    );
    assert!(deep.status.success(), "{}", stderr(&deep));
    let d = json(&deep);
    assert_eq!(d["snapshots"][0]["files_checked"], 4);
    assert_eq!(d["deep"], true);
}

#[test]
fn snapshot_leaves_the_repository_untouched() {
    let fx = seeded();
    fx.init_vault();
    let index_before = fs::read(fx.repo.join(".git/index")).unwrap();
    let files_before = snapshot(&fx.repo);
    let status_before = fx.git(&fx.repo, &["status", "--porcelain", "--ignored"]);
    let (o, _) = fx.snapshot_create(&[]);
    assert!(o.status.success());
    assert_eq!(index_before, fs::read(fx.repo.join(".git/index")).unwrap());
    assert_eq!(files_before, snapshot(&fx.repo));
    assert_eq!(
        status_before,
        fx.git(&fx.repo, &["status", "--porcelain", "--ignored"])
    );
}

#[test]
fn flipped_ciphertext_byte_fails_shallow_verification() {
    let fx = seeded();
    fx.init_vault();
    fx.snapshot_create(&[]);
    let blob = fx.only_snapshot_dir().join("blobs/000000.age");
    let mut bytes = fs::read(&blob).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&blob, bytes).unwrap();

    let o = fx.tv_vault(&fx.repo, &["snapshot", "verify", "latest", "--json"]);
    assert_eq!(o.status.code(), Some(4));
    let v = json(&o);
    assert_eq!(v["ok"], false);
    assert!(v["snapshots"][0]["problems"][0]
        .as_str()
        .unwrap()
        .contains("SHA-256"));
}

#[test]
fn deep_verification_catches_tampering_even_if_the_index_is_rewritten() {
    let fx = seeded();
    fx.init_vault();
    fx.snapshot_create(&[]);
    let dir = fx.only_snapshot_dir();
    let blob = dir.join("blobs/000000.age");
    let mut bytes = fs::read(&blob).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    fs::write(&blob, &bytes).unwrap();

    // Make the plain index agree with the tampered file (an unauthenticated index
    // can be rewritten by anyone with write access).
    let digest = sha256_reader(&bytes[..]).unwrap();
    let mut index: Value =
        serde_json::from_slice(&fs::read(dir.join("snapshot.json")).unwrap()).unwrap();
    for obj in index["objects"].as_array_mut().unwrap() {
        if obj["name"] == "blobs/000000.age" {
            obj["sha256"] = Value::String(digest.sha256.clone());
        }
    }
    fs::write(
        dir.join("snapshot.json"),
        serde_json::to_vec_pretty(&index).unwrap(),
    )
    .unwrap();

    let shallow = fx.tv_vault(&fx.repo, &["snapshot", "verify", "latest"]);
    assert!(
        shallow.status.success(),
        "shallow cannot see this tampering"
    );

    let deep = fx.tv_unlocked(
        &fx.repo,
        &["snapshot", "verify", "latest", "--deep", "--json"],
    );
    assert_eq!(deep.status.code(), Some(4));
    assert_eq!(json(&deep)["ok"], false);
}

#[test]
fn wrong_passphrase_cannot_read_snapshots() {
    let fx = seeded();
    fx.init_vault();
    fx.snapshot_create(&[]);
    let wrong = fx.tmp.path().join("wrong.txt");
    fs::write(&wrong, "a completely different passphrase\n").unwrap();
    let o = fx.tv_vault(
        &fx.repo,
        &[
            "snapshot",
            "show",
            "latest",
            "--passphrase-file",
            wrong.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert!(stderr(&o).contains("cannot unlock"));
}

#[test]
fn skipped_items_make_the_snapshot_explicitly_incomplete() {
    let fx = seeded();
    // A nested repository and an over-size database cannot be stored.
    let nested = fx.repo.join("nested");
    fs::create_dir(&nested).unwrap();
    fx.git(&nested, &["init", "-q"]);
    fx.write("nested/f.txt", "x");
    fx.write_in(&fx.repo, "big.sqlite3", &vec![7u8; 1_200_000]);
    fx.init_vault();

    let (o, v) = fx.snapshot_create(&["--max-file-size", "1"]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert_eq!(v["complete"], false);
    let skipped = v["skipped"].as_array().unwrap();
    assert!(skipped
        .iter()
        .any(|s| s["path"] == "big.sqlite3"
            && s["reason"].as_str().unwrap().contains("--max-file-size")));
    assert!(skipped.iter().any(|s| s["path"] == "nested"));
    assert_eq!(v["files_stored"], 4);

    let human = fx.tv_vault(&fx.repo, &["snapshot", "create", "--max-file-size", "1"]);
    let text = String::from_utf8_lossy(&human.stdout).into_owned();
    assert!(text.contains("SNAPSHOT INCOMPLETE") && text.contains("NOT stored"));

    let l = fx.tv_vault(&fx.repo, &["snapshot", "list", "--json"]);
    assert!(json(&l)["snapshots"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["complete"] == false));
}

#[test]
fn dry_run_needs_no_vault_and_writes_nothing() {
    let fx = seeded();
    let o = fx.tv_vault(&fx.repo, &["snapshot", "create", "--dry-run", "--json"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v = json(&o);
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["would_store"].as_array().unwrap().len(), 4);
    assert!(!fx.vault().exists(), "a dry run must not create the vault");

    // With a vault present it still writes nothing.
    fx.init_vault();
    let before = all_files(&fx.vault()).len();
    let o = fx.tv_vault(&fx.repo, &["snapshot", "create", "--dry-run"]);
    assert!(o.status.success());
    assert_eq!(before, all_files(&fx.vault()).len());
    assert!(String::from_utf8_lossy(&o.stdout).contains("Would store 4 file(s)"));
}

#[test]
fn min_importance_controls_the_selection() {
    let fx = seeded();
    fx.write("notes.txt", "n"); // MEDIUM docs
    fx.write("blob.bin", "b"); // LOW other
    let count = |extra: &[&str]| {
        let mut a = vec!["snapshot", "create", "--dry-run", "--json"];
        a.extend_from_slice(extra);
        json(&fx.tv_vault(&fx.repo, &a))["would_store"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(count(&["--min-importance", "high"]), 4);
    assert_eq!(count(&[]), 5);
    assert!(count(&["--min-importance", "low"]) >= 6);
}

#[test]
fn vault_inside_the_repository_is_refused() {
    let fx = seeded();
    let inside = fx.repo.join("vault-inside");
    let pass = fx.pass_file();
    let init = fx.tv(
        &fx.repo,
        &[
            "vault",
            "init",
            "--vault",
            inside.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
    );
    assert!(init.status.success());
    let o = fx.tv(
        &fx.repo,
        &["snapshot", "create", "--vault", inside.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("inside worktree"));
    let snaps: Vec<_> = fs::read_dir(inside.join("snapshots")).unwrap().collect();
    assert!(snaps.is_empty(), "nothing may be written");
}

#[test]
fn vault_init_refuses_overwrite_and_weak_passphrases() {
    let fx = seeded();
    fx.init_vault();
    let again = fx.tv_unlocked(&fx.repo, &["vault", "init"]);
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr(&again).contains("already exists"));

    let weak = fx.tmp.path().join("weak.txt");
    fs::write(&weak, "short\n").unwrap();
    let other = fx.tmp.path().join("other-vault");
    let o = fx.tv(
        &fx.repo,
        &[
            "vault",
            "init",
            "--vault",
            other.to_str().unwrap(),
            "--passphrase-file",
            weak.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("at least 12"));
    assert!(!other.join("vault.json").exists());
}

#[test]
fn missing_vault_and_bad_ids_are_clear_errors() {
    let fx = seeded();
    let o = fx.tv_vault(&fx.repo, &["snapshot", "list"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("treevault vault init"));

    fx.init_vault();
    for bad in ["../x", "..", "a/b", ".tmp-x"] {
        let o = fx.tv_unlocked(&fx.repo, &["snapshot", "show", bad]);
        assert_eq!(o.status.code(), Some(1), "{bad}");
        assert!(
            stderr(&o).contains("invalid snapshot id"),
            "{bad}: {}",
            stderr(&o)
        );
    }
    let o = fx.tv_vault(&fx.repo, &["snapshot", "verify", "does-not-exist"]);
    assert_eq!(o.status.code(), Some(1));

    // `verify` needs an id or --all.
    let o = fx.tv_vault(&fx.repo, &["snapshot", "verify"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn leftover_temp_dirs_and_damaged_indexes_are_reported() {
    let fx = seeded();
    fx.init_vault();
    fx.snapshot_create(&[]);
    fs::create_dir(fx.vault().join("snapshots/.tmp-interrupted")).unwrap();
    let l = json(&fx.tv_vault(&fx.repo, &["snapshot", "list", "--json"]));
    assert_eq!(l["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(l["leftovers"][0], ".tmp-interrupted");

    fs::write(fx.only_snapshot_dir().join("snapshot.json"), b"{ not json").unwrap();
    let o = fx.tv_vault(&fx.repo, &["snapshot", "list", "--json"]);
    assert_eq!(o.status.code(), Some(4));
    assert!(json(&o)["snapshots"][0]["problem"].is_string());
    let v = fx.tv_vault(&fx.repo, &["snapshot", "verify", "--all", "--json"]);
    assert_eq!(v.status.code(), Some(4));
}

#[test]
fn snapshots_from_every_worktree_with_all() {
    let fx = seeded();
    let wt = fx.tmp.path().join("wt-two");
    fx.git(
        &fx.repo,
        &[
            "worktree",
            "add",
            "-q",
            wt.to_str().unwrap(),
            "-b",
            "feature",
        ],
    );
    fx.write_in(&wt, ".env", b"OTHER=1\n");
    fx.init_vault();
    let (o, v) = fx.snapshot_create(&["--all"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(v["worktrees"], 2);
    assert_eq!(v["files_stored"], 5);
    let m = json(&fx.tv_unlocked(&fx.repo, &["snapshot", "show", "latest", "--json"]));
    assert_eq!(m["worktrees"].as_array().unwrap().len(), 2);
    let wts: Vec<u64> = m["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["worktree"].as_u64().unwrap())
        .collect();
    assert!(wts.contains(&0) && wts.contains(&1));
}

#[test]
fn large_and_unusually_named_files_round_trip() {
    let fx = Fx::new();
    let big: Vec<u8> = (0..5_000_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    fx.write_in(&fx.repo, "huge.sqlite3", &big);
    fx.write("résumé notes.md", "x");
    fx.write("dir with space/файл.py", "x");
    fx.write("日本語.txt", "x");
    fx.init_vault();
    let (o, v) = fx.snapshot_create(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(v["complete"], true);
    assert!(v["stored_bytes"].as_u64().unwrap() > 5_000_000);

    let m = json(&fx.tv_unlocked(&fx.repo, &["snapshot", "show", "latest", "--json"]));
    let paths: Vec<&str> = m["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    for p in ["huge.sqlite3", "résumé notes.md", "dir with space/файл.py"] {
        assert!(paths.contains(&p), "missing {p}: {paths:?}");
    }
    let deep = fx.tv_unlocked(
        &fx.repo,
        &["snapshot", "verify", "latest", "--deep", "--json"],
    );
    assert!(deep.status.success(), "{}", stderr(&deep));
}

#[test]
fn newest_snapshot_is_latest() {
    let fx = seeded();
    fx.init_vault();
    fx.snapshot_create(&[]);
    std::thread::sleep(Duration::from_millis(1100));
    let (_, second) = fx.snapshot_create(&[]);
    let l = json(&fx.tv_vault(&fx.repo, &["snapshot", "list", "--json"]));
    assert_eq!(l["snapshots"].as_array().unwrap().len(), 2);
    let v = json(&fx.tv_vault(&fx.repo, &["snapshot", "verify", "latest", "--json"]));
    assert_eq!(v["snapshots"][0]["id"], second["id"]);
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed_into_snapshots() {
    let fx = seeded();
    let outside = fx.tmp.path().join("outside-secret.txt");
    fs::write(&outside, "outside-marker-55555").unwrap();
    std::os::unix::fs::symlink(&outside, fx.repo.join("link.env")).unwrap();
    fx.init_vault();
    let (o, v) = fx.snapshot_create(&["--min-importance", "low"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(v["skipped"].as_array().unwrap().iter().any(
        |s| s["path"] == "link.env" && s["reason"].as_str().unwrap().contains("symbolic link")
    ));
    for f in all_files(&fx.vault()) {
        assert!(!contains(&fs::read(f).unwrap(), b"outside-marker-55555"));
    }
}

#[test]
fn cancelled_snapshots_leave_no_trace() {
    let fx = seeded();
    let pass = SecretString::from(Fx::PASSPHRASE.to_string());
    let vault = Vault::init(&fx.vault(), &pass, Some(10)).unwrap();

    // Cancelled before it starts.
    let mut ctx = ScanContext::default();
    ctx.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        snapshot::create(&fx.repo, &vault, &CreateOptions::default(), &mut ctx),
        Err(Error::Interrupted(Interrupt::Cancelled))
    ));
    assert_eq!(fs::read_dir(vault.snapshots_dir()).unwrap().count(), 0);

    // Cancelled while files are being copied (timing dependent: if the copy wins
    // the race the snapshot simply completes and nothing is asserted).
    for i in 0..1500 {
        fx.write(&format!("extra/f{i}.rs"), "fn f() {}");
    }
    let mut ctx = ScanContext::default();
    let flag = ctx.cancel.clone();
    let snaps = vault.snapshots_dir();
    let watcher = std::thread::spawn(move || {
        for _ in 0..20_000 {
            let started = fs::read_dir(&snaps)
                .map(|rd| {
                    rd.flatten()
                        .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
                })
                .unwrap_or(false);
            if started {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let result = snapshot::create(&fx.repo, &vault, &CreateOptions::default(), &mut ctx);
    watcher.join().unwrap();
    eprintln!(
        "mid-copy cancel outcome: {}",
        if matches!(result, Err(Error::Interrupted(Interrupt::Cancelled))) {
            "cancelled"
        } else {
            "snapshot finished first"
        }
    );
    if let Err(Error::Interrupted(Interrupt::Cancelled)) = result {
        assert_eq!(
            fs::read_dir(vault.snapshots_dir()).unwrap().count(),
            0,
            "no snapshot and no temporary folder may remain"
        );
    }
}

#[test]
fn unlock_round_trip_and_wrong_passphrase_at_library_level() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("v");
    let pass = SecretString::from("a long enough passphrase".to_string());
    let v = Vault::init(&root, &pass, Some(10)).unwrap();
    let opened = Vault::open(&root).unwrap();
    assert_eq!(opened.meta.recipient, v.meta.recipient);
    assert!(opened.unlock(&pass).is_ok());
    assert!(opened
        .unlock(&SecretString::from("another long passphrase!".to_string()))
        .is_err());
    assert!(
        Vault::init(&root, &pass, Some(10)).is_err(),
        "never overwrites"
    );
    assert!(Vault::init(
        &tmp.path().join("w"),
        &SecretString::from("short".to_string()),
        Some(10)
    )
    .is_err());
}
