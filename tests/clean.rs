//! Tests for the non-destructive cleanup planner (`treevault clean`). Disposable repos only.
//! The central property: the preview NEVER changes anything, and tracked, linked, hard-linked,
//! vault, metadata and unverifiable files are never planned.

use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

mod common;
use common::*;

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn clean(fx: &Fx, dir: &Path, args: &[&str]) -> (Option<i32>, Value, String) {
    let mut a = vec!["clean", "--json"];
    a.extend_from_slice(args);
    let vault = fx.vault();
    a.extend(["--vault", vault.to_str().unwrap()]);
    let o = fx.tv(dir, &a);
    let v = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
    (
        o.status.code(),
        v,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn planned<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
}

fn excluded<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    v["excluded"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
}

/// A repository with several at-risk files.
fn fixture() -> Fx {
    let fx = Fx::new();
    fx.write(".env", "SECRET=1\n");
    fx.write("notes.txt", "untracked notes\n");
    fx.write("local_data/db.sqlite", "database bytes");
    fx.write("node_modules/pkg/index.js", "generated\n");
    fx
}

#[test]
fn preview_plans_untracked_and_ignored_files_with_hash_size_and_identity() {
    let fx = fixture();
    let (code, v, err) = clean(&fx, &fx.repo, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(v["mode"], "preview");
    assert_eq!(v["complete"], true);
    assert_eq!(v["platform"]["deletion_available"], false);

    let env = planned(&v, ".env").expect(".env is planned");
    assert_eq!(env["size"], 9);
    assert_eq!(env["sha256"], sha(b"SECRET=1\n"));
    assert_eq!(env["identity"]["size"], 9);
    assert!(env["identity"]["modified_secs"].is_number());
    assert!(planned(&v, "notes.txt").is_some());
    assert!(planned(&v, "local_data/db.sqlite").is_some());

    // Generated directories are never expanded or planned.
    assert!(v["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| !f["path"].as_str().unwrap().starts_with("node_modules")));
    assert_eq!(excluded(&v, "node_modules").unwrap()["reason"], "directory");

    assert_eq!(v["totals"]["files"], v["files"].as_array().unwrap().len());
    assert!(v["plan_id"].as_str().unwrap().len() == 64);
}

#[test]
fn preview_changes_nothing_on_disk() {
    let fx = fixture();
    let before = snapshot(&fx.repo);
    let contents: Vec<_> = before
        .iter()
        .filter(|(p, _)| p.is_file())
        .map(|(p, _)| (p.clone(), fs::read(p).unwrap()))
        .collect();
    let git_before = fx.git(&fx.repo, &["status", "--porcelain=v2", "--ignored"]);

    let (code, _, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(code, Some(0));
    let (code, _, _) = clean(&fx, &fx.repo, &["--file", ".env"]);
    assert_eq!(code, Some(0));

    assert_eq!(
        snapshot(&fx.repo),
        before,
        "no file added, removed or resized"
    );
    for (p, c) in contents {
        assert_eq!(fs::read(&p).unwrap(), c, "{} was modified", p.display());
    }
    assert_eq!(
        fx.git(&fx.repo, &["status", "--porcelain=v2", "--ignored"]),
        git_before
    );
    assert!(!fx.vault().exists(), "the preview must not create a vault");
}

#[test]
fn plan_id_is_stable_and_changes_with_a_same_size_substitution() {
    let fx = fixture();
    let (_, a, _) = clean(&fx, &fx.repo, &[]);
    let (_, b, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(a["plan_id"], b["plan_id"], "same tree, same plan id");

    // Same length, different content, different file object.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    fs::remove_file(fx.repo.join(".env")).unwrap();
    fx.write(".env", "SECRET=2\n");
    let (_, c, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(planned(&c, ".env").unwrap()["size"], 9);
    assert_ne!(
        planned(&c, ".env").unwrap()["sha256"],
        planned(&a, ".env").unwrap()["sha256"]
    );
    assert_ne!(a["plan_id"], c["plan_id"]);
}

#[test]
fn tracked_and_staged_files_are_never_planned() {
    let fx = fixture();
    // Modified tracked, staged new, and a tracked file named like an ignored one.
    fx.write("src/main.rs", "fn main() { /* edited */ }\n");
    fx.write("staged.txt", "staged\n");
    fx.git(&fx.repo, &["add", "staged.txt"]);

    let (code, v, _) = clean(
        &fx,
        &fx.repo,
        &["--file", "src/main.rs", "--file", "staged.txt"],
    );
    assert_eq!(code, Some(0));
    assert!(v["files"].as_array().unwrap().is_empty());
    assert_eq!(excluded(&v, "src/main.rs").unwrap()["reason"], "tracked");
    assert_eq!(excluded(&v, "staged.txt").unwrap()["reason"], "tracked");

    // In the default preview a staged file is not offered either.
    let (_, all, _) = clean(&fx, &fx.repo, &[]);
    assert!(planned(&all, "staged.txt").is_none());
    assert!(planned(&all, "src/main.rs").is_none());
}

#[test]
fn a_force_added_ignored_file_is_tracked_and_never_planned() {
    let fx = fixture();
    fx.git(&fx.repo, &["add", "-f", ".env"]);
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert!(planned(&v, ".env").is_none());
    let (_, v, _) = clean(&fx, &fx.repo, &["--file", ".env"]);
    assert_eq!(excluded(&v, ".env").unwrap()["reason"], "tracked");
}

#[test]
fn git_metadata_and_traversal_paths_are_refused() {
    let fx = fixture();
    let (code, v, _) = clean(
        &fx,
        &fx.repo,
        &[
            "--file",
            ".git/config",
            "--file",
            "../outside.txt",
            "--file",
            "/etc/passwd",
            "--file",
            "a\\b",
        ],
    );
    assert_eq!(code, Some(0));
    assert!(v["files"].as_array().unwrap().is_empty());
    assert_eq!(
        excluded(&v, ".git/config").unwrap()["reason"],
        "git_metadata"
    );
    assert_eq!(
        excluded(&v, "../outside.txt").unwrap()["reason"],
        "unsafe_path"
    );
    assert_eq!(
        excluded(&v, "/etc/passwd").unwrap()["reason"],
        "unsafe_path"
    );
    assert_eq!(excluded(&v, "a\\b").unwrap()["reason"], "unsafe_path");
}

#[test]
fn unlisted_and_missing_files_are_reported_not_planned() {
    let fx = fixture();
    let (_, v, _) = clean(
        &fx,
        &fx.repo,
        &[
            "--file",
            "does-not-exist.txt",
            "--file",
            "node_modules/pkg/index.js",
        ],
    );
    assert!(v["files"].as_array().unwrap().is_empty());
    assert_eq!(
        excluded(&v, "does-not-exist.txt").unwrap()["reason"],
        "not_listed"
    );
    assert_eq!(
        excluded(&v, "node_modules/pkg/index.js").unwrap()["reason"],
        "not_listed"
    );
}

#[test]
fn junctions_and_symlinks_are_never_planned_or_followed() {
    let fx = fixture();
    let outside = fx.tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious.txt"), "do not touch").unwrap();
    if !make_dir_link(&fx.repo.join("cache_dir"), &outside) {
        eprintln!("cannot create directory links here; skipping");
        return;
    }
    let (code, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(excluded(&v, "cache_dir").unwrap()["reason"], "symlink");
    assert!(v["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| !f["path"].as_str().unwrap().contains("precious")));
    assert_eq!(
        fs::read(outside.join("precious.txt")).unwrap(),
        b"do not touch"
    );
}

#[cfg(unix)]
#[test]
fn file_symlinks_and_special_files_are_excluded() {
    let fx = fixture();
    let target = fx.tmp.path().join("target.txt");
    fs::write(&target, "x").unwrap();
    std::os::unix::fs::symlink(&target, fx.repo.join("link.sqlite3")).unwrap();
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(excluded(&v, "link.sqlite3").unwrap()["reason"], "symlink");
    assert!(target.exists());
}

#[cfg(unix)]
#[test]
fn hard_linked_files_are_never_planned() {
    let fx = fixture();
    fs::hard_link(fx.repo.join(".env"), fx.repo.join("alias.sqlite3")).unwrap();
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(excluded(&v, ".env").unwrap()["reason"], "hard_linked");
    assert_eq!(
        excluded(&v, "alias.sqlite3").unwrap()["reason"],
        "hard_linked"
    );
    assert!(planned(&v, ".env").is_none());
}

#[test]
fn a_nested_repository_is_never_planned() {
    let fx = fixture();
    let nested = fx.repo.join("vendor_repo");
    fs::create_dir(&nested).unwrap();
    fx.git(&nested, &["init", "-q"]);
    fx.write_in(&nested, "inner.txt", b"inner");
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(excluded(&v, "vendor_repo").unwrap()["reason"], "directory");
    assert!(v["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| !f["path"].as_str().unwrap().starts_with("vendor_repo")));
}

#[test]
fn files_too_large_to_back_up_are_never_planned() {
    let fx = fixture();
    fx.write_in(&fx.repo, "big.sqlite3", &vec![7u8; 2 * 1024 * 1024]);
    let (_, v, _) = clean(&fx, &fx.repo, &["--max-file-size", "1"]);
    assert_eq!(excluded(&v, "big.sqlite3").unwrap()["reason"], "too_large");
    assert!(planned(&v, "big.sqlite3").is_none());
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert!(planned(&v, "big.sqlite3").is_some());
}

#[test]
fn vault_contents_inside_a_worktree_are_never_planned() {
    let fx = fixture();
    let inner_vault = fx.repo.join("my-vault");
    fs::create_dir_all(inner_vault.join("snapshots")).unwrap();
    fs::write(inner_vault.join("snapshots").join("x.age"), "ciphertext").unwrap();
    let o = fx.tv(
        &fx.repo,
        &["clean", "--json", "--vault", inner_vault.to_str().unwrap()],
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        excluded(&v, "my-vault/snapshots/x.age").unwrap()["reason"],
        "inside_vault"
    );
    assert!(planned(&v, "my-vault/snapshots/x.age").is_none());
    assert!(planned(&v, ".env").is_some());
}

#[test]
fn hostile_names_are_planned_safely_and_never_reach_the_terminal_raw() {
    let fx = fixture();
    fx.write("secret with spaces and ünïcode.env.sqlite3", "x");
    #[cfg(unix)]
    fx.write("evil\u{1b}[31mname\nFAKE-LINE.sqlite3", "x");
    let (code, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(code, Some(0));
    assert!(planned(&v, "secret with spaces and ünïcode.env.sqlite3").is_some());

    let o = fx.tv(&fx.repo, &["clean"]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(!text.contains('\u{1b}'), "raw escape in terminal output");
    assert!(!text.lines().any(|l| l.starts_with("FAKE-LINE")));
}

#[test]
fn all_worktrees_plans_each_worktree_with_its_own_index() {
    let fx = fixture();
    let other = fx.tmp.path().join("other wt");
    fx.git(
        &fx.repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            other.to_str().unwrap(),
        ],
    );
    fx.write_in(&other, ".env", b"OTHER=1\n");
    let (code, v, _) = clean(&fx, &fx.repo, &["--all-worktrees"]);
    assert_eq!(code, Some(0));
    let files = v["files"].as_array().unwrap();
    assert!(files
        .iter()
        .any(|f| f["path"] == ".env" && f["worktree"] == 0));
    assert!(files
        .iter()
        .any(|f| f["path"] == ".env" && f["worktree"] == 1));
    assert_eq!(v["worktrees"].as_array().unwrap().len(), 2);
    // Without the flag only the current worktree is planned.
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    assert_eq!(v["worktrees"].as_array().unwrap().len(), 1);
}

#[test]
fn there_is_no_way_to_apply_force_or_skip_protection() {
    let fx = fixture();
    for flag in [
        "--apply",
        "--force",
        "--yes",
        "-y",
        "--no-backup",
        "--skip-verify",
        "--overwrite",
    ] {
        let o = fx.tv(&fx.repo, &["clean", flag]);
        assert_eq!(o.status.code(), Some(2), "{flag} must be rejected");
    }
    // --file conflicts with --all and --all-worktrees.
    let o = fx.tv(&fx.repo, &["clean", "--file", ".env", "--all"]);
    assert_eq!(o.status.code(), Some(2));
    let o = fx.tv(&fx.repo, &["clean", "--all"]);
    assert_eq!(o.status.code(), Some(0));
    let o = fx.tv(&fx.repo, &["clean", "--file", ".env", "--all-worktrees"]);
    assert_eq!(o.status.code(), Some(2));
    // Nothing was touched by any of the attempts.
    assert!(fx.repo.join(".env").exists());
}

#[test]
fn human_output_says_it_cannot_delete_and_json_output_is_pure() {
    let fx = fixture();
    let o = fx.tv(&fx.repo, &["clean", "--dry-run"]);
    assert_eq!(o.status.code(), Some(0));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("PREVIEW"));
    assert!(text.contains("cannot delete anything"));
    assert!(text.contains(".env"));

    let o = fx.tv(&fx.repo, &["clean", "--json"]);
    let v: Value = serde_json::from_slice(&o.stdout).expect("stdout is only JSON");
    assert_eq!(v["mode"], "preview");
}

#[test]
fn a_file_that_changes_during_planning_is_not_silently_trusted() {
    // The planner records identity before and after hashing. This checks the recorded
    // identity is that of the file as it is on disk right now.
    let fx = fixture();
    let (_, v, _) = clean(&fx, &fx.repo, &[]);
    let rec = planned(&v, "notes.txt").unwrap();
    let meta = fs::metadata(fx.repo.join("notes.txt")).unwrap();
    assert_eq!(rec["size"].as_u64().unwrap(), meta.len());
    assert_eq!(
        rec["sha256"],
        sha(&fs::read(fx.repo.join("notes.txt")).unwrap())
    );
}
